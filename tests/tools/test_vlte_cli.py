"""tools/vlte against a fake control socket (and the fake MBIM modem for
the legacy --device path)."""

import json
import os
import re
import select
import struct
import subprocess
import sys
import threading
import time
import unittest
from unittest import mock

from fake_ctl import (DROP, SILENT, Chunked, Err, FakeServer, Seq, rmtree,
                      short_tmpdir)
from fake_mbim import FakeModem, VOICE_UUID, call_list, norm_time, run_tool

HERE = os.path.dirname(os.path.abspath(__file__))
TOOL = os.path.join(HERE, "..", "..", "tools", "vlte")
sys.path.insert(0, os.path.join(HERE, "..", "..", "tools", "python"))
from vlte import ctl  # noqa: E402

try:
    import pty  # noqa: F401  (probe: openpty below needs a pty driver)
    import termios
    for _fd in os.openpty():
        os.close(_fd)
    HAVE_PTY = True
except (ImportError, OSError):
    HAVE_PTY = False

NUM = "+33611223344"
STATUS = {
    "instance": "ue1",
    "modem": {"manufacturer": "VirtualLTE", "model": "vLTE",
              "imei": "350000000000001"},
    "sim": {"ready": True, "imsi": "001010000000001"},
    "radio": {"on": True},
    "registration": {"state": "registered", "mm_state": "registered",
                     "plmn": "00101"},
    "data": {"state": "active", "dnn": "internet", "ipv4": "10.45.0.2",
             "dns": ["8.8.8.8", "1.1.1.1"], "mtu": 1400, "attempt": 1,
             "host_bound": False},
    "ims": {"enabled": True, "pdu_active": True, "registered": True},
    "voice": {"enabled": True, "calls": [
        {"id": 1, "state": "active", "direction": "mo", "number": NUM},
        {"id": 2, "state": "incoming", "direction": "mt"},
        {"id": 3, "state": "unknown", "direction": "mt", "number": "+1"}]},
    "sms": {"enabled": True, "used": 1, "capacity": 8},
}


def read_until(fd, marker, timeout):
    """Bytes read from fd until `marker` is seen, EOF or timeout."""
    out = b""
    end = time.monotonic() + timeout
    while marker not in out:
        left = end - time.monotonic()
        if left <= 0 or not select.select([fd], [], [], left)[0]:
            break
        try:
            data = os.read(fd, 4096)
        except OSError:
            break
        if not data:
            break
        out += data
    return out


def calls_event(seq, calls):
    return {"event": "calls", "seq": seq, "data": {"calls": calls}}


class CliTest(unittest.TestCase):
    def setUp(self):
        self.tmp = short_tmpdir()
        self.addCleanup(rmtree, self.tmp)
        self.rt = os.path.join(self.tmp, "run")
        self.conf = os.path.join(self.tmp, "conf")
        os.mkdir(self.rt)
        os.mkdir(self.conf)
        for p in (mock.patch.object(ctl, "CONF_DIR", self.conf),
                  mock.patch.object(ctl, "SYSTEM_RUNTIME",
                                    os.path.join(self.tmp, "sys")),
                  mock.patch.object(ctl, "HELLO_TIMEOUT", 1.0)):
            p.start()
            self.addCleanup(p.stop)
        env = mock.patch.dict(os.environ, {"VLTE_RUNTIME_DIR": self.rt})
        env.start()
        self.addCleanup(env.stop)
        for k in ("VLTE_INSTANCE", "XDG_RUNTIME_DIR"):
            os.environ.pop(k, None)

    def server(self, name, responses=None, runtime=None, **kw):
        srv = FakeServer(runtime or self.rt, name, responses, **kw).start()
        self.addCleanup(srv.stop)
        return srv

    def vlte(self, *argv, stdin=None, env=None):
        with mock.patch.dict(os.environ, env or {}):
            return run_tool(TOOL, list(argv), stdin)

    def stale(self, name):
        srv = FakeServer(self.rt, name).start()
        srv.stop(unlink=False)
        return srv

    def denied(self, name):
        if os.geteuid() == 0:
            self.skipTest("root bypasses socket permissions")
        srv = self.server(name)
        os.chmod(srv.path, 0)
        return srv


class Discovery(CliTest):
    def test_list_states(self):
        self.server("ue1")
        self.stale("ue2")
        open(os.path.join(self.conf, "ue3.conf"), "w").close()
        open(os.path.join(self.conf, "ue1.conf"), "w").close()
        want = {"ue1": "running", "ue2": "stale", "ue3": "stopped"}
        if os.geteuid() != 0:           # root bypasses socket permissions
            self.denied("ue4")
            want["ue4"] = "denied"
        out, err, rc = self.vlte("list", "--json")
        self.assertEqual((err, rc), ("", 0))
        self.assertEqual(len(out.splitlines()), 1)
        got = {i["name"]: i["state"] for i in json.loads(out)["instances"]}
        self.assertEqual(got, want)
        ue1 = [i for i in json.loads(out)["instances"] if i["name"] == "ue1"][0]
        self.assertEqual(ue1["path"], os.path.join(self.rt, "ue1", "control.sock"))
        self.assertEqual(ue1["pid"], os.getpid())
        out, err, rc = self.vlte("list")
        lines = out.splitlines()
        self.assertEqual(lines[0].split(), ["NAME", "STATE", "PID", "VERSION", "PATH"])
        self.assertEqual(lines[1].split()[:2], ["ue1", "running"])
        self.assertEqual(lines[3].split(), ["ue3", "stopped", "-", "-",
                                            os.path.join(self.conf, "ue3.conf")])

    def test_list_empty(self):
        self.assertEqual(self.vlte("list"), ("no instance\n", "", 0))

    def test_list_denied_vs_stale(self):
        self.denied("ue1")
        self.stale("ue2")
        out, err, rc = self.vlte("--json", "list")
        got = {i["name"]: i["state"] for i in json.loads(out)["instances"]}
        self.assertEqual(got, {"ue1": "denied", "ue2": "stale"})
        out, err, rc = self.vlte("-i", "ue1", "status")
        self.assertEqual(rc, 5)
        self.assertIn("virtuallte", err)
        out, err, rc = self.vlte("-i", "ue2", "status")
        self.assertEqual(rc, 3)
        self.assertIn("instance ue2 is not running (stale socket", err)
        # the only live instance is denied: 5, not 3
        out, err, rc = self.vlte("status")
        self.assertEqual(rc, 5)
        self.assertIn("'virtuallte' group", err)

    def test_list_does_not_hang_on_a_mute_socket(self):
        srv = self.server("ue1")
        srv.hello = SILENT
        with mock.patch.object(ctl, "HELLO_TIMEOUT", 0.2):
            srv._send = lambda entry, obj, _s=srv._send: (
                True if obj is SILENT else _s(entry, obj))
            t0 = time.monotonic()
            out, err, rc = self.vlte("list", "--json")
        self.assertLess(time.monotonic() - t0, 2.0)
        self.assertEqual(json.loads(out)["instances"][0]["state"], "running")

    def test_runtime_dir_mirrors_daemon(self):
        self.assertEqual(ctl.runtime_dir(), self.rt)
        with mock.patch.dict(os.environ, {"XDG_RUNTIME_DIR": "/x"}):
            os.environ.pop("VLTE_RUNTIME_DIR")
            want = "/x/virtuallte" if os.geteuid() else ctl.SYSTEM_RUNTIME
            self.assertEqual(ctl.runtime_dir(), want)
            self.assertEqual(ctl.runtime_dirs(), [ctl.SYSTEM_RUNTIME, "/x/virtuallte"])


class Selection(CliTest):
    def two(self):
        for n in ("ue1", "ue2"):
            self.server(n, {"status": {"instance": n}})

    def test_select_priority(self):
        self.two()
        _, _, rc = self.vlte("status")
        self.assertEqual(rc, 3)
        out, _, rc = self.vlte("--json", "status", env={"VLTE_INSTANCE": "ue2"})
        self.assertEqual((json.loads(out)["instance"], rc), ("ue2", 0))
        out, _, rc = self.vlte("status", "--json", "-i", "ue1",
                               env={"VLTE_INSTANCE": "ue2"})
        self.assertEqual((json.loads(out)["instance"], rc), ("ue1", 0))
        out, _, rc = self.vlte("-i", "ue2", "--json", "status")
        self.assertEqual((json.loads(out)["instance"], rc), ("ue2", 0))

    def test_select_implicit_single_running(self):
        self.server("ue1", {"status": {"instance": "ue1"}})
        open(os.path.join(self.conf, "ue3.conf"), "w").close()
        self.stale("ue2")
        out, err, rc = self.vlte("--json", "status")
        self.assertEqual((json.loads(out)["instance"], rc), ("ue1", 0))

    def test_stopped_never_implicit(self):
        open(os.path.join(self.conf, "ue3.conf"), "w").close()
        out, err, rc = self.vlte("status")
        self.assertEqual(rc, 3)
        self.assertIn("no instance is running", err)
        out, err, rc = self.vlte("-i", "ue3", "status")
        self.assertEqual(rc, 3)
        self.assertIn("ue3 is stopped", err)

    def test_select_ambiguous_exit_3(self):
        self.two()
        out, err, rc = self.vlte("status")
        self.assertEqual((out, rc), ("", 3))
        self.assertIn("ue1", err)
        self.assertIn("ue2", err)
        self.assertIn("--instance", err)

    def test_select_ambiguous_across_bases(self):
        sysrt = os.path.join(self.tmp, "sys")
        xdg = os.path.join(self.tmp, "xdg")
        a = self.server("ue1", runtime=sysrt)
        b = self.server("ue1", runtime=os.path.join(xdg, "virtuallte"))
        os.environ.pop("VLTE_RUNTIME_DIR")
        env = {"XDG_RUNTIME_DIR": xdg}
        for argv in (["status"], ["-i", "ue1", "status"]):
            out, err, rc = self.vlte(*argv, env=env)
            self.assertEqual(rc, 3)
            self.assertIn(a.path, err)
            self.assertIn(b.path, err)
        out, err, rc = self.vlte("--json", "list", env=env)
        self.assertEqual(sorted(i["path"] for i in json.loads(out)["instances"]),
                         sorted([a.path, b.path]))

    def test_select_none_exit_3(self):
        out, err, rc = self.vlte("status")
        self.assertEqual((out, rc), ("", 3))
        self.assertIn("no instance", err)
        out, err, rc = self.vlte("-i", "nope", "status")
        self.assertEqual(rc, 3)
        self.assertIn("no instance is running", err)

    def test_unknown_name_lists_the_running_ones(self):
        a = self.server("ue1")
        b = self.server("ue2")
        out, err, rc = self.vlte("-i", "nope", "status")
        self.assertEqual((out, rc), ("", 3))
        self.assertIn("no instance nope; running:", err)
        self.assertIn(a.path, err)
        self.assertIn(b.path, err)

    def test_invalid_name_is_usage_error(self):
        self.server("ue1")
        for argv, env in ((["-i", "", "status"], {}),
                          (["-i", "UE1", "status"], {}),
                          (["-i", "../ue1", "status"], {}),
                          (["status"], {"VLTE_INSTANCE": "a b"})):
            out, err, rc = self.vlte(*argv, env=env)
            self.assertEqual(rc, 2, (argv, env))
            self.assertIn("invalid instance name", err)

    def test_named_probe_only_that_instance(self):
        self.server("ue1", {"status": {"instance": "ue1"}})
        self.server("ue2")
        with mock.patch.object(ctl, "_probe", wraps=ctl._probe) as probe:
            out, err, rc = self.vlte("-i", "ue1", "--json", "status")
        self.assertEqual(rc, 0, err)
        self.assertEqual([c.args[0] for c in probe.call_args_list],
                         [os.path.join(self.rt, "ue1", "control.sock")])

    def test_select_unit(self):
        I = ctl.Instance
        run = [I("a", "running", "/r/a"), I("b", "stopped", "/c/b.conf")]
        self.assertEqual(ctl.select(run, None, None).name, "a")
        self.assertEqual(ctl.select(run, None, "a").name, "a")
        with self.assertRaises(ctl.SelectError) as cm:
            ctl.select(run, None, "b")
        self.assertEqual(cm.exception.code, 3)
        with self.assertRaises(ctl.SelectError) as cm:
            ctl.select([I("a", "denied", "/r/a")], "a", None)
        self.assertEqual(cm.exception.code, 5)


class Commands(CliTest):
    def test_status_json_passthrough(self):
        srv = self.server("ue1", {"status": STATUS})
        out, err, rc = self.vlte("--json", "status")
        self.assertEqual((err, rc), ("", 0))
        self.assertEqual(out.count("\n"), 1)
        self.assertEqual(json.loads(out), STATUS)
        self.assertEqual(srv.requests, ["status"])

    def test_status_human_sections(self):
        self.server("ue1", {"status": STATUS})
        out, err, rc = self.vlte("status")
        self.assertEqual((err, rc), ("", 0))
        lines = out.splitlines()
        for want in ("instance: ue1", "radio:", "  on: yes",
                     "registration:", "  plmn: 00101",
                     "data:", "  dns: 8.8.8.8, 1.1.1.1", "  host_bound: no",
                     "voice:", "  calls:",
                     "    call 1 MO active +33611223344",
                     "    call 2 MT incoming (unknown)",
                     "    call 3 MT 255 +1",
                     "sms:", "  capacity: 8"):
            self.assertIn(want, lines)
        order = [l for l in lines if not l.startswith(" ")]
        self.assertEqual(order, ["instance: ue1", "modem:", "sim:", "radio:",
                                 "registration:", "data:", "ims:", "voice:",
                                 "sms:"])  # no engine sections in this status
        for fake in ("signal", "rssi", "roaming", "coverage"):
            self.assertNotIn(fake, out)

    def test_status_engine_sections_and_backoffs(self):
        status = dict(STATUS)
        status["mm"] = {"registered": True,
                        "substate": "REGISTERED.NO-CELL-AVAILABLE",
                        "update_status": "5U1", "gen": 3}
        status["host"] = {"nas_session": True, "user_path": False,
                          "transaction": {"mbim_connect": True,
                                          "at_command": False}}
        status["backoff"] = [{"scope": "dnn", "origin": "network",
                              "cause": 26, "remaining_ms": 59000}]
        self.server("ue1", {"status": status})
        out, err, rc = self.vlte("status")
        self.assertEqual((err, rc), ("", 0))
        lines = out.splitlines()
        for want in ("mm:", "  substate: REGISTERED.NO-CELL-AVAILABLE",
                     "  update_status: 5U1", "host:", "  user_path: no",
                     "  transaction: mbim_connect=yes at_command=no",
                     "backoff:",
                     "  scope=dnn origin=network cause=26 remaining_ms=59000"):
            self.assertIn(want, lines)

    def test_stats_human_and_json(self):
        stats = {"loops": 120, "by_event": 60, "by_deadline": 0,
                 "by_backstop": 60, "still_progressing": 0,
                 "progress_size": 304, "context_size": 571128}
        srv = self.server("ue1", {"stats": stats})
        out, err, rc = self.vlte("stats")
        self.assertEqual((err, rc), ("", 0))
        self.assertEqual(out.splitlines(), [
            "engine wake-ups: 120 (event 60, deadline 0, backstop 60)",
            "still progressing after the tick cap: 0",
            "progress mark: 304 bytes",
            "UE context: 571128 bytes"])
        out, err, rc = self.vlte("--json", "stats")
        self.assertEqual((err, rc), ("", 0))
        self.assertEqual(json.loads(out), stats)
        self.assertEqual(srv.requests, ["stats", "stats"])

    def test_stats_not_supported_exit_1(self):
        self.server("ue1", {"stats": Err("not_supported", "not supported")})
        out, err, rc = self.vlte("stats")
        self.assertEqual((out, err, rc),
                         ("", "error: not_supported: not supported\n", 1))

    def test_cli_ims_verbs(self):
        st = {"enabled": True, "pdu_active": True, "registered": True,
              "pcscf": "10.45.0.1", "impu": "sip:u@ims.test",
              "registration_expires_in_s": 3599, "recovery_level": "none",
              "aka": {"policy": "standard", "algorithm": "AKAv1-MD5",
                      "v1_answers": 1, "learn_failures": 1,
                      "learn_io_failures": 1, "challenge_retransmits": 0},
              "aka_learned": "pending (not durable)",
              "ipsec": {"mode": "required", "policy": "standard",
                        "state": "failed", "reason": "spi-clash",
                        "suite": "alg=null;ealg=aes-gcm-us", "n_sets": 0}}
        sets = [{"id": 4, "role": "cur", "temporary": False,
                 "suite": "alg=null;ealg=aes-gcm-us", "spi_uc": 1001,
                 "spi_us": 1002, "spi_pc": 3000001, "spi_ps": 3000002,
                 "port_uc": 6100, "port_us": 6101, "port_pc": 6200,
                 "port_ps": 6201, "age_s": 12, "expires_in_s": 3618,
                 "lifetime_s": 3630, "pending_txn": 1}]
        ips = {"mode": "required", "state": "established", "reason": "none",
               "sets": sets}
        stats = {"mode": "required", "state": "established", "reason": "none",
                 "sets": [{"id": 4, "role": "cur",
                           "counters": {"packets": 9, "bytes": 4096}}],
                 "rekeys": 2, "via_mismatch": 0,
                 "rx": {"flushed_sip": 13, "flushed_esp": 14},
                 "tx": {"refused_no_sa": 17},
                 "totals": {"packets": 9}, "esp_errors": {"crypto_fail": 0}}
        srv = self.server("ue1", {"ims status": st, "ims ipsec status": ips,
                                  "ims ipsec stats": stats})
        out, err, rc = self.vlte("ims", "status")
        self.assertEqual((err, rc), ("", 0))
        lines = out.splitlines()
        for want in ("registered: yes", "pcscf: 10.45.0.1",
                     "impu: sip:u@ims.test", "registration_expires_in_s: 3599",
                     "aka: policy=standard algorithm=AKAv1-MD5 v1_answers=1 "
                     "learn_failures=1 learn_io_failures=1 challenge_retransmits=0",
                     "aka_learned: pending (not durable)",
                     "ipsec: mode=required policy=standard state=failed "
                     "reason=spi-clash suite=alg=null;ealg=aes-gcm-us n_sets=0",
                     "  reason spi-clash: the P-CSCF's SPIs clash with SPIs "
                     "already in use"):
            self.assertIn(want, lines)
        out, err, rc = self.vlte("ims", "ipsec", "status")
        self.assertEqual((err, rc), ("", 0))
        self.assertEqual(out.splitlines(), [
            "ipsec: required, established (reason none)",
            "set 4 cur: temporary=no suite=alg=null;ealg=aes-gcm-us "
            "spi_uc=1001 spi_us=1002 spi_pc=3000001 spi_ps=3000002 "
            "port_uc=6100 port_us=6101 port_pc=6200 port_ps=6201 age_s=12 "
            "expires_in_s=3618 lifetime_s=3630 pending_txn=1"])
        out, err, rc = self.vlte("ims", "ipsec", "stats")
        self.assertEqual((err, rc), ("", 0))
        lines = out.splitlines()
        for want in ("ipsec: required, established (reason none)",
                     "set 4 cur: packets=9 bytes=4096",
                     "rekeys: 2", "via_mismatch: 0",
                     "rx: flushed_sip=13 flushed_esp=14",
                     "tx: refused_no_sa=17", "totals: packets=9",
                     "esp_errors: crypto_fail=0"):
            self.assertIn(want, lines)
        out, err, rc = self.vlte("--json", "ims", "ipsec", "stats")
        self.assertEqual(json.loads(out), stats)
        self.assertEqual(srv.requests, ["ims status", "ims ipsec status",
                                        "ims ipsec stats", "ims ipsec stats"])
        out, err, rc = self.vlte("ims", "ipsec")
        self.assertEqual(rc, 2)

    def test_ims_not_supported_exit_1(self):
        self.server("ue1", {"ims status": Err("not_supported", "IMS is not enabled")})
        out, err, rc = self.vlte("ims", "status")
        self.assertEqual((out, err, rc),
                         ("", "error: not_supported: IMS is not enabled\n", 1))

    def test_every_ipsec_reason_described(self):
        """Each reason the IPsec module names (ims_ipsec.c) has a
        description in the CLI, and the CLI describes no other."""
        from vlte import cli
        src = open(os.path.join(HERE, "..", "..", "src", "ims_service",
                                "ims_ipsec.c")).read()
        body = src[src.index("const char *ims_ipsec_reason_name"):]
        body = body[:body.index("};")]
        names = re.findall(r'\[IMS_IPSEC_R_\w+\] = "([^"]+)"', body)
        self.assertEqual(len(names), 18)
        self.assertEqual(sorted(cli.IPSEC_REASONS), sorted(names))
        for name in names:
            self.assertTrue(cli.IPSEC_REASONS[name].strip(), name)

    def test_error_exit_1(self):
        self.server("ue1", {"radio on": Err("busy", "busy")})
        out, err, rc = self.vlte("radio", "on")
        self.assertEqual((out, err, rc), ("", "error: busy: busy\n", 1))

    def test_radio_ok(self):
        srv = self.server("ue1", {"radio off": {}})
        self.assertEqual(self.vlte("radio", "off"), ("radio off\n", "", 0))
        self.assertEqual(self.vlte("radio", "off", "--json"), ("{}\n", "", 0))
        self.assertEqual(srv.requests, ["radio off", "radio off"])

    def test_data_switch_and_attach(self):
        srv = self.server("ue1", {"data off": {}, "data on": {},
                                  "attach off": {}, "attach on": {}})
        self.assertEqual(self.vlte("data", "off"), ("data off\n", "", 0))
        self.assertEqual(self.vlte("data", "on", "--json"), ("{}\n", "", 0))
        self.assertEqual(self.vlte("attach", "off"), ("attach off\n", "", 0))
        self.assertEqual(self.vlte("attach", "on"), ("attach on\n", "", 0))
        self.assertEqual(srv.requests, ["data off", "data on", "attach off",
                                        "attach on"])

    def test_diag_crypto(self):
        srv = self.server("ue1", {"diag crypto on": {}, "diag crypto off": {},
                                  "diag crypto status": {"crypto": True}})
        self.assertEqual(self.vlte("diag", "crypto", "on"),
                         ("diag crypto on\n", "", 0))
        self.assertEqual(self.vlte("diag", "crypto", "off", "--json"),
                         ("{}\n", "", 0))
        self.assertEqual(self.vlte("diag", "crypto", "status"),
                         ("crypto: on\n", "", 0))
        self.assertEqual(self.vlte("diag", "crypto", "status", "--json"),
                         ('{"crypto":true}\n', "", 0))
        self.assertEqual(srv.requests, ["diag crypto on", "diag crypto off",
                                        "diag crypto status",
                                        "diag crypto status"])

    def test_diag_crypto_status_off_and_bad_args(self):
        self.server("ue1", {"diag crypto status": {"crypto": False}})
        self.assertEqual(self.vlte("diag", "crypto", "status"),
                         ("crypto: off\n", "", 0))
        self.assertEqual(self.vlte("diag", "crypto")[2], 2)
        self.assertEqual(self.vlte("diag", "crypto", "maybe")[2], 2)

    def test_diag_crypto_addresses_one_instance(self):
        a = self.server("ue1", {"diag crypto on": {}})
        b = self.server("ue2", {"diag crypto on": {}})
        self.assertEqual(self.vlte("-i", "ue2", "diag", "crypto", "on")[2], 0)
        self.assertEqual((a.requests, b.requests), ([], ["diag crypto on"]))
        out, err, rc = self.vlte("diag", "crypto", "on")     # two running
        self.assertNotEqual(rc, 0)
        self.assertEqual((a.requests, b.requests), ([], ["diag crypto on"]))

    def test_request_timeout_exit_4(self):
        self.server("ue1", {"status": SILENT})
        t0 = time.monotonic()
        out, err, rc = self.vlte("--timeout", "0.3", "status")
        self.assertEqual(rc, 4)
        self.assertIn("no answer", err)
        self.assertLess(time.monotonic() - t0, 3.0)

    def test_unreachable_exit_4(self):
        self.server("ue1", {"status": DROP})
        out, err, rc = self.vlte("status")
        self.assertEqual(rc, 4)
        self.assertIn("closed", err)

    def test_correlation_with_interleaved_events(self):
        noise = [{"event": "state", "seq": 3, "data": {"radio": {"on": False}}},
                 {"id": "77", "ok": True, "result": {"wrong": True}},
                 {"id": None, "ok": True, "result": {"wrong": True}}]
        self.server("ue1", {"status": {"instance": "ue1"}},
                    before={"status": noise})
        out, err, rc = self.vlte("--json", "status")
        self.assertEqual((json.loads(out), err, rc), ({"instance": "ue1"}, "", 0))

    def test_dtmf_one_request_per_digit(self):
        srv = self.server("ue1", {"voice dtmf 1 1 10": {}, "voice dtmf 1 # 10": {}})
        out, err, rc = self.vlte("voice", "dtmf", "1", "1#", "--ms", "10")
        self.assertEqual((out, err, rc), ("sent 1#\n", "", 0))
        self.assertEqual(srv.requests, ["voice dtmf 1 1 10", "voice dtmf 1 # 10"])

    def test_voice_answer_hangup_dial(self):
        srv = self.server("ue1", {
            "voice answer": {"id": 2}, "voice hangup 3": {"id": 3},
            "voice dial +33611223344": {"id": 1},
            "voice list": {"calls": [{"id": 1, "state": "dialing",
                                      "direction": "mo", "number": NUM}]}})
        self.assertEqual(self.vlte("voice", "answer"),
                         ("answer call 2: accepted\n", "", 0))
        self.assertEqual(self.vlte("voice", "hangup", "3"),
                         ("hangup call 3: accepted\n", "", 0))
        self.assertEqual(self.vlte("voice", "dial", NUM),
                         ("call 1 MO dialing +33611223344\n", "", 0))
        del srv.requests[:]
        self.assertEqual(self.vlte("--json", "voice", "dial", NUM),
                         ('{"id":1}\n', "", 0))
        self.assertEqual(srv.requests, ["voice dial +33611223344"])

    def test_dial_wait_ignores_an_unrelated_list(self):
        other = {"id": 9, "state": "incoming", "direction": "mt"}
        mine = {"id": 1, "state": "alerting", "direction": "mo", "number": NUM}
        self.server("ue1", {"voice dial +33611223344": {"id": 1}},
                    after={"voice dial +33611223344": [
                        calls_event(1, [other]), calls_event(2, [other, mine]),
                        calls_event(3, [other])]})
        out, err, rc = self.vlte("--json", "voice", "dial", NUM, "--wait")
        self.assertEqual((err, rc), ("", 0))
        self.assertEqual([json.loads(l).get("seq") for l in out.splitlines()],
                         [None, 1, 2, 3])

    def test_framing_large_reply_in_pieces(self):
        big = dict(STATUS, filler="é" * 60000)     # > 100 KiB in UTF-8 JSON
        self.server("ue1", {"status": Chunked(big, size=1500, delay=0.002)})
        out, err, rc = self.vlte("--json", "status")
        self.assertEqual((err, rc), ("", 0))
        self.assertGreater(len(out.encode()), 100 * 1024)
        self.assertEqual(json.loads(out), big)

    def test_dial_wait_follows_until_released(self):
        rel = {"id": 1, "state": "released", "direction": "mo", "number": NUM,
               "end_cause": 16}
        self.server("ue1", {
            "voice dial +33611223344": {"id": 1},
            "voice list": {"calls": [{"id": 1, "state": "dialing",
                                      "direction": "mo", "number": NUM}]}},
            after={"voice list": [calls_event(1, [rel])]})
        out, err, rc = self.vlte("voice", "dial", NUM, "--wait")
        self.assertEqual((norm_time(out), err, rc), (
            "call 1 MO dialing +33611223344\n"
            "HH:MM:SS call 1 MO released +33611223344 cause=16\n", "", 0))

    def test_bad_word_is_usage_error(self):
        srv = self.server("ue1")
        out, err, rc = self.vlte("data", "connect", "a b")
        self.assertEqual(rc, 2)
        self.assertEqual(srv.requests, [])

    def test_sms(self):
        srv = self.server("ue1", {
            "sms list": {"messages": [{"index": 0, "unread": True,
                                       "from": NUM, "time": "26/12/07,10:00:00+04"}]},
            "sms read 0": {"index": 0, "unread": True, "from": NUM,
                           "time": "t", "text": "hello\nworld"},
            "sms send +33611223344 a\\\\b\\nc d": {"mr": 7}})
        self.assertEqual(self.vlte("sms", "list"), (
            "0 unread from +33611223344 at 26/12/07,10:00:00+04\n", "", 0))
        self.assertEqual(self.vlte("sms", "read", "0"), (
            "0 from +33611223344 at t\nhello\nworld\n", "", 0))
        self.assertEqual(self.vlte("sms", "send", NUM, "a\\b\nc", "d"),
                         ("sent, mr 7\n", "", 0))
        self.assertEqual(srv.requests[-1], "sms send +33611223344 a\\\\b\\nc d")

    def test_sms_send_waits_beyond_45s(self):
        self.server("ue1", {"sms send +1 x": {"mr": 1}})
        seen = []
        real = ctl.Client.request_line

        def spy(self_, line, timeout=None):
            seen.append(timeout)
            return real(self_, line, timeout)
        with mock.patch.object(ctl.Client, "request_line", spy):
            self.assertEqual(self.vlte("sms", "send", "+1", "x")[2], 0)
        self.assertGreater(seen[-1], 45)

    def test_audio_uses_hello_path(self):
        self.server("ue1", hello={"audio_socket": "/x/audio.sock"})
        with mock.patch("vlte.audio.main", return_value=0) as m:
            out, err, rc = self.vlte("audio", "--tone", "1000", "--record", "r.wav")
        self.assertEqual(rc, 0, err)
        m.assert_called_once_with(["-s", "/x/audio.sock", "--tone", "1000",
                                   "--record", "r.wav"])
        with mock.patch("vlte.audio.main", return_value=0) as m:
            self.assertEqual(self.vlte("audio", "-s", "/y")[2], 2)
        m.assert_not_called()

    def test_audio_without_socket_exit_1(self):
        self.server("ue1")
        with mock.patch("vlte.audio.main", return_value=0) as m:
            out, err, rc = self.vlte("audio")
        self.assertEqual(rc, 1)
        self.assertIn("no audio socket", err)
        m.assert_not_called()


class Streaming(CliTest):
    def test_monitor_json_until_eof(self):
        evs = [{"event": "state", "seq": 1, "data": {"radio": {"on": False}}},
               calls_event(2, []), {"event": "sms", "seq": 3, "data": {"index": 4}}]
        self.server("ue1", after={"subscribe": evs + [DROP]})
        out, err, rc = self.vlte("monitor", "--json")
        self.assertEqual([json.loads(l) for l in out.splitlines()], evs)
        self.assertEqual(rc, 4)
        self.assertIn("closed", err)
        out, err, rc = self.vlte("monitor")
        self.assertEqual(norm_time(out), "HH:MM:SS state radio on=no\n"
                                         "HH:MM:SS no calls\n"
                                         "HH:MM:SS sms received, index 4\n")

    def test_monitor_ims_events(self):
        evs = [{"event": "ims", "seq": 1, "data": {
                    "type": "ims_registration", "registered": True,
                    "recovery_level": "none", "pcscf": "10.45.0.1"}},
               {"event": "ims", "seq": 2, "data": {"type": "aka_v1_only",
                                                   "count": 2}},
               {"event": "ims", "seq": 3, "data": {"type": "usim_state_io",
                                                   "count": 1}},
               {"event": "ims", "seq": 4, "data": {
                    "type": "ipsec", "state": "failed", "reason": "spi-clash",
                    "n_sets": 0, "rekeys": 1}}]
        self.server("ue1", after={"subscribe": evs + [DROP]})
        out, err, rc = self.vlte("monitor")
        self.assertEqual(norm_time(out).splitlines(), [
            "HH:MM:SS ims registered=yes recovery_level=none pcscf=10.45.0.1",
            "HH:MM:SS ims aka_v1_only count=2",
            "HH:MM:SS ims usim_state_io count=1",
            "HH:MM:SS ims ipsec state=failed reason=spi-clash n_sets=0 rekeys=1"
            " (the P-CSCF's SPIs clash with SPIs already in use)"])

    def test_voice_monitor_auto_answer(self):
        inc = {"id": 5, "state": "incoming", "direction": "mt", "number": NUM}
        srv = self.server("ue1", {"voice answer 5": {"id": 5}}, after={
            "subscribe": [{"event": "state", "seq": 1, "data": {}},
                          calls_event(2, [inc])],
            "voice answer 5": [DROP]})
        out, err, rc = self.vlte("voice", "monitor", "--auto-answer")
        self.assertEqual(norm_time(out), "no calls\n"
                                         "HH:MM:SS call 5 MT incoming +33611223344\n"
                                         "  auto-answer call 5: SUCCESS\n")
        self.assertIn("voice answer 5", srv.requests)

    def test_shell_legacy_grammar_script(self):
        """Task 1's shell script: the same lines as vlte-voice's golden."""
        dialing = {"id": 1, "state": "dialing", "direction": "mo", "number": NUM}
        active = dict(dialing, state="active")
        srv = self.server("ue1", {
            "subscribe": {"instance": "ue1", "seq": 0,
                          "voice": {"enabled": True, "calls": []}},
            "voice list": Seq([{"calls": []}, {"calls": [dialing]}]),
            "voice dial +33611223344": {"id": 1}},
            after={"voice dial +33611223344": [calls_event(1, [active])]})
        out, err, rc = self.vlte(
            "-i", "ue1", "shell",
            stdin="list\ndial +33611223344\nwait active 1 2\nquit\n")
        self.assertEqual(norm_time(out), "no calls\n"
                                         "no calls\n"
                                         "call 1 MO dialing +33611223344\n"
                                         "HH:MM:SS call 1 MO active +33611223344\n"
                                         "call 1 active\n")
        self.assertEqual((err, rc), ("", 0))
        self.assertEqual(srv.requests, ["subscribe", "voice list",
                                        "voice dial +33611223344", "voice list"])

    def test_shell_full_verbs_comments_and_first_error(self):
        srv = self.server("ue1", {"status": {"instance": "ue1"},
                                  "radio off": {}, "voice dtmf 1 # 100": {},
                                  "voice dial *31#0611223344": {"id": 4},
                                  "voice list": {"calls": []},
                                  "sms send +1 don't -x \\\\ # 1": {"mr": 2},
                                  "data connect": Err("busy", "in progress")})
        out, err, rc = self.vlte("shell", stdin=(
            "# a comment\nradio off  # trailing\n--json status\n"
            "dtmf 1 #\ndial *31#0611223344  # lab\n"
            "sms send +1 don't -x \\ # 1\n"
            "bogus\ndata connect\nstatus\n"))
        self.assertEqual(norm_time(out), "no calls\n"
                                         "radio off\n"
                                         '{"instance":"ue1"}\n'
                                         "sent #\n"
                                         "no calls\n"
                                         "sent, mr 2\n"
                                         "unknown command: bogus\n"
                                         "error: busy: in progress\n")
        self.assertEqual(rc, 1)
        self.assertEqual(srv.requests, ["subscribe", "radio off", "status",
                                        "voice dtmf 1 # 100",
                                        "voice dial *31#0611223344",
                                        "voice list",
                                        "sms send +1 don't -x \\\\ # 1",
                                        "data connect"])

    def test_client_poll_takes_a_whole_burst(self):
        srv = self.server("ue1")
        ev1 = {"event": "sms", "seq": 1, "data": {"index": 1}}
        ev2 = {"event": "sms", "seq": 2, "data": {"index": 2}}
        with ctl.Client(srv.path, timeout=2.0) as client:
            self.assertEqual(client.hello["instance"], "ue1")
            client.subscribe()
            self.assertEqual(client.poll(0), [])
            srv.push(ev1, ev2)                  # one send() for both
            self.assertEqual(client.poll(2.0), [ev1, ev2])
            self.assertFalse(client.pending())
            srv.push(ev1)
            self.assertEqual(client.poll(2.0), [ev1])

    def test_client_poll_keeps_a_malformed_line_error(self):
        """A bad line after an event, in one burst: the event comes out,
        the error is raised by the next poll() and pending() tells."""
        srv = self.server("ue1")
        ev1 = {"event": "sms", "seq": 1, "data": {"index": 1}}
        with ctl.Client(srv.path, timeout=2.0) as client:
            client.subscribe()
            srv.push(ev1, "[1]")                # valid JSON, not an object
            self.assertEqual(client.poll(2.0), [ev1])
            self.assertTrue(client.pending())
            with self.assertRaisesRegex(ctl.Unreachable, "malformed"):
                client.poll(0)
            self.assertFalse(client.pending())
            self.assertEqual(client.poll(0), [])  # the connection lives on

    def test_shell_prints_a_burst_without_more_input(self):
        """Two events in one send(), stdin open and silent: both print."""
        ev1 = {"event": "sms", "seq": 1, "data": {"index": 1}}
        ev2 = {"event": "sms", "seq": 2, "data": {"index": 2}}
        srv = self.server("ue1")
        proc = subprocess.Popen(
            [sys.executable, TOOL, "-i", "ue1", "shell"], stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            first = read_until(proc.stdout.fileno(), b"no calls\n", 5.0)
            deadline = time.monotonic() + 5.0
            while "subscribe" not in srv.requests and time.monotonic() < deadline:
                time.sleep(0.01)
            srv.push(ev1, ev2)
            out = read_until(proc.stdout.fileno(), b"index 2\n", 3.0)
            proc.stdin.close()
            rc = proc.wait(5)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
            for f in (proc.stdin, proc.stdout, proc.stderr):
                f.close()
        self.assertTrue(first.endswith(b"no calls\n"), first)
        self.assertEqual(norm_time(out.decode()),
                         "HH:MM:SS sms received, index 1\n"
                         "HH:MM:SS sms received, index 2\n")
        self.assertEqual(rc, 0)

    @unittest.skipUnless(HAVE_PTY, "no pty/termios here")
    def test_tty_shell_restores_terminal_on_daemon_eof(self):
        master, slave = os.openpty()
        self.addCleanup(os.close, master)
        self.addCleanup(os.close, slave)
        before = termios.tcgetattr(slave)
        self.assertTrue(before[3] & termios.ECHO and before[3] & termios.ICANON)
        srv = self.server("ue1")
        proc = subprocess.Popen([sys.executable, TOOL, "-i", "ue1", "shell"],
                                stdin=slave,
                                stdout=slave, stderr=slave,
                                start_new_session=True)
        out = read_until(master, b"> ", 5.0)       # at the readline prompt
        self.assertIn(b"> ", out)
        srv.drop()                                  # daemon EOF
        # Keep the pty drained while the shell exits, then stop and join the
        # reader before the cleanups close the master under it.
        stop_r, stop_w = os.pipe()
        self.addCleanup(os.close, stop_r)
        self.addCleanup(os.close, stop_w)

        def drain():
            while True:
                ready = select.select([master, stop_r], [], [], 3.0)[0]
                if not ready or stop_r in ready:
                    return
                try:
                    if not os.read(master, 4096):
                        return
                except OSError:
                    return

        reader = threading.Thread(target=drain)
        reader.start()
        try:
            self.assertEqual(proc.wait(5), 4)
        finally:
            os.write(stop_w, b"x")
            reader.join()
        after = termios.tcgetattr(slave)
        self.assertTrue(after[3] & termios.ECHO, "ECHO left off")
        self.assertTrue(after[3] & termios.ICANON, "ICANON left off")

    def test_shell_wait_timeout(self):
        self.server("ue1")
        out, err, rc = self.vlte("shell", stdin="wait active 1 0.2\n")
        self.assertEqual((out, rc), ("no calls\nerror: timeout waiting for active\n", 1))


EXPORT_KEY = "0x00112233445566778899aabbccddeeff01020304"
EXPORT_TEXT = ('"IPv4","10.45.0.2","10.0.0.1","0x00001000","AES-GCM with 16 octet '
               'ICV [RFC4106]","%s","NULL","","32-bit",""\n' % EXPORT_KEY) * 4
EXPORT_REPLY = {"format": "wireshark-esp_sa", "sa_count": 4, "esp_sa": EXPORT_TEXT}
EXPORT_CMD = "ims ipsec export wireshark"


class Export(CliTest):
    """vlte ims ipsec export --wireshark FILE (S3-32, S3-A3)."""

    def setUp(self):
        CliTest.setUp(self)
        self.out = os.path.join(self.tmp, "sa.uat")

    def test_cli_export_writes_the_lines_and_warns(self):
        srv = self.server("ue1", {EXPORT_CMD: EXPORT_REPLY})
        out, err, rc = self.vlte("ims", "ipsec", "export", "--wireshark", self.out)
        self.assertEqual(rc, 0, err)
        self.assertEqual(out, "%s: 4 security associations (Wireshark esp_sa)\n"
                         % self.out)
        self.assertEqual(err, "warning: %s lets anyone who reads it decrypt and "
                         "authenticate the captured IMS traffic\n" % self.out)
        with open(self.out) as f:
            self.assertEqual(f.read(), EXPORT_TEXT)
        self.assertEqual(srv.requests, [EXPORT_CMD])

    def test_cli_export_json_is_key_free(self):
        self.server("ue1", {EXPORT_CMD: EXPORT_REPLY})
        out, err, rc = self.vlte("--json", "ims", "ipsec", "export",
                                 "--wireshark", self.out)
        self.assertEqual(rc, 0, err)
        self.assertEqual(json.loads(out), {"file": self.out, "sa_count": 4,
                                           "format": "wireshark-esp_sa"})
        self.assertNotIn(EXPORT_KEY[2:], out + err)

    def test_cli_export_file_mode_0600_under_umask_000(self):
        self.server("ue1", {EXPORT_CMD: EXPORT_REPLY})
        old = os.umask(0)
        try:
            out, err, rc = self.vlte("ims", "ipsec", "export", "--wireshark", self.out)
        finally:
            os.umask(old)
        self.assertEqual(rc, 0, err)
        self.assertEqual(os.stat(self.out).st_mode & 0o7777, 0o600)

    def test_cli_export_file_mode_0600_under_umask_0222(self):
        """0600 whatever the umask: fchmod after the open."""
        self.server("ue1", {EXPORT_CMD: EXPORT_REPLY})
        old = os.umask(0o222)
        try:
            out, err, rc = self.vlte("ims", "ipsec", "export", "--wireshark", self.out)
        finally:
            os.umask(old)
        self.assertEqual(rc, 0, err)
        self.assertEqual(os.stat(self.out).st_mode & 0o7777, 0o600)

    def test_cli_export_created_0600_and_fsynced(self):
        """The file is 0600 from its open (no window at the umask's mode)
        and fsync'ed before vlte reports it written."""
        self.server("ue1", {EXPORT_CMD: EXPORT_REPLY})
        real_open, real_fsync = os.open, os.fsync
        opens, syncs = [], []

        def spy_open(path, flags, mode=0o777, *a, **kw):
            fd = real_open(path, flags, mode, *a, **kw)
            if path == self.out:
                opens.append((flags, mode, fd))
            return fd

        def spy_fsync(fd):
            syncs.append(fd)
            return real_fsync(fd)

        with mock.patch.object(os, "open", spy_open), \
                mock.patch.object(os, "fsync", spy_fsync):
            out, err, rc = self.vlte("ims", "ipsec", "export", "--wireshark", self.out)
        self.assertEqual(rc, 0, err)
        self.assertEqual(len(opens), 1)
        flags, mode, fd = opens[0]
        self.assertEqual(mode, 0o600)
        for f in (os.O_WRONLY, os.O_CREAT, os.O_EXCL, os.O_NOFOLLOW,
                  getattr(os, "O_CLOEXEC", 0)):
            self.assertEqual(flags & f, f)
        self.assertFalse(flags & os.O_TRUNC)
        self.assertIn(fd, syncs)

    def test_cli_export_fd_held_until_removed(self):
        """On failure the file is compared and unlinked while vlte still
        holds it open: its inode cannot be reused by another file in
        between."""
        from vlte import cli
        self.server("ue1", {EXPORT_CMD: Err("not_found", "no set")})
        real_open, real_close, real_unlink = os.open, os.close, os.unlink
        events, fds = [], []

        def spy_open(path, flags, mode=0o777, *a, **kw):
            fd = real_open(path, flags, mode, *a, **kw)
            if path == self.out:
                fds.append(fd)
            return fd

        def spy_close(fd):
            if fd in fds:
                events.append("close")
            return real_close(fd)

        def spy_unlink(path, *a, **kw):
            if path == self.out:
                events.append("unlink")
            return real_unlink(path, *a, **kw)

        with mock.patch.object(os, "open", spy_open), \
                mock.patch.object(os, "close", spy_close), \
                mock.patch.object(os, "unlink", spy_unlink):
            out, err, rc = self.vlte("ims", "ipsec", "export", "--wireshark", self.out)
        self.assertEqual(rc, 1)
        self.assertFalse(os.path.lexists(self.out))
        self.assertEqual(events, ["unlink", "close"])

    def test_cli_export_failure_never_removes_a_replacement(self):
        """On failure, only the file vlte created is removed: one put at
        FILE in between by someone else stays."""
        from vlte import cli
        self.server("ue1", {EXPORT_CMD: EXPORT_REPLY})

        def replacing_write(fd, data):
            os.unlink(self.out)
            with open(self.out, "w") as f:
                f.write("someone else\n")
            raise OSError(5, "Input/output error")

        with mock.patch.object(cli, "_write_secret", replacing_write):
            out, err, rc = self.vlte("ims", "ipsec", "export", "--wireshark", self.out)
        self.assertEqual(rc, 1)
        with open(self.out) as f:
            self.assertEqual(f.read(), "someone else\n")

    def test_cli_export_refuses_existing_file_untouched(self):
        srv = self.server("ue1", {EXPORT_CMD: EXPORT_REPLY})
        with open(self.out, "w") as f:
            f.write("mine\n")
        os.chmod(self.out, 0o644)
        out, err, rc = self.vlte("ims", "ipsec", "export", "--wireshark", self.out)
        self.assertEqual((out, rc), ("", 1))
        self.assertIn("already exists", err)
        with open(self.out) as f:
            self.assertEqual(f.read(), "mine\n")
        self.assertEqual(os.stat(self.out).st_mode & 0o7777, 0o644)
        # The open comes first: the daemon was never asked for the keys.
        self.assertNotIn(EXPORT_CMD, srv.requests)

    def test_cli_export_refuses_symlink(self):
        srv = self.server("ue1", {EXPORT_CMD: EXPORT_REPLY})
        target = os.path.join(self.tmp, "target")
        with open(target, "w") as f:
            f.write("target\n")
        os.symlink(target, self.out)
        out, err, rc = self.vlte("ims", "ipsec", "export", "--wireshark", self.out)
        self.assertEqual((out, rc), ("", 1))
        with open(target) as f:
            self.assertEqual(f.read(), "target\n")
        self.assertTrue(os.path.islink(self.out))
        # Dangling: never created through the link.
        dangling = os.path.join(self.tmp, "dangling")
        missing = os.path.join(self.tmp, "missing")
        os.symlink(missing, dangling)
        out, err, rc = self.vlte("ims", "ipsec", "export", "--wireshark", dangling)
        self.assertEqual((out, rc), ("", 1))
        self.assertFalse(os.path.lexists(missing))
        self.assertTrue(os.path.islink(dangling))
        self.assertNotIn(EXPORT_CMD, srv.requests)

    def test_cli_export_write_error_removes_file(self):
        from vlte import cli
        self.server("ue1", {EXPORT_CMD: EXPORT_REPLY})
        seen = []

        def failing_write(fd, data):
            seen.append(data)
            os.write(fd, bytes(data[:10]))
            raise OSError(28, "No space left on device")

        with mock.patch.object(cli, "_write_secret", failing_write):
            out, err, rc = self.vlte("ims", "ipsec", "export", "--wireshark", self.out)
        self.assertEqual((out, rc), ("", 1))
        self.assertIn("No space left on device", err)
        self.assertFalse(os.path.lexists(self.out))
        # The reply's bytearray was zeroed.
        self.assertEqual(len(seen), 1)
        self.assertTrue(len(seen[0]) > 0 and not any(seen[0]))

    def test_cli_export_bytearray_zeroed_after_write(self):
        from vlte import cli
        self.server("ue1", {EXPORT_CMD: EXPORT_REPLY})
        seen = []
        real = cli._write_secret

        def spy(fd, data):
            seen.append(data)
            real(fd, data)

        with mock.patch.object(cli, "_write_secret", spy):
            out, err, rc = self.vlte("ims", "ipsec", "export", "--wireshark", self.out)
        self.assertEqual(rc, 0, err)
        self.assertEqual(len(seen), 1)
        self.assertIsInstance(seen[0], bytearray)
        self.assertEqual(len(seen[0]), len(EXPORT_TEXT))
        self.assertFalse(any(seen[0]))

    def test_cli_export_daemon_refusal_removes_empty_file(self):
        for code in ("permission_denied", "not_supported", "not_found"):
            self.server("ue1", {EXPORT_CMD: Err(code, code)})
            out, err, rc = self.vlte("-i", "ue1", "ims", "ipsec", "export",
                                     "--wireshark", self.out)
            self.assertEqual((out, err, rc), ("", "error: %s: %s\n" % (code, code), 1))
            self.assertFalse(os.path.lexists(self.out))
        # No answer at all: removed too.
        self.server("ue2", {EXPORT_CMD: DROP})
        out, err, rc = self.vlte("-i", "ue2", "ims", "ipsec", "export",
                                 "--wireshark", self.out)
        self.assertEqual(rc, 4)
        self.assertFalse(os.path.lexists(self.out))

    def test_cli_export_usage(self):
        self.server("ue1", {EXPORT_CMD: EXPORT_REPLY})
        out, err, rc = self.vlte("ims", "ipsec", "export")
        self.assertEqual(rc, 2)
        out, err, rc = self.vlte("ims", "ipsec", "status", "--wireshark", self.out)
        self.assertEqual(rc, 2)
        self.assertFalse(os.path.lexists(self.out))

    def test_cli_concurrent_exports_same_path(self):
        """Two processes: exactly one writes the file, whole; the other
        fails without asking the daemon and leaves the winner's file."""
        srv = self.server("ue1", {EXPORT_CMD: EXPORT_REPLY})
        procs = [subprocess.Popen([sys.executable, TOOL, "-i", "ue1", "ims", "ipsec",
                                   "export", "--wireshark", self.out],
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                 for _ in range(2)]
        res = []
        for p in procs:
            o, e = p.communicate(timeout=20)
            res.append((p.returncode, o, e))
        self.assertEqual(sorted(r[0] for r in res), [0, 1], res)
        loser = [r for r in res if r[0] == 1][0]
        self.assertIn(b"already exists", loser[2])
        with open(self.out) as f:
            self.assertEqual(f.read(), EXPORT_TEXT)
        self.assertEqual(srv.requests.count(EXPORT_CMD), 1)


class DeviceMode(unittest.TestCase):
    def test_device_mode_is_legacy(self):
        calls = call_list([(2, 0, False, 0, NUM), (3, 4, True, 0, "")])
        with FakeModem({(VOICE_UUID, 6): (0, calls)}) as modem:
            out, err, rc = run_tool(TOOL, ["--device", "/dev/cdc-wdm0",
                                           "voice", "list"])
        self.assertEqual(out, "call 2 MO active +33611223344\n"
                              "call 3 MT incoming (unknown)\n")
        self.assertEqual((err, rc), ("", 0))
        self.assertEqual(modem.commands, [(VOICE_UUID, 6, False, b"")])

    def test_device_mode_dtmf_and_status_error(self):
        with FakeModem({(VOICE_UUID, 5): (0, b"")}) as modem:
            out, err, rc = run_tool(TOOL, ["-d", "/dev/cdc-wdm1", "voice",
                                           "dtmf", "1", "12", "--ms", "10"])
        self.assertEqual((out, err, rc), ("sent 12\n", "", 0))
        self.assertEqual(modem.commands, [
            (VOICE_UUID, 5, True, struct.pack("<III", 1, 0x31, 10)),
            (VOICE_UUID, 5, True, struct.pack("<III", 1, 0x32, 10))])
        with FakeModem({(VOICE_UUID, 6): (7, b"")}):
            out, err, rc = run_tool(TOOL, ["--device", "/dev/cdc-wdm0",
                                           "voice", "list"])
        self.assertEqual((out, err, rc),
                         ("", "error: CALL_LIST: NOT_REGISTERED\n", 1))

    def test_device_mode_voice_only(self):
        out, err, rc = run_tool(TOOL, ["--device", "/dev/cdc-wdm0", "status"])
        self.assertEqual(rc, 2)
        self.assertIn("MBIM", err)

    def test_help_documents_mbim_path(self):
        res = subprocess.run([sys.executable, TOOL, "--help"],
                             capture_output=True, text=True, cwd="/")
        self.assertEqual(res.returncode, 0)
        self.assertIn("--device", res.stdout)
        self.assertIn("legacy MBIM path", res.stdout)


if __name__ == "__main__":
    unittest.main()
