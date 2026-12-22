"""tools/bench/vlte-bench: what it makes of the control socket's `stats` and
of per-thread samples, without a daemon (Linux's /proc is not read)."""

import importlib.machinery
import importlib.util
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
BENCH = os.path.join(HERE, "..", "..", "tools", "bench", "vlte-bench")


def load():
    loader = importlib.machinery.SourceFileLoader("vlte_bench", BENCH)
    spec = importlib.util.spec_from_loader("vlte_bench", loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


bench = load()

BIG = 2 ** 33       # a counter that a 32-bit reader would lose


def stats(loops, ev, dl, bs, still=0):
    return {"loops": loops, "by_event": ev, "by_deadline": dl,
            "by_backstop": bs, "still_progressing": still,
            "progress_size": 304, "context_size": 571080}


class FakeCtl:
    def __init__(self, reply):
        self.reply = reply
        self.sent = []

    def send(self, line):
        self.sent.append(line)
        return len(self.sent)

    def recv(self, rid):
        return self.reply


class StatsSampleTest(unittest.TestCase):
    def test_no_control_socket_no_sample(self):
        self.assertIsNone(bench.stats_sample(None))
        self.assertIsNone(bench.stats_sample([]))

    def test_every_instance_asked_and_stamped_in_order(self):
        ctls = [FakeCtl({"ok": True, "result": stats(BIG, 1, 2, 3)})
                for _ in range(3)]
        out = bench.stats_sample(ctls)
        self.assertEqual([c.sent for c in ctls], [["stats"]] * 3)
        self.assertEqual([o["loops"] for o in out], [BIG] * 3)
        ts = [o["t"] for o in out]
        self.assertEqual(ts, sorted(ts))
        # The reply of the control socket is not modified.
        self.assertNotIn("t", ctls[0].reply["result"])

    def test_error_reply_raises(self):
        ctls = [FakeCtl({"ok": False, "error": {"code": "not_supported"}})]
        with self.assertRaises(RuntimeError):
            bench.stats_sample(ctls)


class WakeWindowTest(unittest.TestCase):
    def test_per_minute_rates_and_sizes(self):
        a = dict(stats(BIG, BIG - 10, 4, 6, 1), t=100.0)
        b = dict(stats(BIG + 120, BIG - 10, 4, 126, 1), t=160.0)
        w = bench.wake_window(a, b)
        self.assertEqual(w["loops_per_min"], 120.0)
        self.assertEqual(w["by_backstop_per_min"], 120.0)
        self.assertEqual(w["by_event_per_min"], 0.0)
        self.assertEqual(w["still_progressing"], 0)
        self.assertEqual((w["progress_size"], w["context_size"]),
                         (304, 571080))

    def test_a_missing_sample_gives_none(self):
        self.assertIsNone(bench.wake_window(None, {"t": 1.0}))
        self.assertIsNone(bench.wake_window({"t": 1.0}, None))


def task(name, vcs, nvcs=0, ns=0):
    return {"name": name, "utime": 0, "stime": 0, "vcs": vcs, "nvcs": nvcs,
            "oncpu_ns": ns}


def proc(t, tasks):
    return {"t": t, "tasks": dict(enumerate(tasks, 100)), "utime": 0,
            "stime": 0, "rss_kib": 4000, "threads": len(tasks), "fds": 10,
            "pss_kib": 3000}


class WindowTest(unittest.TestCase):
    def test_voluntary_switches_per_minute_by_thread_name(self):
        a = proc(0.0, [task("vlte-engine", 10, 1), task("vlte-ims", 4),
                       task("vlte-ctl", 5)])
        b = proc(60.0, [task("vlte-engine", 70, 3), task("vlte-ims", 4),
                        task("vlte-ctl", 9)])
        w = bench.window(1, a, b)
        # Only the voluntary part: the non-voluntary 2 are not in it.
        self.assertEqual(w["vcs_per_min"]["vlte-engine"], 60.0)
        # A thread that never blocked in the window is a real zero.
        self.assertEqual(w["vcs_per_min"]["vlte-ims"], 0.0)
        self.assertEqual(w["cs_per_s"], (62 + 0 + 4) / 60.0)

    def test_a_thread_missing_at_one_end_is_not_a_zero(self):
        a = proc(0.0, [task("vlte-engine", 10)])
        b = proc(60.0, [task("vlte-engine", 70), task("vlte-ims", 3)])
        w = bench.window(1, a, b)
        self.assertIsNone(w["vcs_per_min"]["vlte-ims"])
        self.assertEqual(w["partial_threads"], 1)

    def test_summary_medians_over_instances(self):
        def win(vcs_engine, loops):
            a = proc(0.0, [task("vlte-engine", 0), task("vlte-ims", 0)])
            b = proc(60.0, [task("vlte-engine", vcs_engine),
                            task("vlte-ims", 0)])
            sa = dict(stats(0, 0, 0, 0), t=0.0)
            sb = dict(stats(loops, 0, 0, loops), t=60.0)
            return bench.window(1, a, b, sa, sb)

        windows = [[win(60, 60), win(120, 120), win(90, 90)]]
        s = bench.summarize(windows, [])
        self.assertEqual(s["wake"]["vlte-engine vcs/min"]["median"], 90.0)
        self.assertEqual(s["wake"]["vlte-ims vcs/min"]["median"], 0.0)
        self.assertEqual(s["wake"]["by_backstop/min"]["max"], 120.0)
        self.assertEqual(s["progress_size"], 304)
        self.assertEqual(s["still_progressing"], 0)


def ue(imsi="208010123456789", refresh_s=(), registers=None, ok_sent=None,
       base=1000.0, challenges=0, esp_in=0, esp_out=0):
    """One fake_core UE entry; refresh_s are seconds on the bench clock.
    With challenges, that many more REGISTERs (the legs answering them)."""
    r = [int(t * 1000) for t in refresh_s]
    n = 1 + len(r) + challenges if registers is None else registers
    return {"imsi": imsi, "registers": n, "initial": 1,
            "refreshes": len(r), "deregisters": 0,
            "ok_sent": n - challenges if ok_sent is None else ok_sent,
            "challenges": challenges, "esp_in": esp_in, "esp_out": esp_out,
            "first_ms": int(base * 1000), "last_ms": r[-1] if r else
            int(base * 1000), "refresh_ms": r}


def ims_stats(*ues, expires=120):
    return {"ims_expires": expires, "ues": list(ues)}


def check(stats, t0=1000.0, t1=1600.0, expires=120, cap=None, warn=(),
          registered=(True,), ipsec=False):
    return bench.check_ims(stats, int(t0 * 1000), int(t1 * 1000), expires,
                           cap, list(warn), list(registered), ipsec=ipsec)


class RefreshPolicyTest(unittest.TestCase):
    def test_refresh_interval_matches_c_policy(self):
        for exp, want in ((600000, 599400), (1201, 601), (1200, 600),
                          (120, 60), (121, 61)):
            self.assertEqual(bench.refresh_interval(exp), want, exp)

    def test_cap_only_lowers(self):
        self.assertEqual(bench.refresh_interval(600000, 300), 300)
        self.assertEqual(bench.refresh_interval(120, 300), 60)

    def test_refresh_bounds(self):
        self.assertEqual(bench.refresh_bounds(60, 600), (9, 11))
        self.assertEqual(bench.refresh_bounds(599400, 600), (0, 1))


class CheckImsTest(unittest.TestCase):
    GOOD = [1050 + 60 * i for i in range(10)]     # 1050 .. 1590

    def test_clean_run_passes(self):
        self.assertEqual(check(ims_stats(ue(refresh_s=self.GOOD))), [])

    def test_passes_clean_9_and_11(self):
        nine = [1060 + 60 * i for i in range(9)]       # 1060 .. 1540
        eleven = [1001 + 59.9 * i for i in range(11)]  # 1001 .. 1599.9
        self.assertEqual(check(ims_stats(ue(refresh_s=nine))), [])
        self.assertEqual(check(ims_stats(ue(refresh_s=eleven))), [])

    def test_flags_missing_refresh(self):
        gap = [1050, 1110, 1180, 1240, 1300, 1360, 1420, 1480, 1540, 1600]
        out = check(ims_stats(ue(refresh_s=gap)))
        self.assertTrue(any("apart" in m for m in out), out)

    def test_flags_too_few_refreshes(self):
        out = check(ims_stats(ue(refresh_s=self.GOOD[:5])))
        self.assertTrue(any("refreshes" in m for m in out), out)

    def test_flags_late_first_refresh(self):
        late = [1100 + 60 * i for i in range(9)]     # first 100 s after t0
        out = check(ims_stats(ue(refresh_s=late)))
        self.assertTrue(any("first refresh" in m for m in out), out)

    def test_flags_unsent_ok(self):
        out = check(ims_stats(ue(refresh_s=self.GOOD, ok_sent=9)))
        self.assertTrue(any("ok_sent" in m for m in out), out)

    def test_flags_warn_line(self):
        for line in ("W IMS REGISTER rejected (status 403), retry later",
                     "W IMS SIP REGISTER could not be sent"):
            out = check(ims_stats(ue(refresh_s=self.GOOD)), warn=[line])
            self.assertTrue(any("WARN" in m for m in out), out)

    def test_flags_unregistered(self):
        out = check(ims_stats(ue(refresh_s=self.GOOD)), registered=[False])
        self.assertTrue(any("registered" in m for m in out), out)

    def test_long_lifetime_needs_no_refresh(self):
        s = ims_stats(ue(), expires=600000)
        self.assertEqual(check(s, expires=600000), [])

    def test_challenges_are_answers(self):
        """With IMS AKA, a REGISTER gets a 200 or a 401: the 401s count as
        answers, and the legs answering them are no refreshes."""
        u = ue(refresh_s=self.GOOD, challenges=1, esp_in=11, esp_out=11)
        self.assertEqual(check(ims_stats(u), ipsec=True), [])
        self.assertEqual(check(ims_stats(u)), [])

    def test_flags_unanswered_with_challenges(self):
        u = ue(refresh_s=self.GOOD, challenges=1, esp_in=11, esp_out=11)
        u["registers"] += 1                 # one REGISTER got a 403
        out = check(ims_stats(u), ipsec=True)
        self.assertTrue(any("ok_sent" in m for m in out), out)

    def test_ipsec_run_flags_unprotected_registration(self):
        """A registered-ipsec run whose UE got no 401 or no ESP registered
        some other way: flagged."""
        for u in (ue(refresh_s=self.GOOD, esp_in=11, esp_out=11),
                  ue(refresh_s=self.GOOD, challenges=1)):
            out = check(ims_stats(u), ipsec=True)
            self.assertTrue(any("IPsec" in m for m in out), out)

    def test_truncated_log_is_reported(self):
        u = ue(refresh_s=self.GOOD)
        u["refreshes"] = 70
        out = check(ims_stats(u))
        self.assertTrue(any("log" in m for m in out), out)


class ImsMetaTest(unittest.TestCase):
    """What a run with --ims-expires records in its meta."""

    def meta(self, stats):
        return bench.ims_meta(stats, 1000 * 1000, 1600 * 1000, 120, None,
                              [], [True])

    def test_raw_stats_kept(self):
        raw = ims_stats(ue(refresh_s=CheckImsTest.GOOD))
        m = self.meta(raw)
        self.assertEqual(m["ims_stats"], raw)
        u = m["ims_stats"]["ues"][0]
        self.assertEqual((u["registers"], u["ok_sent"]), (11, 11))
        self.assertEqual(len(u["refresh_ms"]), 10)
        self.assertEqual(m["ims_refreshes"], 10)
        self.assertEqual(m["measured_s"], 600.0)
        self.assertEqual(m["ims_check"], {"ok": True, "failures": [],
                                          "interval_s": 60})
        json.dumps(m)

    def test_no_stats_file(self):
        m = self.meta(None)
        self.assertIsNone(m["ims_stats"])
        self.assertEqual(m["ims_check"]["failures"],
                         ["fake_core wrote no stats file"])
        self.assertNotIn("ims_refreshes", m)


class ArgsTest(unittest.TestCase):
    def run_bench(self, *args):
        return subprocess.run([sys.executable, BENCH, "run", *args],
                              capture_output=True, text=True, timeout=30)

    def test_historical_needs_ims_expires(self):
        r = self.run_bench("--profile", "registered", "--historical",
                           "/nonexistent.json")
        self.assertEqual(r.returncode, 2)
        self.assertIn("--historical needs --ims-expires", r.stderr)


class RegisteredIpsecProfileTest(unittest.TestCase):
    def conf(self, prof):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "b.conf")
            bench.write_conf(path, prof, 1000, 2000, "warn", index=1)
            with open(path) as f:
                return f.read()

    def test_bench_profile_registered_ipsec_conf(self):
        text = self.conf("registered-ipsec")
        ims = re.search(r"^\[ims\]\n((?:[^\[].*\n)*)", text, re.M).group(1)
        self.assertIn("enabled=true\n", ims)
        self.assertIn("ipsec=required\n", ims)
        self.assertIn("[voice]\nenabled=true", text)
        self.assertIn("imsi=%s\n" % bench.imsi_for(1), text)
        # The historical profile is unchanged: no ipsec key at all.
        self.assertNotIn("ipsec", self.conf("registered"))

    def test_core_argv_per_registrar(self):
        def argv(prof, plain=False, expires=None):
            a = types.SimpleNamespace(profile=prof, fake_core="fc", core_cmd=None,
                                      ims_expires=expires, ims_plain_200=plain)
            return bench.core_argv(a, 4997, "/s.json")
        self.assertEqual(argv("registered"),
                         ["fc", "-q", "-p", "4997", "--stats-file", "/s.json"])
        self.assertEqual(argv("registered-ipsec", expires=20)[-3:],
                         ["--ims-expires", "20", "--ims-ipsec"])
        self.assertIn("--ims-plain-200", argv("registered-ipsec", plain=True))
        self.assertNotIn("--ims-ipsec", argv("registered-ipsec", plain=True))

    def test_plain_200_needs_registered_ipsec(self):
        r = ArgsTest.run_bench(self, "--profile", "registered", "--ims-plain-200")
        self.assertEqual(r.returncode, 2)
        self.assertIn("--ims-plain-200 needs --profile registered-ipsec", r.stderr)
        r = ArgsTest.run_bench(self, "--profile", "registered-ipsec", "--ims-plain-200",
                               "--ims-expires", "20")
        self.assertEqual(r.returncode, 2)
        self.assertIn("--ims-plain-200 never registers", r.stderr)


def ims_status(registered=False, state="failed", reason="unprotected-ok",
               next_ms=37817):
    st = {"enabled": True, "pdu_active": True, "registered": registered,
          "ipsec": {"mode": "required", "state": state, "reason": reason,
                    "n_sets": 0}}
    if next_ms is not None:
        st["next_attempt_in_ms"] = next_ms
    return st


class NeverRegisteredCheckTest(unittest.TestCase):
    """--ims-plain-200: required against the plain registrar."""

    def plain_ue(self, registers=2):
        return dict(ue(registers=registers, ok_sent=registers), initial=registers)

    def test_clean_plain_200_run_passes(self):
        self.assertEqual(bench.check_never_registered(
            ims_stats(self.plain_ue(), self.plain_ue(3)), [ims_status(), ims_status()]), [])

    def test_flags_registered(self):
        out = bench.check_never_registered(ims_stats(self.plain_ue()),
                                           [ims_status(registered=True)])
        self.assertTrue(any("registered" in m for m in out), out)

    def test_flags_other_reason_or_state(self):
        for st in (ims_status(reason="no-server"), ims_status(state="established")):
            out = bench.check_never_registered(ims_stats(self.plain_ue()), [st])
            self.assertTrue(any("unprotected-ok" in m for m in out), out)

    def test_flags_no_backoff(self):
        out = bench.check_never_registered(ims_stats(self.plain_ue()),
                                           [ims_status(next_ms=None)])
        self.assertTrue(any("backoff" in m for m in out), out)

    def test_flags_challenge_or_single_register(self):
        u = self.plain_ue()
        u["challenges"] = 1
        out = bench.check_never_registered(ims_stats(u), [ims_status()])
        self.assertTrue(any("401" in m for m in out), out)
        out = bench.check_never_registered(ims_stats(self.plain_ue(1)), [ims_status()])
        self.assertTrue(any("new Call-ID" in m for m in out), out)


ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
LIVE_BINS = [os.path.join(ROOT, p) for p in ("tests/virtuallte-test", "tests/virtuallte-usim-test",
                                             "tools/bench/fake_core", "tools/vlte")]


@unittest.skipUnless(sys.platform.startswith("linux"), "the bench reads /proc (Linux)")
@unittest.skipUnless(all(os.access(p, os.X_OK) for p in LIVE_BINS),
                     "needs tests/virtuallte-test, tests/virtuallte-usim-test and "
                     "tools/bench/fake_core built")
class RegisteredIpsecLiveTest(unittest.TestCase):
    """Real daemons against fake_core, as the bench runs them, on USIM states
    in a scratch registry: the test admin (VLTE_USIM_ADMIN, the USIM path
    seam of the test daemon) and the bench's root calls run as the user
    (as_root patched), so nothing outside the scratch directory is written."""

    def run_live(self, *extra):
        d = tempfile.mkdtemp(prefix="vlte-bench-live-")
        self.addCleanup(shutil.rmtree, d, True)
        for sub in ("usim", "xdg"):
            os.mkdir(os.path.join(d, sub), 0o700)
        out = os.path.join(d, "run.json")
        argv = ["vlte-bench", "run", "--profile", "registered-ipsec", "--instances", "2",
                "--warmup", "1", "--repeat", "1", "--rtt-samples", "2", "--cli-samples", "1",
                "--daemon", LIVE_BINS[0], "--fake-core", LIVE_BINS[2], "--cli", LIVE_BINS[3],
                "--json", out] + list(extra)
        env = {"VLTE_USIM_ADMIN": LIVE_BINS[1], "VLTE_USIM_TEST_ROOT": os.path.join(d, "usim"),
               "XDG_STATE_HOME": os.path.join(d, "xdg"), "TMPDIR": d}
        import contextlib
        import io
        buf = io.StringIO()
        old_term = signal_getsig()
        try:
            with mock.patch.object(bench.sys, "argv", argv), \
                    mock.patch.object(bench, "as_root", lambda a: list(a)), \
                    mock.patch.dict(os.environ, env), \
                    mock.patch.object(bench.tempfile, "tempdir", d), \
                    contextlib.redirect_stdout(buf):
                rc = bench.main()
        finally:
            signal_restore(old_term)
        with open(out) as f:
            meta = json.load(f)["meta"]
        return rc, meta, buf.getvalue()

    def test_bench_registered_ipsec_registers(self):
        rc, meta, report = self.run_live("--duration", "25", "--ims-expires", "20")
        self.assertEqual(meta["ims_check"]["failures"], [], report)
        self.assertEqual(rc, 0, report)
        self.assertEqual(meta["usim"]["provisioned"], 2)
        ues = meta["ims_stats"]["ues"]
        self.assertEqual(len(ues), 2)
        # Fresh USIM states and one SEQ per subscriber for NAS and IMS: no
        # resynchronisation, one challenge per UE (an IMS counter of its
        # own would have its first 401 answered by an AUTS, then a second).
        self.assertEqual(meta["nas_resync"], 0)
        for u in ues:
            self.assertEqual(u["challenges"], 1, u)
            self.assertGreaterEqual(u["esp_in"], u["ok_sent"], u)
            self.assertGreaterEqual(u["refreshes"], 1, u)

    def test_bench_required_against_plain_registrar_never_registers(self):
        rc, meta, report = self.run_live("--duration", "3", "--ims-plain-200")
        self.assertEqual(meta["ims_check"]["failures"], [], report)
        self.assertEqual(rc, 0, report)
        self.assertEqual(len(meta["ims_status"]), 2)
        for st in meta["ims_status"]:
            self.assertIs(st["registered"], False)
            self.assertEqual((st["ipsec"]["state"], st["ipsec"]["reason"]),
                             ("failed", "unprotected-ok"))
            self.assertGreater(st["next_attempt_in_ms"], 0)
        for u in meta["ims_stats"]["ues"]:
            self.assertEqual(u["challenges"], 0)
            self.assertGreaterEqual(u["initial"], 2)


def signal_getsig():
    import signal
    return signal.getsignal(signal.SIGTERM)


def signal_restore(h):
    import signal
    signal.signal(signal.SIGTERM, h)


class WarnRegexTest(unittest.TestCase):
    def test_warn_regex_matches_real_format(self):
        # The literal formats of ims_registration.c and ims_service.c.
        lines = [
            "IMS REGISTER %s (status %d), retry later" % ("rejected", 403),
            "IMS REGISTER %s (status %d), retry later" % ("unanswered", 0),
            "IMS SIP %s could not be sent" % "REGISTER (authorized)",
        ]
        for line in lines:
            self.assertTrue(bench.WARN_RE.search(line), line)
        self.assertFalse(bench.WARN_RE.search("IMS REGISTER accepted"))


def thread_window(cpu, vcs=0.0):
    a = proc(0.0, [task("vlte-engine", 0), task("vlte-ims", 0)])
    b = proc(10.0, [task("vlte-engine", 0),
                    task("vlte-ims", int(vcs * 10), 0, int(cpu * 1e8))])
    return bench.window(1, a, b)


class ImsSummaryTest(unittest.TestCase):
    def test_ims_thread_summary(self):
        windows = [[thread_window(2.0), thread_window(4.0)],
                   [thread_window(4.0), thread_window(8.0)]]
        s = bench.summarize(windows, [])
        self.assertAlmostEqual(s["ims_thread_cpu_pct"]["mean"], 4.5)
        self.assertAlmostEqual(s["ims_thread_cpu_pct"]["max"], 6.0)

    def test_no_ims_thread_no_report(self):
        a = proc(0.0, [task("vlte-engine", 0)])
        w = bench.window(1, a, proc(10.0, [task("vlte-engine", 5)]))
        self.assertIsNone(bench.summarize([[w]], [])["ims_thread_cpu_pct"])


def run_record(n, cpu, vcs, refreshes=0, backstop=1000, seconds=600):
    return {"meta": {"instances": n, "backstop_ms": backstop,
                     "measured_s": seconds, "ims_refreshes": refreshes},
            "summary": {"ims_thread_cpu_pct": {"mean": cpu, "max": cpu},
                        "ims_thread_vcs_per_min": vcs}}


class RefreshCostTest(unittest.TestCase):
    def test_refresh_cost(self):
        hist = run_record(2, 0.10, 6.0)
        ref = run_record(2, 0.12, 8.0, refreshes=20)
        c = bench.refresh_cost(ref, hist)
        # 2 instances x 10 min x 2 extra wakes/min = 40 over 20 refreshes.
        self.assertAlmostEqual(c["wakes_per_refresh"], 2.0)
        # 0.02 % of 600 s x 2 instances = 0.24 s = 240 ms over 20.
        self.assertAlmostEqual(c["cpu_ms_per_refresh"], 12.0)

    def test_mismatched_runs_refused(self):
        with self.assertRaises(ValueError):
            bench.refresh_cost(run_record(2, 0, 0, 5), run_record(3, 0, 0))
        with self.assertRaises(ValueError):
            bench.refresh_cost(run_record(2, 0, 0, 5),
                               run_record(2, 0, 0, backstop=0))
        with self.assertRaises(ValueError):
            bench.refresh_cost(run_record(2, 0, 0, 0), run_record(2, 0, 0))


class InstanceIdentityTest(unittest.TestCase):
    def test_bench_instances_distinct_imsi(self):
        with tempfile.TemporaryDirectory() as d:
            imsis = []
            for k in range(3):
                path = os.path.join(d, "b%d.conf" % k)
                bench.write_conf(path, "registered", 1000 + k, 2000, "warn",
                                 index=k)
                with open(path) as f:
                    imsis.append(re.search(r"^imsi=(\d+)$", f.read(),
                                           re.M).group(1))
        self.assertEqual(len(set(imsis)), 3)
        self.assertEqual({i[:5] for i in imsis}, {"20801"})
        self.assertEqual({len(i) for i in imsis}, {15})
        self.assertEqual(imsis[0], bench.SIM["imsi"])


class ProductionPathsTest(unittest.TestCase):
    """S3-5d: vlte-bench passes no path override (S3-B5: no bench exception
    in production code). Its daemons open the USIM state as any instance
    does: the canonical registry and locks, and the state directory of the
    instance (instance_state_dir), so an unprovisioned bench instance does
    not register."""

    def test_bench_uses_production_paths(self):
        with tempfile.TemporaryDirectory() as d:
            for prof in ("radio-off", "radio-on", "registered", "registered-ipsec",
                         "audio"):
                path = os.path.join(d, prof + ".conf")
                bench.write_conf(path, prof, 1000, 2000, "warn", index=1)
                with open(path) as f:
                    text = f.read()
                for word in ("state_dir", "registry", "lock"):
                    self.assertNotIn(word, text, prof)
        with open(BENCH) as f:
            src = f.read()
        for word in ("STATE_DIRECTORY", "state_dir =", "state_dir=",
                     "usim-registry", "usim_registry", "usim-locks",
                     "/run/virtuallte-usim",
                     "USIM_STATE_TESTING", "registry_dir", "lock_dir"):
            self.assertNotIn(word, src)
        # XDG_STATE_HOME is read (the instance's own state directory, where
        # root provisions it: review I-2), never set.
        self.assertIsNone(re.search(r"environ\[\s*.XDG_STATE_HOME.\s*\]\s*=|"
                                    r"putenv|XDG_STATE_HOME.\s*:", src))
        self.assertIn('os.environ.get("XDG_STATE_HOME", "")', src)


class StatsAfterStopTest(unittest.TestCase):
    def test_stats_read_after_stop(self):
        script = (
            "import json,signal,sys,time\n"
            "def stop(*a):\n"
            "    open(sys.argv[1],'w').write(json.dumps(%r))\n"
            "    sys.exit(0)\n"
            "signal.signal(signal.SIGTERM, stop)\n"
            "print('up', flush=True)\n"
            "time.sleep(60)\n") % ims_stats(ue(refresh_s=[1050]))
        args = types.SimpleNamespace(keep=False, instances=0,
                                     profile="registered")
        fleet = bench.Fleet(args)
        try:
            path = os.path.join(fleet.tmp, "ims-stats.json")
            fleet.stats_path = path
            fleet.core = subprocess.Popen([sys.executable, "-c", script, path],
                                          stdout=subprocess.PIPE)
            fleet.core.stdout.readline()
            self.assertFalse(os.path.exists(path))
            fleet.stop()
        finally:
            fleet.core.stdout.close()
            shutil_rm(fleet.tmp)
        self.assertEqual(fleet.ims_stats["ues"][0]["refreshes"], 1)
        self.assertFalse(os.path.exists(fleet.tmp))


class UsimPrepareTest(unittest.TestCase):
    """S3-B5: setup-host once, provision --new-usim for the unregistered
    USIMs only, nas_resync in the report."""

    def run_prepare(self, replies, euid=1000, sysname="Linux"):
        """replies: per vlte usim call, (rc, stderr). The state directories
        go under a scratch XDG_STATE_HOME (as root: /var/lib/virtuallte,
        whose creation is stubbed)."""
        calls, made = [], []
        self.made = made
        replies = list(replies)
        xdg = tempfile.mkdtemp(prefix="vlte-bench-xdg-")
        self.addCleanup(shutil.rmtree, xdg, True)

        def fake_run(argv, **kw):
            calls.append(list(argv))
            rc, err = replies.pop(0)
            return types.SimpleNamespace(returncode=rc, stdout="", stderr=err)

        def fake_uname():
            return types.SimpleNamespace(sysname=sysname)

        saved = (bench.subprocess.run, bench.os.geteuid, bench.os.uname, bench.os.mkdir,
                 bench.os.makedirs)
        real_mkdir, real_makedirs = bench.os.mkdir, bench.os.makedirs

        def mkdir(path, mode=0o777):
            made.append(path)
            if path.startswith(xdg):
                real_mkdir(path, mode)

        def makedirs(path, mode=0o777, exist_ok=False):
            if path.startswith(xdg):
                real_makedirs(path, mode, exist_ok)

        bench.subprocess.run, bench.os.geteuid = fake_run, lambda: euid
        bench.os.uname, bench.os.mkdir, bench.os.makedirs = fake_uname, mkdir, makedirs
        try:
            with mock.patch.dict(os.environ, {"XDG_STATE_HOME": xdg}):
                out = bench.prepare_usims("vlte", ["b0.conf", "b1.conf"])
        finally:
            (bench.subprocess.run, bench.os.geteuid, bench.os.uname, bench.os.mkdir,
             bench.os.makedirs) = saved
        self.assertEqual(replies, [])
        self.xdg, self.made = xdg, made
        return out, calls

    def test_bench_setup_host_once(self):
        pending = (1, "error: migration_pending: the host is not set up: vlte usim "
                      "setup-host (root)\n")
        out, calls = self.run_prepare([pending, (0, ""), (0, ""), (0, "")])
        self.assertEqual(out, {"setup_host": True, "provisioned": 2, "registered": 0})
        setups = [c for c in calls if "setup-host" in c]
        self.assertEqual(setups, [["sudo", "-n", "vlte", "usim", "setup-host"]])
        # As root: no sudo.
        out, calls = self.run_prepare([pending, (0, ""), (0, ""), (0, "")], euid=0)
        self.assertIn(["vlte", "usim", "setup-host"], calls)
        # Set up already: never run.
        out, calls = self.run_prepare([(0, ""), (0, "")])
        self.assertFalse(out["setup_host"])
        self.assertFalse([c for c in calls if "setup-host" in c])

    def test_bench_provisions_unregistered_only(self):
        """provision --new-usim is root's (review I-2): sudo -n when not
        root, into the instance's state directory, created first (0700, the
        user's) since root never creates it."""
        reg = (1, "error: registered: imsi 208010123456789 is already registered; "
                  "provision --new-usim refused (no override)\n")
        out, calls = self.run_prepare([reg, (0, "")])
        self.assertEqual(out, {"setup_host": False, "provisioned": 1, "registered": 1})
        sd = os.path.join(self.xdg, "virtuallte", "b1")
        self.assertEqual(calls[1], ["sudo", "-n", "vlte", "usim", "-i", "b1", "--config",
                                    "b1.conf", "provision", "--new-usim",
                                    bench.imsi_for(1), "--state-dir", sd, "confirm"])
        st = os.stat(sd)
        self.assertEqual(stat.S_IMODE(st.st_mode), 0o700)
        self.assertEqual(st.st_uid, os.geteuid())
        # As root: no sudo, the root daemon's directory.
        out, calls = self.run_prepare([reg, (0, "")], euid=0)
        self.assertEqual(calls[1][:3], ["vlte", "usim", "-i"])
        self.assertIn("/var/lib/virtuallte/b1", calls[1])
        self.assertIn("/var/lib/virtuallte/b1", self.made)

    def test_bench_never_runs_sudo_on_macos(self):
        """Review M-6: on Darwin, not root, the bench refuses before any
        call; root still runs (no sudo)."""
        with self.assertRaises(RuntimeError) as cm:
            self.run_prepare([], sysname="Darwin")
        self.assertIn("never runs sudo on macOS", str(cm.exception))
        self.assertEqual(self.made, [])
        out, calls = self.run_prepare([(0, ""), (0, "")], euid=0, sysname="Darwin")
        self.assertEqual(out["provisioned"], 2)
        self.assertFalse([c for c in calls if c[0] == "sudo"])
        # One USIM per call, its own IMSI; never a lab zero or a migration.
        for c in calls:
            self.assertNotIn("--lab-zero-sqn", c)
            self.assertNotIn("migrate", c)

    def test_bench_attach_never_runs_sudo_on_macos(self):
        """Re-review R-M9: --attach runs usbip as root; on Darwin, not
        root, the bench refuses before it starts anything (no daemon, no
        sudo); on Linux, not root, usbip runs as sudo -n, as every other
        root call of the bench."""
        argv = ["vlte-bench", "run", "--profile", "radio-off", "--attach"]
        started = []
        with mock.patch.object(bench.sys, "argv", argv), \
                mock.patch.object(bench.os, "uname",
                                  lambda: types.SimpleNamespace(sysname="Darwin")), \
                mock.patch.object(bench.os, "geteuid", lambda: 1000), \
                mock.patch.object(bench, "cmd_run", lambda a: started.append(a)), \
                mock.patch.object(bench.subprocess, "Popen",
                                  lambda *a, **k: started.append(a)), \
                mock.patch.object(bench.subprocess, "run",
                                  lambda *a, **k: started.append(a)), \
                mock.patch("sys.stderr"):
            with self.assertRaises(SystemExit) as cm:
                bench.main()
        self.assertEqual(cm.exception.code, 2)
        self.assertEqual(started, [])
        with mock.patch.object(bench.os, "uname",
                               lambda: types.SimpleNamespace(sysname="Linux")), \
                mock.patch.object(bench.os, "geteuid", lambda: 1000):
            self.assertEqual(bench.usbip(["detach", "-p", "1"]),
                             ["sudo", "-n", "usbip", "detach", "-p", "1"])
        with open(bench.__file__) as fh:
            self.assertNotIn('["sudo", "usbip"', fh.read())

    def test_bench_provision_refusal_stops_the_run(self):
        lost = (1, "error: registry: imsi x: its lease is unknown: vlte usim "
                   "reprovision --new-secrets\n")
        with self.assertRaises(RuntimeError):
            self.run_prepare([lost])

    def test_bench_second_run_resyncs_and_registers(self):
        """Second run: every USIM registered, nothing provisioned, no
        setup-host; the daemons then meet fake_core's SEQ 1 below their
        durable state (live: AUTS, the resync, registration; recorded as
        nas_resync)."""
        reg = (1, "error: registered: already registered (no override)\n")
        out, calls = self.run_prepare([reg, reg])
        self.assertEqual(out, {"setup_host": False, "provisioned": 0, "registered": 2})
        self.assertEqual(len(calls), 2)

    def test_bench_report_counts_nas_resync(self):
        import contextlib
        import io
        meta = {"profile": "registered", "instances": 2, "repeat": 1,
                "duration": 1, "attach": False, "nas_resync": 2,
                "usim": {"setup_host": False, "provisioned": 0, "registered": 2}}
        dist = {"median": 1, "min": 1, "max": 1}
        summ = {k: dist for k in ("cpu_oncpu_pct", "cpu_user_pct", "cpu_sys_pct",
                                  "cs_per_s", "rss_kib", "threads", "fds")}
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            try:
                bench.print_report(meta, summ)
            except KeyError:
                pass
        self.assertIn("nas_resync (AUTS)", buf.getvalue())
        self.assertIn("2 already registered", buf.getvalue())


def shutil_rm(p):
    import shutil
    shutil.rmtree(p, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
