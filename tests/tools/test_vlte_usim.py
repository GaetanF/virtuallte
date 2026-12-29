"""vlte usim (S3-5e): the CLI and virtuallte-usim, the host-side verbs.

The host-side verbs run the test build of virtuallte-usim
(tests/virtuallte-usim-test): the real module on a registry and locks
injected under a scratch root (VLTE_USIM_TEST_ROOT), root's uid injected
(VLTE_USIM_TEST_META_UID), so every test here runs unprivileged. The
canonical paths, the group and root itself are checked in the Lima VM
(tests/ue_usim_state_test as root, plan S3-5e)."""

import hashlib
import os
import signal
import stat
import subprocess
import sys
import time
import unittest
from unittest import mock

from fake_ctl import FakeServer, rmtree, short_tmpdir

HERE = os.path.dirname(os.path.abspath(__file__))
TOP = os.path.normpath(os.path.join(HERE, "..", ".."))
TOOL = os.path.join(TOP, "tools", "vlte")
# As real root (the VM), vlte would run another virtuallte-usim on
# /etc/virtuallte: this wrapper keeps it on the test build and the scratch
# configurations (re-review R-M9: the --resume tests run as root).
TOOL_AS_ROOT = os.path.join(HERE, "vlte_as_test_root.py")
ADMIN = os.path.join(TOP, "tests", "virtuallte-usim-test")
sys.path.insert(0, os.path.join(TOP, "tools", "python"))
from vlte import usim  # noqa: E402

IMSI1, IMSI2, IMSI3 = "001010000000001", "001010000000002", "001010000000003"
K1 = "00112233445566778899aabbccddeeff"
K2 = "ffeeddccbbaa99887766554433221100"
K3 = "0123456789abcdef0123456789abcdef"
OPC = "000102030405060708090a0b0c0d0e0f"


def conf_text(imsi, key):
    return ("[sim]\nsim_present=true\nimsi=%s\nmnc_length=2\nkey=%s\nopc=%s\n"
            "[network]\nmcc=001\nmnc=01\n" % (imsi, key, OPC))


@unittest.skipUnless(os.access(ADMIN, os.X_OK),
                     "tests/virtuallte-usim-test not built (needs libcrypto >= 3.0)")
class UsimHost(unittest.TestCase):
    def setUp(self):
        self.root = short_tmpdir()
        self.addCleanup(rmtree, self.root)
        self.conf = os.path.join(self.root, "etc")
        self.reg = os.path.join(self.root, "usim")
        self.state = os.path.join(self.root, "state")
        self.run_dir = os.path.join(self.root, "run")
        for path in (self.conf, self.reg, self.state, self.run_dir):
            os.makedirs(path, mode=0o700)
        self.env = dict(os.environ, VLTE_CONF_DIR=self.conf, VLTE_USIM_ADMIN=ADMIN,
                        VLTE_USIM_TEST_ROOT=self.reg, XDG_STATE_HOME=self.state,
                        VLTE_RUNTIME_DIR=self.run_dir, VLTE_USIM_TEST_CONF_DIR=self.conf)
        # The test build's liveness probes (G5) answer "none" unless a test
        # injects a unit or a process name: a daemon running on the test
        # host must not decide these tests; the control sockets stay real,
        # under VLTE_RUNTIME_DIR.
        for var in ("VLTE_USIM_TEST_META_UID", "VLTE_USIM_TEST_UNITS", "VLTE_USIM_TEST_PROC"):
            self.env.pop(var, None)
        self.env.pop("STATE_DIRECTORY", None)
        self.env.pop("VLTE_INSTANCE", None)
        self.write_conf("ue1", IMSI1, K1)
        self.write_conf("ue2", IMSI2, K2)
        # The instances' state directories, as their daemons (or systemd's
        # StateDirectory=) create them: root's verbs never create them.
        for name in ("ue1", "ue2"):
            os.makedirs(self.state_dir(name), mode=0o700)

    def write_conf(self, name, imsi, key):
        text = conf_text(imsi, key)
        if os.geteuid() == 0:
            # Root ignores XDG_STATE_HOME: the scratch state directory is
            # named, never /var/lib/virtuallte/NAME.
            text = text.replace("[sim]\n", "[sim]\nstate_dir=%s\n" % self.state_dir(name), 1)
        with open(os.path.join(self.conf, name + ".conf"), "w") as fh:
            fh.write(text)

    def vlte(self, *words, env=None, ok=None):
        tool = TOOL_AS_ROOT if os.geteuid() == 0 else TOOL
        proc = subprocess.run([sys.executable, tool] + list(words),
                              env=dict(self.env, **(env or {})),
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              universal_newlines=True, timeout=60)
        if ok is not None:
            self.assertEqual(proc.returncode == 0, ok,
                             "%s: rc %d\n%s%s" % (words, proc.returncode,
                                                   proc.stdout, proc.stderr))
        return proc

    def admin(self, *words, env=None):
        """virtuallte-usim itself (no vlte in front)."""
        return subprocess.run([ADMIN] + list(words), env=dict(self.env, **(env or {})),
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              universal_newlines=True, timeout=60)

    def not_root(self):
        return {"VLTE_USIM_TEST_META_UID": str(os.geteuid() + 1)}

    def tree(self):
        """Every durable name: path -> (mode, uid, size, content digest).
        The lock files (lock-<h>, usim-<h>.lock: empty, never removed, taken
        before the module can refuse) are not state: left out, as in
        tests/ue_usim_state_test.c. Directories are kept (mode, uid)."""
        out = {}
        for base in (self.reg, self.state):
            for top, dirs, files in os.walk(base):
                for name in dirs + files:
                    path = os.path.join(top, name)
                    if name.startswith("lock-") or (name.startswith("usim-") and
                                                    name.endswith(".lock")):
                        continue
                    st = os.lstat(path)
                    if stat.S_ISDIR(st.st_mode):
                        # A lock file added inside changes its size.
                        out[path] = (st.st_mode, st.st_uid)
                        continue
                    digest = None
                    if stat.S_ISREG(st.st_mode):
                        with open(path, "rb") as fh:
                            digest = hashlib.sha256(fh.read()).hexdigest()
                    out[path] = (st.st_mode, st.st_uid, st.st_size, digest)
        return out

    def refused_unchanged(self, *words, env=None, code=None):
        before = self.tree()
        proc = self.vlte(*words, env=env, ok=False)
        if code is not None:
            self.assertEqual(proc.returncode, code, proc.stderr)
        self.assertEqual(self.tree(), before, "a refused verb changed the tree")
        return proc

    def entries(self):
        return sorted(fname for fname in os.listdir(os.path.join(self.reg, "registry"))
                      if fname.startswith("entry-") and ".tmp" not in fname)

    def state_dir(self, name):
        return os.path.join(self.state, "virtuallte", name)

    def forget_host(self):
        """A scratch host started again from nothing inside one test: the
        witness goes with its registry (on a real host its presence without
        registry.meta refuses setup-host: test_vlte_usim_auto.py)."""
        try:
            os.unlink(os.path.join(self.conf, "usim-host.witness"))
        except FileNotFoundError:
            pass

    def setup_host(self):
        self.vlte("usim", "setup-host", ok=True)

    # ---- setup-host --------------------------------------------------------

    def test_usim_setup_host_seeds_no_usim(self):
        proc = self.vlte("usim", "setup-host", ok=True)
        self.assertIn("no USIM seeded", proc.stdout)
        names = os.listdir(os.path.join(self.reg, "registry"))
        self.assertIn("registry.meta", names)
        self.assertEqual(self.entries(), [])
        # No USIM is usable without its own statement.
        self.assertEqual(os.listdir(self.state_dir("ue1")), [])

    def test_usim_setup_host_refused_when_meta_exists(self):
        self.setup_host()
        proc = self.refused_unchanged("usim", "setup-host", code=1)
        self.assertIn("registered", proc.stderr)

    def test_usim_setup_host_root_only(self):
        self.refused_unchanged("usim", "setup-host", env=self.not_root(), code=1)

    def test_usim_setup_host_macos_paths_and_group(self):
        """Injected paths (the canonical macOS ones need root: NOT_RUN)."""
        rmtree(self.reg)
        os.makedirs(self.reg, mode=0o700)
        self.setup_host()
        for sub in ("registry", "locks"):
            st = os.stat(os.path.join(self.reg, sub))
            self.assertEqual(stat.S_IMODE(st.st_mode), 0o3770, sub)
            self.assertEqual(st.st_gid, os.getegid(), sub)
        st = os.stat(os.path.join(self.reg, "registry", "registry.meta"))
        self.assertEqual(stat.S_IMODE(st.st_mode), 0o644)

    def test_identity_is_the_daemons_reading_of_the_conf(self):
        """A conf with no [sim] keys (the daemon's default SIM) and one with
        op=: vlte usim and virtuallte-usim see the IMSI the daemon sees, so
        migrate's coverage (G4) cannot skip them."""
        with open(os.path.join(self.conf, "ue3.conf"), "w") as fh:
            fh.write("[network]\nmcc=208\nmnc=01\n")
        with open(os.path.join(self.conf, "ue4.conf"), "w") as fh:
            fh.write("[sim]\nimsi=208010000000004\nmnc_length=2\nkey=%s\nop=%s\n"
                     % (K1, OPC))
        with open(os.path.join(self.conf, "ue5.conf"), "w") as fh:
            fh.write("[sim]\nsim_present=false\n")
        with mock.patch.dict(os.environ, self.env):
            got = usim.configured()
        self.assertEqual([(name, imsi) for name, _, imsi in got],
                         [("ue1", IMSI1), ("ue2", IMSI2), ("ue3", "208010123456789"),
                          ("ue4", "208010000000004")])
        # Unlisted, the default-SIM instance is caught by G4.
        self.setup_host()
        self.migrate_file({IMSI1: "000000001000", IMSI2: "000000002000",
                           "208010000000004": "000000001000"})
        proc = self.refused_unchanged(*self.migrate_words(), code=2)
        self.assertIn("208010123456789", proc.stderr)
        # op=: virtuallte-usim loads it as the daemon does (OPc derived
        # from OP and K by ue_instance_config_load_file).
        os.makedirs(self.state_dir("ue4"), mode=0o700)
        self.vlte("usim", "provision", "--new-usim", "208010000000004", "confirm", ok=True)

    # ---- provision -----------------------------------------------------------

    def test_usim_provision_refused_before_setup_host(self):
        proc = self.vlte("usim", "provision", "--new-usim", IMSI1, "confirm", ok=False)
        self.assertEqual(proc.returncode, 1)
        self.assertIn("setup-host", proc.stderr)
        self.assertFalse(os.path.exists(os.path.join(self.reg, "registry",
                                                     "registry.meta")))
        self.assertEqual(self.entries() if os.path.isdir(
            os.path.join(self.reg, "registry")) else [], [])

    def test_usim_provision_new_usim_records_statement_and_time(self):
        self.setup_host()
        proc = self.vlte("usim", "provision", "--new-usim", IMSI1, "confirm", ok=True)
        self.assertIn("new-declared", proc.stdout)
        self.assertEqual(len(self.entries()), 1)
        st = os.stat(os.path.join(self.reg, "registry", self.entries()[0]))
        self.assertEqual(stat.S_IMODE(st.st_mode), 0o600)
        self.assertEqual(st.st_uid, os.geteuid())
        # declared_at and the origin in the entry: tests/ue_usim_state_test.c
        # (test_state_migration_pending reads them back).

    def test_usim_provision_twice_refused(self):
        self.setup_host()
        self.vlte("usim", "provision", "--new-usim", IMSI1, "confirm", ok=True)
        proc = self.refused_unchanged("usim", "provision", "--new-usim", IMSI1,
                                      "confirm", code=1)
        self.assertIn("no override", proc.stderr)

    def test_usim_provision_requires_confirm(self):
        self.setup_host()
        self.refused_unchanged("usim", "provision", "--new-usim", IMSI1, code=2)

    def test_usim_no_host_wide_zero_path(self):
        self.setup_host()
        for words in (["provision", "--new-usim", IMSI1, IMSI2, "confirm"],
                      ["provision", "--lab-zero-sqn", "all", "confirm"],
                      ["provision", "--lab-zero-sqn", "00101*", "confirm"],
                      ["provision", "--all-configured", "confirm"],
                      ["migrate", "--upgrade", "confirm"],
                      ["migrate", "--all-configured", "confirm"]):
            self.refused_unchanged("usim", *words, code=2)
        # virtuallte-usim itself: one USIM per call.
        before = self.tree()
        rc = subprocess.call([ADMIN, "--config", os.path.join(self.conf, "ue1.conf"),
                              "--instance", "ue1", "--config",
                              os.path.join(self.conf, "ue2.conf"), "--instance", "ue2",
                              "provision", "--lab-zero-sqn", IMSI1, "confirm"],
                             env=self.env, stderr=subprocess.DEVNULL)
        self.assertEqual(rc, 2)
        self.assertEqual(self.tree(), before)
        self.assertEqual(self.entries(), [])

    def test_usim_lab_zero_single_imsi_warns(self):
        self.setup_host()
        self.refused_unchanged("usim", "provision", "--lab-zero-sqn", IMSI1, "confirm",
                               env=self.not_root(), code=1)
        proc = self.vlte("usim", "provision", "--lab-zero-sqn", IMSI1, "confirm", ok=True)
        self.assertIn("lab only", proc.stderr)
        self.assertEqual(len(self.entries()), 1)

    def test_provision_refuses_migrated_host_known_imsi(self):
        self.setup_host()
        self.migrate_file({IMSI1: "000000001000", IMSI2: "000000002000"})
        self.vlte(*self.migrate_words(), ok=True)
        # The entry is lost: the hash stays known to registry.meta.
        for name in self.entries():
            os.unlink(os.path.join(self.reg, "registry", name))
        for name in self.state_files("ue1"):
            os.unlink(os.path.join(self.state_dir("ue1"), name))
        proc = self.refused_unchanged("usim", "provision", "--new-usim", IMSI1,
                                      "confirm", code=1)
        self.assertIn("reprovision --new-secrets", proc.stderr)

    # ---- migrate -------------------------------------------------------------

    def migrate_file(self, lines, sem="last-used", source="open5gs"):
        self.sqn_file = os.path.join(self.root, "sqn.txt")
        with open(self.sqn_file, "w") as fh:
            fh.write("# IMSI SQN semantics source\n")
            for imsi, sqn in lines.items():
                fh.write("%s %s %s %s\n" % (imsi, sqn, sem, source))

    def migrate_words(self, *extra, note="lab-check-2026-12-14"):
        words = ["usim", "migrate", "--sqn-file", self.sqn_file] + list(extra)
        if note:
            words += ["--semantics-verified-by", note]
        return words + ["confirm"]

    def test_usim_migrate_requires_sqn_file_and_semantics(self):
        self.setup_host()
        self.refused_unchanged("usim", "migrate", "confirm", code=2)
        self.migrate_file({IMSI1: "000000001000", IMSI2: "000000002000"})
        with open(self.sqn_file, "a") as fh:
            fh.write("001010000000003 000000001000 latest open5gs\n")
        self.refused_unchanged(*self.migrate_words(), code=2)
        self.migrate_file({IMSI1: "1000", IMSI2: "000000002000"})
        self.refused_unchanged(*self.migrate_words(), code=2)

    def test_usim_migrate_unverified_semantics_needs_note(self):
        self.setup_host()
        self.migrate_file({IMSI1: "000000001000", IMSI2: "000000002000"})
        proc = self.refused_unchanged(*self.migrate_words(note=None), code=2)
        self.assertIn("--semantics-verified-by", proc.stderr)
        self.vlte(*self.migrate_words(), ok=True)

    def test_usim_migrate_refuses_unlisted_configured(self):
        self.setup_host()
        self.migrate_file({IMSI1: "000000001000"})
        proc = self.refused_unchanged(*self.migrate_words(), code=2)
        self.assertIn(IMSI2, proc.stderr)
        # Not configured: no K/OPc, nothing to migrate.
        self.migrate_file({IMSI1: "000000001000", IMSI2: "000000002000",
                           "001010000000009": "000000001000"})
        self.refused_unchanged(*self.migrate_words(), code=2)

    def test_usim_migrate_excluded_blocked(self):
        self.setup_host()
        self.migrate_file({IMSI1: "000000001000"})
        self.vlte(*self.migrate_words("--exclude", IMSI2), ok=True)
        self.assertEqual(len(self.entries()), 1)
        proc = self.refused_unchanged("usim", "provision", "--new-usim", IMSI2,
                                      "confirm", code=1)
        self.assertIn("blocked", proc.stderr)

    def test_usim_migrate_one_shot(self):
        self.setup_host()
        self.migrate_file({IMSI1: "000000001000", IMSI2: "000000002000"})
        self.vlte(*self.migrate_words(), ok=True)
        proc = self.refused_unchanged(*self.migrate_words(), code=1)
        self.assertIn("registered", proc.stderr)

    def test_usim_migrate_root_only(self):
        self.setup_host()
        self.migrate_file({IMSI1: "000000001000", IMSI2: "000000002000"})
        self.refused_unchanged(*self.migrate_words(), env=self.not_root(), code=1)

    def test_usim_migrate_refused_with_old_daemon_ctl_socket(self):
        """An old daemon holds only its control socket (no hello)."""
        self.setup_host()
        self.migrate_file({IMSI1: "000000001000", IMSI2: "000000002000"})
        srv = FakeServer(self.run_dir, "old", hello={"event": "x"})
        with srv:
            proc = self.refused_unchanged(*self.migrate_words(), code=1)
        self.assertIn("control socket", proc.stderr)

    # ---- G5's probes (re-review R-M1, R-M2, R-M3) ------------------------------

    def fake_tool(self, name, body):
        path = os.path.join(self.root, name)
        with open(path, "w") as fh:
            fh.write("#!/bin/sh\n" + body)
        os.chmod(path, 0o755)
        return path

    def pid_dead(self, pidfile):
        """The fake's recorded pid is gone; a survivor is killed here (only
        that pid, which this test started) and fails the test."""
        deadline = time.monotonic() + 5
        with open(pidfile) as fh:
            pid = int(fh.read().split()[0])
        while time.monotonic() < deadline:
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                return True
            time.sleep(0.05)
        os.kill(pid, signal.SIGKILL)
        return False

    def probe_migrate(self, env, limit=20):
        """migrate with G5 given env; (proc, seconds). A probe that hangs
        fails the test at limit instead of hanging it."""
        self.setup_host()
        self.migrate_file({IMSI1: "000000001000", IMSI2: "000000002000"})
        before = self.tree()
        t0 = time.monotonic()
        try:
            tool = TOOL_AS_ROOT if os.geteuid() == 0 else TOOL
            proc = subprocess.run([sys.executable, tool] + self.migrate_words(),
                                  env=dict(self.env, **env), stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, universal_newlines=True,
                                  timeout=limit)
        except subprocess.TimeoutExpired:
            self.fail("migrate did not end within %d s: a G5 probe hangs" % limit)
        took = time.monotonic() - t0
        if proc.returncode != 0:
            self.assertEqual(self.tree(), before, "a refused migrate changed the tree")
        return proc, took

    def systemctl_env(self, path, booted=True):
        run = os.path.join(self.root, "systemd-system")
        if booted:
            os.makedirs(run, exist_ok=True)
        return {"VLTE_USIM_TEST_SYSTEMCTL": path, "VLTE_USIM_TEST_SYSTEMD_RUN": run,
                "VLTE_USIM_TEST_PROBE_MS": "700"}

    def test_g5_systemctl_that_never_answers_is_stopped_and_refuses(self):
        """R-M1: a systemctl that never answers, or that closes its output
        and stays: migrate refuses at the bound, and the child it spawned
        (its process group) is killed and reaped."""
        pid1 = os.path.join(self.root, "hang.pid")
        hang = self.fake_tool("systemctl-hang", "echo $$ > %s\nexec sleep 30\n" % pid1)
        proc, took = self.probe_migrate(self.systemctl_env(hang))
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertIn("systemctl gave no answer", proc.stderr)
        self.assertLess(took, 10)
        self.assertTrue(self.pid_dead(pid1), "the hanging systemctl survived")
        pid2 = os.path.join(self.root, "stay.pid")
        stay = self.fake_tool("systemctl-stay",
                              "exec >&-\nsleep 30 &\necho $! > %s\nwait\n" % pid2)
        rmtree(os.path.join(self.reg, "registry"))
        rmtree(os.path.join(self.reg, "locks"))
        self.forget_host()
        proc, took = self.probe_migrate(self.systemctl_env(stay))
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertIn("systemctl gave no answer", proc.stderr)
        self.assertTrue(self.pid_dead(pid2), "the child of systemctl survived")

    def test_g5_systemctl_lists_units_absent_or_not_executable(self):
        """R-M2: an active unit refuses; systemctl absent: no unit to list
        (macOS), migrate goes on; present but not executable: refused."""
        unit = self.fake_tool("systemctl-unit", "echo 'virtuallte@ue9.service loaded "
                              "activating start VirtualLTE'\n")
        proc, _ = self.probe_migrate(self.systemctl_env(unit))
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertIn("unit virtuallte@ue9.service", proc.stderr)
        noexec = self.fake_tool("systemctl-noexec", "exit 0\n")
        os.chmod(noexec, 0o644)
        rmtree(os.path.join(self.reg, "registry"))
        rmtree(os.path.join(self.reg, "locks"))
        self.forget_host()
        proc, _ = self.probe_migrate(self.systemctl_env(noexec))
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertIn("cannot be run", proc.stderr)
        rmtree(os.path.join(self.reg, "registry"))
        rmtree(os.path.join(self.reg, "locks"))
        self.forget_host()
        proc, _ = self.probe_migrate(self.systemctl_env(os.path.join(self.root, "none")))
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_g5_systemctl_output_over_its_buffer_names_the_units(self):
        """Re-review D4: systemctl lists more than the probe reads (400
        active units): the units read are named, and the probe says it read
        only part; output that names no unit within the buffer (a unit past
        it) still refuses. The fake is stopped at once, not at 10 s."""
        many = self.fake_tool("systemctl-many", "i=0; while [ $i -lt 400 ]; do echo "
                              "\"virtuallte@u$i.service loaded active running VirtualLTE\"; "
                              "i=$((i+1)); done\n")
        proc, _ = self.probe_migrate(self.systemctl_env(many))
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertIn("unit virtuallte@u0.service", proc.stderr)
        self.assertIn("units past systemctl's first 4 KiB (not read)", proc.stderr)
        self.assertNotIn("systemctl failed", proc.stderr)
        pidfile = os.path.join(self.root, "systemctl-blank.pid")
        blank = self.fake_tool("systemctl-blank", "echo $$ > %s\ni=0; while [ $i -lt 200 ]; "
                               "do echo '                                        '; "
                               "i=$((i+1)); done\necho 'virtuallte@ue9.service loaded active'"
                               "\nexec sleep 30\n" % pidfile)
        rmtree(os.path.join(self.reg, "registry"))
        rmtree(os.path.join(self.reg, "locks"))
        self.forget_host()
        proc, took = self.probe_migrate(self.systemctl_env(blank))
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertIn("units past systemctl's first 4 KiB (not read)", proc.stderr)
        self.assertLess(took, 8, "the probe waited for its deadline")
        self.assertTrue(self.pid_dead(pidfile), "the fake systemctl survived")

    def test_g5_systemd_not_running_is_named(self):
        """R-M3: systemctl installed, systemd not running (no
        /run/systemd/system): the refusal names that cause."""
        empty = self.fake_tool("systemctl-empty", "exit 0\n")
        proc, _ = self.probe_migrate(self.systemctl_env(empty, booted=False))
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertIn("systemd is not running", proc.stderr)
        rmtree(os.path.join(self.reg, "registry"))
        rmtree(os.path.join(self.reg, "locks"))
        self.forget_host()
        proc, _ = self.probe_migrate(self.systemctl_env(empty))
        self.assertEqual(proc.returncode, 0, proc.stderr)

    @unittest.skipIf(sys.platform == "darwin",
                     "macOS refuses a connect to a full backlog at once (ECONNREFUSED): "
                     "no wait to bound; runs on Linux (the VM)")
    def test_g5_control_socket_with_a_full_backlog_refuses_in_time(self):
        """R-M1: a listener whose backlog is full and that never accepts
        (a blocked daemon, or anyone who can create a control.sock): the
        connect is bounded, and refuses."""
        import socket
        sdir = os.path.join(self.run_dir, "x")
        os.makedirs(sdir)
        path = os.path.join(sdir, "control.sock")
        srv = socket.socket(socket.AF_UNIX)
        self.addCleanup(srv.close)
        srv.bind(path)
        srv.listen(0)
        held = []
        for _ in range(16):
            cli = socket.socket(socket.AF_UNIX)
            cli.setblocking(False)
            try:
                cli.connect(path)
            except OSError:
                cli.close()
                break
            held.append(cli)
            self.addCleanup(cli.close)
        proc, took = self.probe_migrate({"VLTE_USIM_TEST_PROBE_MS": "700"})
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertIn("gave no answer within", proc.stderr)
        self.assertLess(took, 10)

    def partial_migrate(self, lines=None, fail="lock_instance:2"):
        """Every check passes, then a seeding step fails (the test build
        injects an I/O error, VLTE_USIM_TEST_SEED_FAIL, so this runs as root
        too, re-review R-M9). By default the second USIM's instance lock
        fails, before the module records it: ue1 is migrated, ue2 is not,
        migration is not done."""
        self.setup_host()
        self.migrate_file(lines or {IMSI1: "000000001000", IMSI2: "000000002000"})
        proc = self.vlte(*self.migrate_words(), env={"VLTE_USIM_TEST_SEED_FAIL": fail},
                         ok=False)
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertIn("migration not done", proc.stderr)
        self.assertIn("--resume", proc.stderr)
        if lines is None:
            self.assertEqual(len(self.entries()), 1)
        return proc

    def entry_of(self, imsi):
        name = hashlib.sha256(b"VirtualLTE/usim-name\x00\x01" +
                              imsi.encode()).hexdigest()[:32]
        return os.path.join(self.reg, "registry", "entry-" + name)

    def lose(self, name, imsi):
        """The entry and the state of one USIM lost (registry.meta kept)."""
        os.unlink(self.entry_of(imsi))
        for fname in self.state_files(name):
            os.unlink(os.path.join(self.state_dir(name), fname))

    def aka(self, name, seq):
        """One AKA at SEQ on the instance's USIM state, as its daemon makes
        it (the test build's test-aka): its output line, or the refusal."""
        proc = self.admin("--config", os.path.join(self.conf, name + ".conf"),
                          "--instance", name, "test-aka", str(seq))
        return proc.returncode, (proc.stdout + proc.stderr).strip()

    def migrated_then_lost(self, resume):
        """Re-review R-I1 through the CLI: ue1 migrated at SEQ 500 (and ue3
        with --resume, so that a migrated USIM is skipped), ue2 not; ue1
        authenticates at SEQ 1000, then loses its entry and its state."""
        lines = {IMSI1: "000000003e80", IMSI2: "000000002000"}
        if resume:
            self.write_conf("ue3", IMSI3, K3)
            os.makedirs(self.state_dir("ue3"), mode=0o700)
            lines = {IMSI1: "000000003e80", IMSI3: "000000003000", IMSI2: "000000002000"}
        self.partial_migrate(lines, fail="lock_instance:%d" % (3 if resume else 2))
        self.assertEqual(len(self.entries()), 2 if resume else 1)
        self.assertEqual(self.aka("ue1", 1000), (0, "fresh: accepted"))
        self.lose("ue1", IMSI1)
        # The same SQN file, a seedable USIM (ue2) first: nothing is seeded.
        order = {IMSI2: "000000002000", IMSI1: "000000003e80"}
        if resume:
            order[IMSI3] = "000000003000"
        self.migrate_file(order)

    def check_lost_refused(self, resume):
        extra = ("--resume",) if resume else ()
        proc = self.refused_unchanged(*self.migrate_words(*extra), code=1)
        self.assertIn("imsi %s (instance ue1) was migrated" % IMSI1, proc.stderr)
        self.assertIn("reprovision --new-secrets", proc.stderr)
        self.assertIn("nothing changed", proc.stderr)
        self.assertFalse(os.path.exists(self.entry_of(IMSI2)))
        # SEQ 1000 is never fresh again: the USIM state stays refused.
        code, out = self.aka("ue1", 1000)
        self.assertEqual(code, 1)
        self.assertIn("reprovision --new-secrets", out)
        return proc

    def test_usim_migrate_never_reseeds_a_migrated_usim_whose_entry_is_lost(self):
        """Re-review R-I1, plain migrate: refused before any write (case 4),
        the durable tree unchanged; both exits it names are accepted."""
        self.migrated_then_lost(resume=False)
        proc = self.check_lost_refused(resume=False)
        self.assertIn("then vlte usim migrate again", proc.stderr)
        self.assertNotIn("or --exclude it", proc.stderr)
        # Excluding it is no exit: blocked, lab-zero would start it from
        # zero and SEQ 1000 would be fresh again.
        self.migrate_file({IMSI2: "000000002000"})
        proc = self.refused_unchanged(*self.migrate_words("--exclude", IMSI1), code=1)
        self.assertIn("imsi %s (instance ue1) was migrated" % IMSI1, proc.stderr)
        # The exit: new secrets, then the file without it.
        self.write_conf("ue1", IMSI1, "0f" * 16)
        self.vlte("-i", "ue1", "usim", "reprovision", "--new-secrets", "confirm", ok=True)
        proc = self.vlte(*self.migrate_words(), ok=True)
        self.assertIn("imsi %s: already provisioned (origin reprovisioned)" % IMSI1,
                      proc.stdout)
        self.assertIn("migration done", proc.stdout)

    def test_usim_migrate_never_seeds_a_known_usim_whose_entry_is_lost(self):
        """Re-review R-I1, "or known": a USIM provisioned here (--new-usim),
        authenticated at SEQ 1000, its entry and state lost: migrate refuses
        it before any write, listed or excluded."""
        self.setup_host()
        self.vlte("usim", "provision", "--new-usim", IMSI1, "confirm", ok=True)
        self.assertEqual(self.aka("ue1", 1000), (0, "fresh: accepted"))
        self.lose("ue1", IMSI1)
        self.migrate_file({IMSI2: "000000002000", IMSI1: "000000003e80"})
        proc = self.refused_unchanged(*self.migrate_words(), code=1)
        self.assertIn("imsi %s (instance ue1) was provisioned" % IMSI1, proc.stderr)
        self.assertFalse(os.path.exists(self.entry_of(IMSI2)))
        self.migrate_file({IMSI2: "000000002000"})
        self.refused_unchanged(*self.migrate_words("--exclude", IMSI1), code=1)
        self.assertEqual(self.aka("ue1", 1000)[0], 1)

    def test_usim_migrate_resume_never_reseeds_a_migrated_usim_whose_entry_is_lost(self):
        """Re-review R-I1, --resume (another migrated USIM is skipped):
        refused before any write; then the other exit, new secrets."""
        self.migrated_then_lost(resume=True)
        proc = self.check_lost_refused(resume=True)
        self.assertIn("then vlte usim migrate --resume again", proc.stderr)
        self.check_lost_refused(resume=False)
        # Exit 2: new secrets, and the file without it.
        self.write_conf("ue1", IMSI1, "0f" * 16)
        self.vlte("-i", "ue1", "usim", "reprovision", "--new-secrets", "confirm", ok=True)
        self.migrate_file({IMSI2: "000000002000", IMSI3: "000000003000"})
        proc = self.vlte(*self.migrate_words("--resume"), ok=True)
        self.assertIn("imsi %s: already migrated: skipped" % IMSI3, proc.stdout)
        self.assertIn("imsi %s: migrated" % IMSI2, proc.stdout)
        self.assertIn("imsi %s: already provisioned (origin reprovisioned)" % IMSI1,
                      proc.stdout)
        self.assertEqual(self.aka("ue1", 1), (0, "fresh: accepted"))

    def test_usim_migrate_failed_after_the_record_is_case_4(self):
        """A seeding that fails after the module recorded the USIM migrated
        (its entry write fails): that USIM is case 4, never resumed (the
        fix report's deviation, true since R-I1); its exit is accepted."""
        self.partial_migrate(fail="entry_tmp:2")
        self.assertEqual(len(self.entries()), 1)
        proc = self.refused_unchanged(*self.migrate_words("--resume"), code=1)
        self.assertIn("imsi %s (instance ue2) was migrated" % IMSI2, proc.stderr)
        self.write_conf("ue2", IMSI2, "0e" * 16)
        self.vlte("-i", "ue2", "usim", "reprovision", "--new-secrets", "confirm", ok=True)
        self.migrate_file({IMSI1: "000000001000"})
        proc = self.vlte(*self.migrate_words("--resume"), ok=True)
        self.assertIn("migration done", proc.stdout)

    def test_usim_migrate_prechecks_every_usim_before_any_write(self):
        """Re-review R-M6: what the module would refuse for a USIM to seed,
        read from the durable state, refuses migrate before the first USIM
        is seeded (ue1 first in the file, ue2 the refused one): a state file
        without an entry, its lock-<h> or its instance lock held, and, not
        root, a state directory this uid cannot write."""
        import fcntl
        self.setup_host()
        self.migrate_file({IMSI1: "000000001000", IMSI2: "000000002000"})
        h2 = os.path.basename(self.entry_of(IMSI2))[len("entry-"):]

        def refused(text):
            proc = self.refused_unchanged(*self.migrate_words(), code=1)
            self.assertIn("imsi %s (instance ue2): " % IMSI2, proc.stderr)
            self.assertIn(text, proc.stderr)
            self.assertIn("refused before any write; nothing changed", proc.stderr)
            self.assertEqual(self.entries(), [])

        if os.geteuid() != 0:
            os.chmod(self.state_dir("ue2"), 0o500)
            try:
                refused("perm")
            finally:
                os.chmod(self.state_dir("ue2"), 0o700)
        state = os.path.join(self.state_dir("ue2"), "usim-%s.state" % h2)
        with open(state, "wb") as fh:
            fh.write(b"x")
        refused("a state but no registry entry")
        os.unlink(state)
        for lock in (os.path.join(self.reg, "locks", "lock-" + h2),
                     os.path.join(self.state_dir("ue2"), "usim-%s.lock" % h2)):
            fd = os.open(lock, os.O_RDONLY | os.O_CREAT, 0o600)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)
                refused("locked")
            finally:
                os.close(fd)
        if os.geteuid() != 0:
            os.chmod(self.state_dir("ue2"), 0o500)
            try:
                refused("perm")
            finally:
                os.chmod(self.state_dir("ue2"), 0o700)
        proc = self.vlte(*self.migrate_words(), ok=True)
        self.assertIn("migration done", proc.stdout)

    def test_root_ignores_state_directory(self):
        """Re-review R-M7: as root, STATE_DIRECTORY (a root shell's or a
        root unit's) never names the instances' state directories: migrate
        seeds each USIM into its own, and a root verb on one instance looks
        there too."""
        other = os.path.join(self.root, "other")
        os.makedirs(other, mode=0o700)
        self.setup_host()
        self.migrate_file({IMSI1: "000000001000", IMSI2: "000000002000"})
        self.vlte(*self.migrate_words(), env={"STATE_DIRECTORY": other}, ok=True)
        self.assertEqual(os.listdir(other), [])
        self.assertTrue(self.state_files("ue1"))
        self.assertTrue(self.state_files("ue2"))
        for fname in self.state_files("ue1"):
            os.unlink(os.path.join(self.state_dir("ue1"), fname))
        self.vlte("-i", "ue1", "usim", "recover", "confirm", env={"STATE_DIRECTORY": other},
                  ok=True)
        self.assertEqual(os.listdir(other), [])
        self.assertTrue(self.state_files("ue1"))

    def test_rebuild_takes_the_state_dir_of_one_instance(self):
        """Re-review R-M4: registry.meta and every entry lost, the only
        state file in a directory that is not its instance's default: the
        rebuild's "never set up" refusal names -i NAME --state-dir DIR,
        which vlte passes to that instance (it was ignored), and the
        rebuild is then accepted; setup-host is never reached."""
        self.setup_host()
        moved = os.path.join(self.root, "ue1-state")
        os.makedirs(moved, mode=0o700)
        self.vlte("-i", "ue1", "usim", "--state-dir", moved, "provision", "--new-usim", IMSI1,
                  "confirm", ok=True)
        os.unlink(os.path.join(self.reg, "registry", "registry.meta"))
        for name in self.entries():
            os.unlink(os.path.join(self.reg, "registry", name))
        proc = self.refused_unchanged("usim", "recover", "--rebuild-registry", "confirm",
                                      code=1)
        self.assertIn("setup-host", proc.stderr)
        self.assertIn("-i NAME --state-dir DIR recover --rebuild-registry", proc.stderr)
        # Two instances configured: --state-dir needs the one it is for.
        proc = self.refused_unchanged("usim", "--state-dir", moved, "recover",
                                      "--rebuild-registry", "confirm", code=2)
        self.assertIn("-i NAME", proc.stderr)
        proc = self.vlte("usim", "-i", "ue1", "--state-dir", moved, "recover",
                         "--rebuild-registry", "confirm", ok=True)
        self.assertIn("registry rebuilt", proc.stdout)
        # The host stays set up; its USIM, unproven, comes back with new
        # secrets only.
        self.refused_unchanged("usim", "setup-host", code=1)
        self.write_conf("ue1", IMSI1, "0f" * 16)
        self.vlte("-i", "ue1", "usim", "--state-dir", moved, "reprovision", "--new-secrets",
                  "confirm", ok=True)

    def test_usim_migrate_partial_then_resume(self):
        """Review M-3: a partial migrate is completed by --resume (the
        migrated USIM skipped, the other seeded, migration done last); a
        plain re-run stays refused, naming --resume."""
        self.partial_migrate()
        proc = self.refused_unchanged(*self.migrate_words(), code=1)
        self.assertIn("--resume", proc.stderr)
        self.assertIn(IMSI1, proc.stderr)
        proc = self.vlte(*self.migrate_words("--resume"), ok=True)
        self.assertIn("imsi %s: already migrated: skipped" % IMSI1, proc.stdout)
        self.assertIn("imsi %s: migrated" % IMSI2, proc.stdout)
        self.assertIn("migration done", proc.stdout)
        self.assertEqual(len(self.entries()), 2)
        for words in (self.migrate_words(), self.migrate_words("--resume")):
            proc = self.refused_unchanged(*words, code=1)
            self.assertIn("already done", proc.stderr)

    def test_usim_migrate_resume_refused_when_a_guard_fails(self):
        """Review I-4: --resume passes G4, G5 and G11 again, in
        virtuallte-usim; each refusal leaves the durable tree as it was."""
        self.partial_migrate()
        # G11: no note for unverified semantics.
        proc = self.refused_unchanged(*self.migrate_words("--resume", note=None), code=2)
        self.assertIn("--semantics-verified-by", proc.stderr)
        # G4: ue2 neither listed nor excluded; an unconfigured IMSI.
        self.migrate_file({IMSI1: "000000001000"})
        proc = self.refused_unchanged(*self.migrate_words("--resume"), code=2)
        self.assertIn(IMSI2, proc.stderr)
        self.migrate_file({IMSI1: "000000001000", IMSI2: "000000002000",
                           "001010000000009": "000000001000"})
        self.refused_unchanged(*self.migrate_words("--resume"), code=2)
        self.migrate_file({IMSI1: "000000001000", IMSI2: "000000002000"})
        # G5: an active unit, a live process (this test's own sleep, its
        # name given to the probe in place of virtuallte), an answering
        # control socket.
        live = subprocess.Popen(["/bin/sleep", "60"])
        self.addCleanup(live.wait)
        self.addCleanup(live.kill)
        for env in ({"VLTE_USIM_TEST_UNITS": "virtuallte@ue2.service"},
                    {"VLTE_USIM_TEST_PROC": "sleep"}):
            proc = self.refused_unchanged(*self.migrate_words("--resume"), env=env,
                                          code=1)
            self.assertIn("stop every instance", proc.stderr)
        with FakeServer(self.run_dir, "ue2", hello={"event": "x"}):
            proc = self.refused_unchanged(*self.migrate_words("--resume"), code=1)
        self.assertIn("control socket", proc.stderr)
        # A state directory missing: checked before any write.
        rmtree(self.state_dir("ue2"))
        proc = self.refused_unchanged(*self.migrate_words("--resume"), code=1)
        self.assertIn("must exist", proc.stderr)
        os.makedirs(self.state_dir("ue2"), mode=0o700)
        # Not root.
        self.refused_unchanged(*self.migrate_words("--resume"), env=self.not_root(),
                               code=1)
        self.vlte(*self.migrate_words("--resume"), ok=True)

    def test_usim_migrate_first_refusal_names_a_plain_rerun(self):
        """The first USIM to seed refuses: nothing is migrated, so the
        refusal names a plain migrate, never --resume (which is refused
        there, "no partial migrate"); the command it names is accepted."""
        self.setup_host()
        self.migrate_file({IMSI1: "000000001000", IMSI2: "000000002000"})
        proc = self.vlte(*self.migrate_words(),
                         env={"VLTE_USIM_TEST_SEED_FAIL": "lock_instance:1"}, ok=False)
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertIn("nothing was migrated", proc.stderr)
        self.assertIn("(no --resume)", proc.stderr)
        self.assertEqual(self.entries(), [])
        self.refused_unchanged(*self.migrate_words("--resume"), code=1)
        self.vlte(*self.migrate_words(), ok=True)

    def test_usim_migrate_resume_without_partial_refused(self):
        self.setup_host()
        self.migrate_file({IMSI1: "000000001000", IMSI2: "000000002000"})
        proc = self.refused_unchanged(*self.migrate_words("--resume"), code=1)
        self.assertIn("no partial migrate", proc.stderr)

    def test_usim_migrate_checks_every_state_dir_before_any_write(self):
        """Review I-4: a missing state directory (the second one) refuses
        before the first USIM is seeded."""
        self.setup_host()
        rmtree(self.state_dir("ue2"))
        self.migrate_file({IMSI1: "000000001000", IMSI2: "000000002000"})
        proc = self.refused_unchanged(*self.migrate_words(), code=1)
        self.assertIn("ue2", proc.stderr)
        self.assertEqual(self.entries(), [])
        # Re-review R-M8: migrate takes no --state-dir; the exit for a
        # directory that is not root's default is the configuration's.
        self.assertIn("[sim] state_dir", proc.stderr)

    def test_usim_migrate_guards_are_virtuallte_usims(self):
        """Review I-4: virtuallte-usim migrate, called without vlte,
        enforces G4, G5 and G11 itself; the raw steps are gone."""
        self.setup_host()
        self.migrate_file({IMSI1: "000000001000", IMSI2: "000000002000"})
        base = ["migrate", "--sqn-file", self.sqn_file]
        note = ["--semantics-verified-by", "lab"]
        before = self.tree()
        for words, env, code, text in (
                (base + ["confirm"], None, 2, "--semantics-verified-by"),
                (["migrate", "--sqn-file", self.sqn_file + ".1"] + note + ["confirm"], None,
                 1, "sqn-file"),
                (base + note + ["--exclude", IMSI1, "confirm"], None, 2, "both listed"),
                (base + note + ["confirm"], {"VLTE_USIM_TEST_UNITS": "virtuallte@ue1.service"},
                 1, "stop every instance"),
                (["--config", os.path.join(self.conf, "ue1.conf"), "--instance", "ue1"] +
                 base + note + ["confirm"], None, 2, "no --config"),
                (["migrate-usim", IMSI1, "000000001000", "open5gs", "confirm"], None, 2, "usage"),
                (["migrate-commit", "--migrated", IMSI1, "confirm"], None, 2, "usage")):
            proc = self.admin(*words, env=env)
            self.assertEqual(proc.returncode, code, (words, proc.stderr))
            self.assertIn(text, proc.stderr)
            self.assertEqual(self.tree(), before, words)
        with open(self.sqn_file, "w") as fh:
            fh.write("%s 000000001000 last-used open5gs\n" % IMSI1)
        proc = self.admin(*(base + note + ["confirm"]))
        self.assertEqual(proc.returncode, 2, proc.stderr)
        self.assertIn(IMSI2, proc.stderr)
        self.assertEqual(self.tree(), before)

    def test_usim_migrate_never_excludes_a_provisioned_usim(self):
        """Review I-1 (the review's exp-py-2): a USIM provisioned before the
        migration is never excluded (it would be blocked, then unblocked by
        a rebuild); unlisted, it is reported already provisioned, neither
        seeded nor excluded, and a rebuild keeps every block."""
        self.setup_host()
        self.vlte("usim", "provision", "--new-usim", IMSI1, "confirm", ok=True)
        self.migrate_file({IMSI2: "000000002000"})
        proc = self.refused_unchanged(*self.migrate_words("--exclude", IMSI1), code=1)
        self.assertIn("never excluded", proc.stderr)
        # Listed: it is not seeded again.
        self.migrate_file({IMSI1: "000000001000", IMSI2: "000000002000"})
        proc = self.refused_unchanged(*self.migrate_words(), code=1)
        self.assertIn("already provisioned", proc.stderr)
        self.migrate_file({IMSI2: "000000002000"})
        proc = self.vlte(*self.migrate_words(), ok=True)
        self.assertIn("imsi %s: already provisioned (origin new-declared): neither seeded "
                      "nor excluded" % IMSI1, proc.stdout)
        self.assertEqual(len(self.entries()), 2)
        os.unlink(os.path.join(self.reg, "registry", "registry.meta"))
        self.vlte("usim", "recover", "--rebuild-registry", "confirm", ok=True)
        self.vlte("-i", "ue1", "usim", "recover", "confirm", ok=True)

    def test_usim_migrate_block_survives_a_rebuild(self):
        """Review I-1: an excluded (blocked) USIM has no entry, so a rebuilt
        registry never lifts its block: it stays refused."""
        self.setup_host()
        self.migrate_file({IMSI1: "000000001000"})
        self.vlte(*self.migrate_words("--exclude", IMSI2), ok=True)
        os.unlink(os.path.join(self.reg, "registry", "registry.meta"))
        self.vlte("usim", "recover", "--rebuild-registry", "confirm", ok=True)
        self.refused_unchanged("usim", "provision", "--new-usim", IMSI2, "confirm", code=1)
        self.refused_unchanged("-i", "ue2", "usim", "recover", "confirm", code=1)

    def test_root_needs_the_state_dir_and_takes_state_dir(self):
        """Root never creates an instance's state directory; --state-dir
        names one that is not the default (a non-root daemon's)."""
        self.provisioned()
        real = self.state_dir("ue1")
        moved = os.path.join(self.root, "ue1-state")
        os.rename(real, moved)
        proc = self.refused_unchanged("-i", "ue1", "usim", "recover", "confirm", code=1)
        self.assertIn("must exist", proc.stderr)
        self.assertFalse(os.path.exists(real))
        # --state-dir reaches the directory where the instance's state is.
        self.vlte("usim", "transfer", "ue1", "--state-dir", moved, "confirm", ok=True)
        for name in self.state_files_in(moved):
            os.unlink(os.path.join(moved, name))
        self.vlte("-i", "ue1", "usim", "recover", "--state-dir", moved, "confirm", ok=True)
        self.assertTrue(self.state_files_in(moved))
        self.assertFalse(os.path.exists(real))

    def state_files_in(self, path):
        return [fname for fname in os.listdir(path) if not fname.endswith(".lock")]

    def test_usim_migrate_sqn_file_seeds_every_slot(self):
        """The value as given, for each USIM (every slot: the module's
        test_migrate_last_used_vs_next_semantics)."""
        self.setup_host()
        self.migrate_file({IMSI1: "000000001000", IMSI2: "000000002000"})
        self.vlte(*self.migrate_words(), ok=True)
        self.assertEqual(len(self.entries()), 2)
        for name in ("ue1", "ue2"):
            self.assertTrue(any(fname.endswith(".state") or fname.startswith("usim-")
                                for fname in os.listdir(self.state_dir(name))))

    # ---- recover, reprovision, transfer, evict -----------------------------

    def provisioned(self):
        self.setup_host()
        self.vlte("usim", "provision", "--new-usim", IMSI1, "confirm", ok=True)

    def state_files(self, name):
        return [fname for fname in os.listdir(self.state_dir(name))
                if not fname.endswith(".lock")]

    def test_usim_recover_requires_confirm(self):
        self.provisioned()
        self.refused_unchanged("-i", "ue1", "usim", "recover", code=2)

    def test_recover_sqn_ms_hex_not_a_source_cli(self):
        self.provisioned()
        proc = self.refused_unchanged("-i", "ue1", "usim", "recover", "0000000012c0",
                                      "confirm", code=2)
        self.assertIn("not a recover source", proc.stderr)
        # virtuallte-usim itself refuses it, naming why.
        before = self.tree()
        proc = subprocess.run([ADMIN, "--config", os.path.join(self.conf, "ue1.conf"),
                               "--instance", "ue1", "recover", "0000000012c0", "confirm"],
                              env=self.env, stderr=subprocess.PIPE,
                              stdout=subprocess.DEVNULL, universal_newlines=True)
        self.assertEqual(proc.returncode, 2)
        self.assertIn("not a recover source", proc.stderr)
        self.assertEqual(self.tree(), before)

    def test_usim_recover_default_jump_ahead(self):
        self.provisioned()
        for name in self.state_files("ue1"):
            os.unlink(os.path.join(self.state_dir("ue1"), name))
        proc = self.vlte("-i", "ue1", "usim", "recover", "confirm", ok=True)
        self.assertIn("recovered", proc.stdout)
        self.assertTrue(self.state_files("ue1"))

    def test_usim_recover_warns_lost_learned_keeps_configured_policy(self):
        self.provisioned()
        conf = os.path.join(self.conf, "ue1.conf")
        with open(conf, "rb") as fh:
            before = fh.read()
        for name in self.state_files("ue1"):
            os.unlink(os.path.join(self.state_dir("ue1"), name))
        proc = self.vlte("-i", "ue1", "usim", "recover", "confirm", ok=True)
        self.assertIn("AKAv2", proc.stderr)
        with open(conf, "rb") as fh:
            self.assertEqual(fh.read(), before)

    def test_usim_recover_lease_unknown_refused(self):
        self.provisioned()
        for name in self.entries():
            os.unlink(os.path.join(self.reg, "registry", name))
        proc = self.refused_unchanged("-i", "ue1", "usim", "recover", "confirm", code=1)
        self.assertIn("reprovision --new-secrets", proc.stderr)
        self.assertNotIn("usim recover", proc.stderr)

    def test_usim_reprovision_unchanged_identity_refused(self):
        self.provisioned()
        self.refused_unchanged("-i", "ue1", "usim", "reprovision", "--new-secrets",
                               "confirm", code=1)
        self.write_conf("ue1", IMSI1, "0f" * 16)
        self.refused_unchanged("-i", "ue1", "usim", "reprovision", "--new-secrets",
                               "confirm", env=self.not_root(), code=1)
        self.vlte("-i", "ue1", "usim", "reprovision", "--new-secrets", "confirm", ok=True)

    def test_usim_transfer_root_only(self):
        self.provisioned()
        self.refused_unchanged("usim", "transfer", "ue1", "confirm",
                               env=self.not_root(), code=1)
        self.vlte("usim", "transfer", "ue1", "confirm", ok=True)

    def test_transfer_refuses_identity_mismatch(self):
        self.provisioned()
        self.write_conf("ue1", IMSI1, "0f" * 16)
        proc = self.refused_unchanged("usim", "transfer", "ue1", "confirm", code=1)
        self.assertIn("identity", proc.stderr)

    def test_root_ops_refuse_symlinks(self):
        self.provisioned()
        real = self.state_dir("ue1")
        moved = os.path.join(self.root, "elsewhere")
        os.rename(real, moved)
        os.symlink(moved, real)
        for words in (["usim", "transfer", "ue1", "confirm"],
                      ["-i", "ue1", "usim", "recover", "confirm"]):
            self.refused_unchanged(*words, code=1)

    def test_usim_evict_root_only_and_own_entry_refused(self):
        self.provisioned()
        self.refused_unchanged("usim", "evict", IMSI1, "confirm", env=self.not_root(),
                               code=1)
        # Its own entry (the configured identity) is never evicted.
        self.refused_unchanged("usim", "evict", IMSI1, "confirm", code=1)
        self.write_conf("ue1", IMSI1, "0f" * 16)
        self.vlte("usim", "evict", IMSI1, "confirm", ok=True)
        self.assertEqual(self.entries(), [])

    def test_usim_rebuild_registry_then_migrate_refused(self):
        self.provisioned()
        os.unlink(os.path.join(self.reg, "registry", "registry.meta"))
        self.refused_unchanged("usim", "recover", "--rebuild-registry", "confirm",
                               env=self.not_root(), code=1)
        proc = self.vlte("usim", "recover", "--rebuild-registry", "confirm", ok=True)
        self.assertIn("1 proven", proc.stdout)
        self.migrate_file({IMSI1: "000000001000", IMSI2: "000000002000"})
        self.refused_unchanged(*self.migrate_words(), code=1)
        # ue2 has no valid entry: status unknown, new-usim refused.
        self.refused_unchanged("usim", "provision", "--new-usim", IMSI2, "confirm",
                               code=1)

    def test_usim_rebuild_needs_no_state_dir(self):
        """Review I-5: the rebuild reads the registry (and a state file
        where one is found): a configured instance whose state directory
        is gone does not refuse it, and its proven entry stays proven."""
        self.setup_host()
        self.vlte("usim", "provision", "--new-usim", IMSI1, "confirm", ok=True)
        self.vlte("usim", "provision", "--new-usim", IMSI2, "confirm", ok=True)
        rmtree(self.state_dir("ue2"))
        os.unlink(os.path.join(self.reg, "registry", "registry.meta"))
        proc = self.vlte("usim", "recover", "--rebuild-registry", "confirm", ok=True)
        self.assertIn("2 proven", proc.stdout)
        self.assertFalse(os.path.exists(self.state_dir("ue2")))
        self.assertTrue(os.path.exists(os.path.join(self.reg, "registry", "registry.meta")))

    def test_usim_rebuild_on_a_host_never_set_up_names_setup_host(self):
        """Review M-1: no registry.meta and no entry: refused, nothing
        written, setup-host named."""
        proc = self.refused_unchanged("usim", "recover", "--rebuild-registry", "confirm",
                                      code=1)
        self.assertIn("setup-host", proc.stderr)
        self.assertFalse(os.path.exists(os.path.join(self.reg, "registry",
                                                     "registry.meta")))
        self.vlte("usim", "setup-host", ok=True)

    def test_usim_new_usim_is_roots_and_never_the_daemons(self):
        """Review I-2: provision --new-usim is a root verb of virtuallte-usim;
        with the instance running, vlte does not route it to the daemon."""
        self.setup_host()
        self.refused_unchanged("usim", "provision", "--new-usim", IMSI1, "confirm",
                               env=self.not_root(), code=1)
        with FakeServer(self.run_dir, "ue1", responses={}) as srv:
            self.vlte("usim", "provision", "--new-usim", IMSI1, "confirm", ok=True)
        self.assertNotIn("usim provision new-usim %s confirm" % IMSI1, list(srv.requests))
        self.assertEqual(len(self.entries()), 1)


    # ---- the adversarial review of S3-5e, inverted (fix round 3) -----------

    def aka_in(self, name, seq, state_dir):
        """aka() with the instance's state directory given (--state-dir)."""
        proc = self.admin("--config", os.path.join(self.conf, name + ".conf"),
                          "--instance", name, "--state-dir", state_dir, "test-aka", str(seq))
        return proc.returncode, (proc.stdout + proc.stderr).strip()

    def moved_dir(self):
        moved = os.path.join(self.root, "ue1-moved")
        os.makedirs(moved, mode=0o700)
        return moved

    def assert_replay_refused(self, code_out):
        code, out = code_out
        self.assertEqual(code, 1, out)
        self.assertIn("sync_failure", out)

    def assert_recover_named_first(self, out):
        self.assertIn("moved", out)
        self.assertLess(out.index("vlte usim recover"), out.index("vlte usim transfer"), out)

    def test_transfer_back_never_replays_cli(self):
        """A-I1 (T1): ue1 moves to another state directory (transfer, then
        recover there: lost), authenticates at SEQ 70000, and moves back
        with transfer: the state it left there is seeded from the lease,
        SEQ 70000 is never fresh again, and the WARN says AKAv2 is unknown."""
        self.provisioned()
        self.assertEqual(self.aka("ue1", 1000), (0, "fresh: accepted"))
        moved = self.moved_dir()
        self.vlte("usim", "transfer", "ue1", "--state-dir", moved, "confirm", ok=True)
        code, out = self.aka_in("ue1", 2000, moved)
        self.assertEqual(code, 1, out)
        self.assertIn("lost", out)
        self.vlte("-i", "ue1", "usim", "recover", "--state-dir", moved, "confirm", ok=True)
        self.assertEqual(self.aka_in("ue1", 70000, moved), (0, "fresh: accepted"))
        code, out = self.aka("ue1", 70000)
        self.assertEqual(code, 1, out)
        self.assert_recover_named_first(out)
        proc = self.vlte("usim", "transfer", "ue1", "confirm", ok=True)
        self.assertIn("AKAv2", proc.stderr)
        self.assertIn("aka-reset", proc.stderr)
        self.assert_replay_refused(self.aka("ue1", 70000))
        self.assertEqual(self.aka("ue1", 300000), (0, "fresh: accepted"))

    def test_recover_then_transfer_back_never_replays_cli(self):
        """A-I1 (T1b): the move out by recover (the moved hint's first
        verb), the way back by transfer: SEQ 70000 stays refused."""
        self.provisioned()
        self.assertEqual(self.aka("ue1", 1000), (0, "fresh: accepted"))
        moved = self.moved_dir()
        code, out = self.aka_in("ue1", 2000, moved)
        self.assertEqual(code, 1, out)
        self.assert_recover_named_first(out)
        self.vlte("-i", "ue1", "usim", "recover", "--state-dir", moved, "confirm", ok=True)
        self.assertEqual(self.aka_in("ue1", 70000, moved), (0, "fresh: accepted"))
        self.vlte("usim", "transfer", "ue1", "confirm", ok=True)
        self.assert_replay_refused(self.aka("ue1", 70000))

    def test_recover_back_marks_akav2_unknown_cli(self):
        """Fix round 4: recover out to another directory, then recover back
        into the configured one, which still holds the older state: SEQ 70000
        stays refused, and the WARN says the learned AKAv2 preferences are
        unknown until aka-reset (the ones found there may be older)."""
        self.provisioned()
        self.assertEqual(self.aka("ue1", 1000), (0, "fresh: accepted"))
        moved = self.moved_dir()
        self.vlte("-i", "ue1", "usim", "recover", "--state-dir", moved, "confirm", ok=True)
        self.assertEqual(self.aka_in("ue1", 70000, moved), (0, "fresh: accepted"))
        proc = self.vlte("-i", "ue1", "usim", "recover", "confirm", ok=True)
        self.assertIn("another state directory", proc.stderr)
        self.assertIn("AKAv2 preferences are unknown", proc.stderr)
        self.assertIn("aka-reset", proc.stderr)
        self.assert_replay_refused(self.aka("ue1", 70000))

    def test_two_instances_same_usim_never_replay_cli(self):
        """A-I1, two instances configured with the same USIM (ue1, ue1b,
        each its own state directory), started in turn: each moved refusal
        resolved by a verb its hint names; no SEQ accepted by one is fresh
        for the other."""
        self.provisioned()
        self.write_conf("ue1b", IMSI1, K1)
        os.makedirs(self.state_dir("ue1b"), mode=0o700)
        self.assertEqual(self.aka("ue1", 500), (0, "fresh: accepted"))
        code, out = self.aka("ue1b", 600)
        self.assertEqual(code, 1, out)
        self.assert_recover_named_first(out)
        self.vlte("-i", "ue1b", "usim", "recover", "confirm", ok=True)
        self.assertEqual(self.aka("ue1b", 66000), (0, "fresh: accepted"))
        code, out = self.aka("ue1", 66000)
        self.assertEqual(code, 1, out)
        self.assert_recover_named_first(out)
        self.vlte("usim", "transfer", "ue1", "confirm", ok=True)
        self.assert_replay_refused(self.aka("ue1", 66000))
        self.vlte("usim", "transfer", "ue1b", "confirm", ok=True)
        self.assert_replay_refused(self.aka("ue1b", 66000))

    def test_reprovision_aba_never_replays_cli(self):
        """A-I2 (R1): a K typo, then the typo fixed, each through the
        identity refusal's exit (reprovision --new-secrets): with a valid
        entry it seeds from the lease, so SEQ 5000 is never fresh again with
        the real K; the WARN says AKAv2 is unknown (A-M3)."""
        self.provisioned()
        self.assertEqual(self.aka("ue1", 5000), (0, "fresh: accepted"))
        self.write_conf("ue1", IMSI1, K3)
        code, out = self.aka("ue1", 6000)
        self.assertEqual(code, 1, out)
        self.assertIn("identity", out)
        proc = self.vlte("-i", "ue1", "usim", "reprovision", "--new-secrets", "confirm", ok=True)
        self.assertIn("AKAv2", proc.stderr)
        self.assertIn("aka-reset", proc.stderr)
        self.assert_replay_refused(self.aka("ue1", 5000))
        self.write_conf("ue1", IMSI1, K1)
        self.vlte("-i", "ue1", "usim", "reprovision", "--new-secrets", "confirm", ok=True)
        self.assert_replay_refused(self.aka("ue1", 5000))
        self.assertEqual(self.aka("ue1", 300000), (0, "fresh: accepted"))

    def test_usim_evict_refused_until_meta_sound_cli(self):
        """A-M2: registry.meta lost and ue1's entry corrupt: evict is
        refused, nothing changed, and the rebuild is named."""
        self.provisioned()
        self.assertEqual(self.aka("ue1", 4000), (0, "fresh: accepted"))
        os.unlink(os.path.join(self.reg, "registry", "registry.meta"))
        path = self.entry_of(IMSI1)
        with open(path, "rb") as fh:
            data = bytearray(fh.read())
        data[len(data) // 2] ^= 0xff
        os.chmod(path, 0o600)
        with open(path, "wb") as fh:
            fh.write(bytes(data))
        proc = self.refused_unchanged("-i", "ue1", "usim", "evict", IMSI1, "confirm", code=1)
        self.assertIn("recover --rebuild-registry", proc.stderr)

    # ---- the adversarial re-check A2-I1, inverted (fix round 5) ------------

    def test_renewal_then_old_secrets_never_replay_cli(self):
        """A2-I1 (I2c): the renewal the exhausted refusal documents (new
        secrets K3 configured, evict, reprovision), then the old K1 back
        through the identity refusal's exit: evict recorded K1's lease, so
        K3 starts from 0 (fix round 6) and the reprovision seeds K1 from
        that record: SEQ 70000 is never fresh again for K1."""
        self.provisioned()
        self.assertEqual(self.aka("ue1", 70000), (0, "fresh: accepted"))
        self.write_conf("ue1", IMSI1, K3)
        self.vlte("-i", "ue1", "usim", "evict", IMSI1, "confirm", ok=True)
        self.vlte("-i", "ue1", "usim", "reprovision", "--new-secrets", "confirm", ok=True)
        # Fix round 6: evict recorded K1's lease, so case 4 does not
        # inherit K1's state: K3 starts from 0 (its SEQs are its own).
        self.assertEqual(self.aka("ue1", 1), (0, "fresh: accepted"))
        self.assertEqual(self.aka("ue1", 70010), (0, "fresh: accepted"))
        self.write_conf("ue1", IMSI1, K1)
        code, out = self.aka("ue1", 70000)
        self.assertEqual(code, 1, out)
        self.assertIn("identity", out)
        self.vlte("-i", "ue1", "usim", "reprovision", "--new-secrets", "confirm", ok=True)
        self.assert_replay_refused(self.aka("ue1", 70000))
        self.assert_replay_refused(self.aka("ue1", 196608))
        self.assertEqual(self.aka("ue1", 196609), (0, "fresh: accepted"))

    def test_rebuild_restores_history_cli(self):
        """R3-1 (the adversarial re-check's RB2, minimal): K1 at SEQ
        300000, the documented renewal to K3 (evict, reprovision), then
        registry.meta lost and the documented rebuild: K3's entry and state
        carry K1's record (fix round 7), so K1 brought back is seeded above
        it: SEQ 300000 is never fresh again."""
        self.provisioned()
        self.assertEqual(self.aka("ue1", 300000), (0, "fresh: accepted"))
        self.write_conf("ue1", IMSI1, K3)
        self.vlte("-i", "ue1", "usim", "evict", IMSI1, "confirm", ok=True)
        self.vlte("-i", "ue1", "usim", "reprovision", "--new-secrets", "confirm", ok=True)
        self.assertEqual(self.aka("ue1", 10), (0, "fresh: accepted"))
        os.unlink(os.path.join(self.reg, "registry", "registry.meta"))
        code, out = self.aka("ue1", 11)
        self.assertEqual(code, 1, out)
        proc = self.vlte("usim", "recover", "--rebuild-registry", "confirm", ok=True)
        # ue2 (configured, never provisioned: nothing to restore) is named,
        # ue1 is not.
        self.assertNotIn("imsi %s: no copy" % IMSI1, proc.stdout + proc.stderr)
        self.write_conf("ue1", IMSI1, K1)
        code, out = self.aka("ue1", 300000)
        self.assertEqual(code, 1, out)
        self.assertIn("identity", out)
        self.vlte("-i", "ue1", "usim", "reprovision", "--new-secrets", "confirm", ok=True)
        self.assert_replay_refused(self.aka("ue1", 300000))

    def test_triple_loss_warns_cli(self):
        """Fix round 7: registry.meta, ue1's entry and its state all lost
        (ue2's entry kept: a host set up): the rebuild, the refusal and the
        reprovision say that secrets used under that IMSI before would
        replay, so that only genuinely new ones may be given."""
        self.provisioned()
        self.write_conf("ue2", IMSI2, K2)
        self.vlte("usim", "provision", "--new-usim", IMSI2, "confirm", ok=True)
        self.assertEqual(self.aka("ue1", 70000), (0, "fresh: accepted"))
        os.unlink(os.path.join(self.reg, "registry", "registry.meta"))
        self.lose("ue1", IMSI1)
        proc = self.vlte("usim", "recover", "--rebuild-registry", "confirm", ok=True)
        self.assertIn("imsi %s: no copy" % IMSI1, proc.stdout + proc.stderr)
        self.assertIn("would replay", proc.stdout + proc.stderr)
        code, out = self.aka("ue1", 1)
        self.assertEqual(code, 1, out)
        self.assertIn("would replay", out)
        self.assertIn("genuinely new secrets", out)
        self.write_conf("ue1", IMSI1, K3)
        proc = self.vlte("-i", "ue1", "usim", "reprovision", "--new-secrets", "confirm", ok=True)
        self.assertIn("would replay", proc.stdout + proc.stderr)

    def test_unconfigured_at_rebuild_never_replays_cli(self):
        """Fix round 8 (A4-I1, the adversarial re-check's UCcli): K1 at SEQ
        300000, the documented renewal to K3, ue2 on the host, K1 configured
        again and K3 evicted (its state stays); ue1 out of the configuration
        while registry.meta is lost and rebuilt; ue1 back with K1. The
        reprovision reads K3's state: without its entry nothing proves it
        current, K1 counts as unknown: refused, with the warning; SEQ 300000
        is never fresh again."""
        self.provisioned()
        self.assertEqual(self.aka("ue1", 300000), (0, "fresh: accepted"))
        self.write_conf("ue1", IMSI1, K3)
        self.vlte("-i", "ue1", "usim", "evict", IMSI1, "confirm", ok=True)
        self.vlte("-i", "ue1", "usim", "reprovision", "--new-secrets", "confirm", ok=True)
        self.assertEqual(self.aka("ue1", 10), (0, "fresh: accepted"))
        self.vlte("usim", "provision", "--new-usim", IMSI2, "confirm", ok=True)
        self.write_conf("ue1", IMSI1, K1)
        self.vlte("-i", "ue1", "usim", "evict", IMSI1, "confirm", ok=True)
        off = os.path.join(self.root, "ue1.conf.off")
        os.rename(os.path.join(self.conf, "ue1.conf"), off)
        os.unlink(os.path.join(self.reg, "registry", "registry.meta"))
        self.vlte("usim", "recover", "--rebuild-registry", "confirm", ok=True)
        os.rename(off, os.path.join(self.conf, "ue1.conf"))
        proc = self.vlte("-i", "ue1", "usim", "reprovision", "--new-secrets", "confirm", ok=False)
        self.assertIn("identity", proc.stdout + proc.stderr)
        self.assertIn("would replay", proc.stdout + proc.stderr)
        code, out = self.aka("ue1", 300000)
        self.assertEqual(code, 1, out)
        self.assertNotIn("fresh: accepted", out)

    def test_entry_lost_new_secrets_then_old_secrets_refused_cli(self):
        """A2-I1 (I2b): ue1's entry is lost, genuinely new K3 is
        reprovisioned (case 4), then K1 comes back: K1's lease is unknown
        (its entry was lost while it ran): refused, new secrets needed,
        nothing changed; SEQ 70000 is never fresh again."""
        self.provisioned()
        self.assertEqual(self.aka("ue1", 70000), (0, "fresh: accepted"))
        os.unlink(self.entry_of(IMSI1))
        code, out = self.aka("ue1", 70001)
        self.assertEqual(code, 1, out)
        self.write_conf("ue1", IMSI1, K3)
        self.vlte("-i", "ue1", "usim", "reprovision", "--new-secrets", "confirm", ok=True)
        self.assert_replay_refused(self.aka("ue1", 70000))
        self.assertEqual(self.aka("ue1", 70010), (0, "fresh: accepted"))
        self.write_conf("ue1", IMSI1, K1)
        proc = self.refused_unchanged("-i", "ue1", "usim", "reprovision", "--new-secrets",
                                      "confirm", code=1)
        self.assertIn("cannot bound", proc.stderr)
        self.assertIn("new secrets are needed", proc.stderr)
        code, out = self.aka("ue1", 70000)
        self.assertEqual(code, 1, out)
        self.assertNotIn("fresh", out)

    # ---- the first start without a verb (owner rulings 2026-12-29) ----------

    def prestart(self, name, env=None):
        """The unit's ExecStartPre for instance name."""
        return self.admin("--config", os.path.join(self.conf, name + ".conf"),
                          "--instance", name, "prestart", env=env)

    def witness(self):
        return os.path.join(self.conf, "usim-host.witness")

    def declaration(self, name):
        return os.path.join(self.conf, name + ".usim-new")

    def meta(self):
        return os.path.join(self.reg, "registry", "registry.meta")

    def declare(self, imsi, ok=True):
        return self.vlte("usim", "declare-new", imsi, "confirm", ok=ok)

    def shared_dirs(self):
        """The two shared directories, empty, as the package's tmpfiles.d
        entry makes them (and makes them again at boot)."""
        for sub in ("registry", "locks"):
            path = os.path.join(self.reg, sub)
            os.makedirs(path)
            os.chown(path, -1, os.getegid())
            os.chmod(path, 0o3770)

    def lose_registry(self):
        rmtree(os.path.join(self.reg, "registry"))
        rmtree(os.path.join(self.reg, "locks"))
        self.shared_dirs()

    def test_prestart_initialises_a_host_without_trace_and_seeds_no_usim(self):
        proc = self.prestart("ue1")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("host initialised", proc.stdout)
        self.assertIn("no local trace", proc.stdout)
        self.assertTrue(os.path.exists(self.meta()))
        st = os.lstat(self.witness())
        self.assertTrue(stat.S_ISREG(st.st_mode))
        self.assertEqual(stat.S_IMODE(st.st_mode), 0o644)
        # Without a declaration no USIM is provisioned, and none authenticates.
        self.assertEqual(self.entries(), [])
        self.assertEqual(self.state_files("ue1"), [])
        self.assertEqual(self.aka("ue1", 1)[0], 1)
        # A second start changes nothing.
        before = self.tree()
        proc = self.prestart("ue1")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertNotIn("host initialised", proc.stdout)
        self.assertEqual(self.tree(), before)

    def test_prestart_root_only_and_no_sim(self):
        proc = self.prestart("ue1", env=self.not_root())
        self.assertEqual(proc.returncode, 1)
        self.assertFalse(os.path.exists(self.meta()))
        with open(os.path.join(self.conf, "ue9.conf"), "w") as fh:
            fh.write("[sim]\nsim_present=false\n")
        proc = self.prestart("ue9")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("no SIM", proc.stdout)
        self.assertFalse(os.path.exists(self.meta()))
        self.assertFalse(os.path.exists(self.witness()))

    def test_declared_usim_is_provisioned_at_the_first_start_once(self):
        """The nominal path: configure and declare, start, use. The
        declaration is made before the state directory exists."""
        rmtree(self.state_dir("ue1"))
        self.shared_dirs()
        proc = self.declare(IMSI1)
        self.assertIn("declared", proc.stdout)
        st = os.lstat(self.declaration("ue1"))
        self.assertEqual(stat.S_IMODE(st.st_mode), 0o600)
        self.assertEqual(st.st_nlink, 1)
        with open(self.declaration("ue1")) as fh:
            text = fh.read()
        # Never a key, never the IMSI in clear.
        for secret in (K1, OPC, IMSI1):
            self.assertNotIn(secret, text)
        self.assertIn("already declared", self.declare(IMSI1).stdout)
        self.assertEqual(self.entries(), [])
        os.makedirs(self.state_dir("ue1"), mode=0o700)   # systemd's StateDirectory=
        proc = self.prestart("ue1")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("provisioned (new-declared", proc.stdout)
        self.assertFalse(os.path.exists(self.declaration("ue1")))
        self.assertEqual(self.entries(), [os.path.basename(self.entry_of(IMSI1))])
        self.assertEqual(self.aka("ue1", 5), (0, "fresh: accepted"))
        # Every later start: the state is kept, never seeded again.
        before = self.tree()
        proc = self.prestart("ue1")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("nothing to do", proc.stdout)
        self.assertEqual(self.tree(), before)
        self.assertEqual(self.aka("ue1", 5)[0], 1)       # the replay is refused
        # ue2, not declared, is not provisioned by its start.
        self.assertEqual(self.prestart("ue2").returncode, 0)
        self.assertEqual(len(self.entries()), 1)
        # A provisioned USIM takes no declaration.
        proc = self.declare(IMSI1, ok=False)
        self.assertIn("registered", proc.stderr)
        self.assertFalse(os.path.exists(self.declaration("ue1")))

    def test_declare_new_is_roots_and_one_imsi(self):
        proc = self.vlte("usim", "declare-new", IMSI1, "confirm", env=self.not_root(), ok=False)
        self.assertFalse(os.path.exists(self.declaration("ue1")))
        self.vlte("usim", "declare-new", IMSI1, ok=False)
        self.vlte("usim", "declare-new", "00101*", "confirm", ok=False)
        self.vlte("usim", "-i", "ue2", "declare-new", IMSI1, "confirm", ok=False)
        self.assertEqual([n for n in os.listdir(self.conf) if n.endswith(".usim-new")], [])
        del proc

    def test_declaration_is_bound_to_the_identity(self):
        """K changed between the declaration and the first start: refused."""
        self.declare(IMSI1)
        self.write_conf("ue1", IMSI1, K3)
        proc = self.prestart("ue1")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("identity", proc.stderr)
        self.assertEqual(self.entries(), [])
        self.assertTrue(os.path.exists(self.declaration("ue1")))
        # Nor does it serve another declaration silently.
        proc = self.declare(IMSI1, ok=False)
        self.assertIn("remove it", proc.stderr)
        # The same file under another instance's name: another IMSI.
        os.rename(self.declaration("ue1"), self.declaration("ue2"))
        self.assertEqual(self.prestart("ue2").returncode, 1)
        self.assertEqual(self.entries(), [])

    def test_declaration_that_is_not_roots_0600_file_is_refused(self):
        self.declare(IMSI1)
        os.chmod(self.declaration("ue1"), 0o644)
        self.assertEqual(self.prestart("ue1").returncode, 1)
        os.chmod(self.declaration("ue1"), 0o600)
        os.link(self.declaration("ue1"), self.declaration("ue1") + ".copy")
        self.assertEqual(self.prestart("ue1").returncode, 1)
        os.unlink(self.declaration("ue1") + ".copy")
        target = self.declaration("ue1") + ".real"
        os.rename(self.declaration("ue1"), target)
        os.symlink(target, self.declaration("ue1"))
        self.assertEqual(self.prestart("ue1").returncode, 1)
        self.assertEqual(self.entries(), [])
        os.unlink(self.declaration("ue1"))
        os.rename(target, self.declaration("ue1"))
        self.assertEqual(self.prestart("ue1").returncode, 0)
        self.assertEqual(len(self.entries()), 1)

    def test_a_declaration_gives_one_start_from_zero_whatever_is_lost(self):
        """The registry, the locks, the state and the witness all lost, the
        configuration kept (a reinstalled host): the used declaration is
        gone, so the USIM does not start from zero again on its own."""
        self.declare(IMSI1)
        self.assertEqual(self.prestart("ue1").returncode, 0)
        self.assertEqual(self.aka("ue1", 5), (0, "fresh: accepted"))
        self.lose_registry()
        for fname in os.listdir(self.state_dir("ue1")):
            os.unlink(os.path.join(self.state_dir("ue1"), fname))
        self.forget_host()
        proc = self.prestart("ue1")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("nothing provisioned", proc.stdout)
        self.assertEqual(self.entries(), [])
        self.assertEqual(self.aka("ue1", 5)[0], 1)

    def test_witness_without_registry_refuses_every_initialisation(self):
        self.declare(IMSI1)
        self.assertEqual(self.prestart("ue1").returncode, 0)
        self.lose_registry()
        for fname in os.listdir(self.state_dir("ue1")):
            os.unlink(os.path.join(self.state_dir("ue1"), fname))
        before = self.tree()
        proc = self.prestart("ue1")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("registry was lost", proc.stderr)
        proc = self.vlte("usim", "setup-host", ok=False)
        self.assertIn("registry was lost", proc.stderr)
        proc = self.declare(IMSI1, ok=False)
        self.assertIn("registry was lost", proc.stderr)
        proc = self.vlte("usim", "recover", "--rebuild-registry", "confirm", ok=False)
        self.assertIn("registry was lost", proc.stderr)
        self.assertEqual(self.tree(), before)
        self.assertFalse(os.path.exists(self.meta()))
        self.assertEqual(self.aka("ue1", 6)[0], 1)
        # Anything under that name counts as the witness.
        os.unlink(self.witness())
        os.symlink("/nonexistent", self.witness())
        self.assertEqual(self.prestart("ue1").returncode, 1)
        self.assertFalse(os.path.exists(self.meta()))
        # Root's explicit statement that the loss is known.
        os.unlink(self.witness())
        self.vlte("usim", "setup-host", ok=True)
        self.assertTrue(os.path.isfile(self.witness()))

    def test_prestart_never_initialises_over_a_trace(self):
        """No registry.meta and no witness (a host set up by an earlier
        build), but a USIM state or an entry is left: not a new host."""
        self.declare(IMSI2)
        self.assertEqual(self.prestart("ue2").returncode, 0)
        # An entry without registry.meta.
        os.unlink(self.meta())
        self.forget_host()
        proc = self.prestart("ue1")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("rebuild-registry", proc.stderr)
        self.assertFalse(os.path.exists(self.meta()))
        self.assertFalse(os.path.exists(self.witness()))
        # Another instance's USIM state without any registry.
        self.lose_registry()
        self.assertTrue(self.state_files("ue2"))
        proc = self.prestart("ue1")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("USIM state exists", proc.stderr)
        self.assertFalse(os.path.exists(self.meta()))
        self.assertFalse(os.path.exists(self.witness()))

    def test_witness_is_written_on_a_host_set_up_before_it_existed(self):
        self.setup_host()
        self.forget_host()                               # as an earlier build left it
        self.vlte("usim", "provision", "--new-usim", IMSI1, "confirm", ok=True)
        self.assertTrue(os.path.isfile(self.witness()))
        self.forget_host()
        self.assertEqual(self.prestart("ue1").returncode, 0)
        self.assertTrue(os.path.isfile(self.witness()))
        # ... and by the rebuild.
        os.unlink(self.meta())
        self.forget_host()
        self.vlte("usim", "recover", "--rebuild-registry", "confirm", ok=True)
        self.assertTrue(os.path.isfile(self.witness()))

    def test_prestart_never_recovers_reprovisions_or_migrates(self):
        """Every refusal of the state stays: a lost state, changed secrets
        and a USIM known to the host are left to their verbs, declared or
        not."""
        self.declare(IMSI1)
        self.assertEqual(self.prestart("ue1").returncode, 0)
        self.assertEqual(self.aka("ue1", 5), (0, "fresh: accepted"))
        # State lost, entry valid: no recover.
        for fname in self.state_files("ue1"):
            os.unlink(os.path.join(self.state_dir("ue1"), fname))
        before = self.tree()
        self.assertEqual(self.prestart("ue1").returncode, 0)
        self.assertEqual(self.tree(), before)
        self.assertEqual(self.aka("ue1", 6)[0], 1)
        # Entry lost too: known to registry.meta, a declaration is refused
        # and one put there by hand is void.
        os.unlink(self.entry_of(IMSI1))
        self.declare(IMSI1, ok=False)
        self.assertEqual(self.prestart("ue1").returncode, 0)
        self.assertEqual(self.entries(), [])
        # New secrets under a provisioned IMSI: no reprovision.
        self.declare(IMSI2)
        self.assertEqual(self.prestart("ue2").returncode, 0)
        self.write_conf("ue2", IMSI2, K3)
        self.declare(IMSI2, ok=False)
        before = self.tree()
        self.prestart("ue2")
        self.assertEqual(self.tree(), before)
        self.assertEqual(self.aka("ue2", 1)[0], 1)

    def test_an_old_usim_without_declaration_goes_through_migrate(self):
        """The upgrade from a build without the USIM state: the first start
        initialises the host and provisions nothing; migrate does."""
        for name in ("ue1", "ue2"):
            self.assertEqual(self.prestart(name).returncode, 0)
        self.assertEqual(self.entries(), [])
        self.migrate_file({IMSI1: "000000001000", IMSI2: "000000002000"})
        proc = self.vlte(*self.migrate_words(), ok=True)
        self.assertIn("migration done", proc.stdout)
        self.assertEqual(len(self.entries()), 2)
        self.assertEqual(self.prestart("ue1").returncode, 0)
        self.assertEqual(self.aka("ue1", 1)[0], 1)       # below the migrated SQN

    def stop_at(self, name, point):
        proc = self.prestart(name, env={"VLTE_USIM_TEST_AUTO_STOP": point})
        self.assertEqual(proc.returncode, 77, proc.stdout + proc.stderr)

    def test_initialisation_cut_before_the_witness(self):
        self.declare(IMSI1)
        self.stop_at("ue1", "meta")
        self.assertTrue(os.path.exists(self.meta()))
        self.assertFalse(os.path.exists(self.witness()))
        self.assertEqual(self.entries(), [])             # no USIM before the witness
        self.assertEqual(self.prestart("ue1").returncode, 0)
        self.assertTrue(os.path.isfile(self.witness()))
        self.assertEqual(len(self.entries()), 1)

    def test_start_cut_after_the_witness(self):
        self.declare(IMSI1)
        self.stop_at("ue1", "witness")
        self.assertEqual(self.entries(), [])
        self.assertTrue(os.path.exists(self.declaration("ue1")))
        self.assertEqual(self.prestart("ue1").returncode, 0)
        self.assertEqual(len(self.entries()), 1)

    def test_start_cut_once_the_declaration_is_used(self):
        """The declaration goes first: cut there, nothing of the USIM was
        written, and it is declared again; never seeded twice."""
        self.declare(IMSI1)
        self.stop_at("ue1", "consumed")
        self.assertFalse(os.path.exists(self.declaration("ue1")))
        self.assertEqual(self.entries(), [])
        self.assertEqual(self.state_files("ue1"), [])
        proc = self.prestart("ue1")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(self.entries(), [])
        self.assertEqual(self.aka("ue1", 1)[0], 1)
        self.declare(IMSI1)
        self.assertEqual(self.prestart("ue1").returncode, 0)
        self.assertEqual(self.aka("ue1", 1), (0, "fresh: accepted"))

    def test_provisioning_cut_after_its_record_keeps_the_existing_rule(self):
        """Cut between the record in registry.meta and the entry: as for
        provision --new-usim, these secrets are refused for good."""
        self.declare(IMSI1)
        self.stop_at("ue1", "entry")
        self.assertFalse(os.path.exists(self.declaration("ue1")))
        self.assertEqual(self.entries(), [])
        self.assertEqual(self.prestart("ue1").returncode, 0)
        self.assertEqual(self.entries(), [])
        proc = self.declare(IMSI1, ok=False)
        self.assertIn("record", proc.stderr)
        self.refused_unchanged("usim", "provision", "--new-usim", IMSI1, "confirm", code=1)
        self.assertEqual(self.aka("ue1", 1)[0], 1)

    def test_instances_started_together(self):
        """Eight instances whose units start at once on a host without
        trace: one initialisation, every declared USIM provisioned once."""
        names = ["ue1", "ue2"]
        for idx in range(3, 9):
            name, imsi = "ue%d" % idx, "00101000000000%d" % idx
            self.write_conf(name, imsi, "%032x" % (0x1000 + idx))
            os.makedirs(self.state_dir(name), mode=0o700)
            names.append(name)
        imsis = [IMSI1, IMSI2] + ["00101000000000%d" % idx for idx in range(3, 9)]
        self.shared_dirs()
        for imsi in imsis[:-1]:                          # the last one is not declared
            self.declare(imsi)
        procs = [subprocess.Popen([ADMIN, "--config", os.path.join(self.conf, n + ".conf"),
                                   "--instance", n, "prestart"], env=self.env,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                  universal_newlines=True) for n in names]
        outs = [p.communicate(timeout=120) + (p.returncode,) for p in procs]
        for out, err, code in outs:
            self.assertEqual(code, 0, out + err)
        self.assertEqual(sum("host initialised" in out for out, _, _ in outs), 1)
        self.assertEqual(sum("provisioned (new-declared" in out for out, _, _ in outs), 7)
        self.assertEqual(len(self.entries()), 7)
        self.assertTrue(os.path.isfile(self.witness()))
        self.assertEqual([n for n in os.listdir(self.conf) if ".usim-new" in n], [])
        for name in names[:-1]:
            self.assertEqual(self.aka(name, 1), (0, "fresh: accepted"), name)
        self.assertEqual(self.aka(names[-1], 1)[0], 1)

    def test_one_instance_started_twice_at_once_is_seeded_once(self):
        self.declare(IMSI1)
        procs = [subprocess.Popen([ADMIN, "--config", os.path.join(self.conf, "ue1.conf"),
                                   "--instance", "ue1", "prestart"], env=self.env,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                  universal_newlines=True) for _ in range(6)]
        outs = [p.communicate(timeout=120) + (p.returncode,) for p in procs]
        self.assertEqual(sum("provisioned (new-declared" in out for out, _, _ in outs), 1,
                         outs)
        self.assertEqual(len(self.entries()), 1)
        self.assertEqual(self.aka("ue1", 1), (0, "fresh: accepted"))
        self.assertEqual(self.aka("ue1", 1)[0], 1)


class ProductionAdmin(unittest.TestCase):
    def test_production_admin_has_no_test_seam(self):
        """virtuallte-usim (the installed one) never reads the test
        build's path injection."""
        prod = os.path.join(TOP, "virtuallte-usim")
        if not os.path.isfile(prod):
            self.skipTest("virtuallte-usim not built (needs libcrypto >= 3.0)")
        with open(prod, "rb") as fh:
            data = fh.read()
        for seam in (b"VLTE_USIM_TEST_ROOT", b"VLTE_USIM_TEST_META_UID",
                     b"VLTE_USIM_TEST_CONF_DIR", b"VLTE_USIM_TEST_UNITS",
                     b"VLTE_USIM_TEST_PROC", b"VLTE_USIM_TEST_SEED_FAIL",
                     b"VLTE_USIM_TEST_SYSTEMCTL", b"VLTE_USIM_TEST_SYSTEMD_RUN",
                     b"VLTE_USIM_TEST_PROBE_MS", b"test-aka",
                     b"VLTE_USIM_TEST_AUTO_STOP"):
            self.assertNotIn(seam, data)
        with open(ADMIN, "rb") as fh:
            self.assertIn(b"VLTE_USIM_TEST_ROOT", fh.read())

    def test_root_ignores_admin_and_conf_overrides(self):
        """As root, vlte runs the installed virtuallte-usim on the canonical
        configurations: VLTE_USIM_ADMIN and VLTE_CONF_DIR are a user's."""
        env = {"VLTE_USIM_ADMIN": "/tmp/not-the-admin", "VLTE_CONF_DIR": "/tmp/not-conf"}
        with mock.patch.dict(os.environ, env):
            with mock.patch.object(usim.os, "geteuid", lambda: 0):
                self.assertNotEqual(usim.admin_path(), "/tmp/not-the-admin")
                self.assertEqual(usim.conf_dir(), "/etc/virtuallte")
            with mock.patch.object(usim.os, "geteuid", lambda: 1000):
                self.assertEqual(usim.admin_path(), "/tmp/not-the-admin")
                self.assertEqual(usim.conf_dir(), "/tmp/not-conf")

    def test_admin_path_never_searches_path(self):
        with mock.patch.dict(os.environ, {"PATH": "/nonexistent"}):
            os.environ.pop("VLTE_USIM_ADMIN", None)
            path = usim.admin_path()
        self.assertIn(path, (usim.SYSTEM_ADMIN, os.path.join(TOP, "virtuallte-usim")))


class UsimCtl(unittest.TestCase):
    """status and aka-reset go through the instance's control socket."""

    def setUp(self):
        self.run_dir = short_tmpdir()
        self.addCleanup(rmtree, self.run_dir)

    def test_usim_status_has_no_id_sqn_or_rand(self):
        res = {"usim_state": "ok", "generation": 3, "origin": "new-declared",
               "rands": 2, "learned": 0, "learn_pending": False,
               "reduced_sync": False, "akav2_unknown": False}
        with FakeServer(self.run_dir, "ue1", responses={"usim status": res}) as srv:
            proc = subprocess.run([sys.executable, TOOL, "-i", "ue1", "usim", "status"],
                                  env=dict(os.environ, VLTE_RUNTIME_DIR=self.run_dir),
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                  universal_newlines=True, timeout=30)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("usim_state: ok", proc.stdout)
        self.assertIn("akav2_unknown: false", proc.stdout)
        self.assertEqual(list(srv.requests), ["usim status"])

    def test_usim_aka_reset_realm(self):
        with FakeServer(self.run_dir, "ue1", responses={
                "usim aka-reset ims.example": {"usim_state": "ok"}}) as srv:
            proc = subprocess.run([sys.executable, TOOL, "-i", "ue1", "usim",
                                   "aka-reset", "ims.example"],
                                  env=dict(os.environ, VLTE_RUNTIME_DIR=self.run_dir),
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                  universal_newlines=True, timeout=30)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(list(srv.requests),
                         ["usim aka-reset ims.example"])


if __name__ == "__main__":
    unittest.main()
