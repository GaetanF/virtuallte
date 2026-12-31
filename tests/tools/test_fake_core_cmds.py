"""fake_core's command FIFO (--cmd-fifo): one command per line, one reply
line (`ok <cmd> ...` or `err <reason>`) on stdout."""

import json
import os
import select
import signal
import socket
import subprocess
import sys
import time
import unittest

import fake_ue
from fake_ctl import rmtree, short_tmpdir

HERE = os.path.dirname(os.path.abspath(__file__))
FAKE_CORE = os.path.join(HERE, "..", "..", "tools", "bench", "fake_core")
# fake_core links libcrypto: the Makefile builds it only where libcrypto is.
NEEDS_CORE = unittest.skipUnless(os.access(FAKE_CORE, os.X_OK),
                                 "tools/bench/fake_core is not built (it needs libcrypto)")


class Core:
    """A fake_core with a command FIFO in a private temp dir."""

    def __init__(self, args=()):
        self.tmp = short_tmpdir()
        self.fifo = os.path.join(self.tmp, "cmd")
        self.log_path = os.path.join(self.tmp, "log")
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        probe.bind(("127.0.0.1", 0))
        self.port = probe.getsockname()[1]
        probe.close()
        self.ues = []
        self.pending = b""          # stdout bytes read, not yet a line
        with open(self.log_path, "wb") as log:
            self.proc = subprocess.Popen(
                [FAKE_CORE, "-q", "-p", str(self.port),
                 "--cmd-fifo", self.fifo] + list(args),
                stdout=subprocess.PIPE, stderr=log)
        self.wait_fifo()

    def ue(self, imsi="208010123456789", k=fake_ue.K, opc=fake_ue.OPC):
        ue = fake_ue.Ue(self.port, imsi, k, opc)
        self.ues.append(ue)
        return ue

    def log(self):
        with open(self.log_path, errors="replace") as f:
            return f.read()

    def wait_fifo(self):
        end = time.monotonic() + 5
        while not os.path.exists(self.fifo):
            if self.proc.poll() is not None or time.monotonic() > end:
                raise RuntimeError("fake_core did not create its FIFO "
                                   "(exit %s)" % self.proc.poll())
            time.sleep(0.01)

    def readline(self, timeout=5):
        """One stdout line, or a failure after `timeout` seconds. Reads the
        descriptor itself, so that a second line that arrived with the first
        is kept for the next call instead of hiding in a buffer select()
        cannot see."""
        end = time.monotonic() + timeout
        fd = self.proc.stdout.fileno()
        while b"\n" not in self.pending:
            left = end - time.monotonic()
            r = select.select([fd], [], [], max(left, 0))[0]
            if not r:
                raise AssertionError("no reply line")
            data = os.read(fd, 4096)
            if not data:
                raise AssertionError("fake_core closed its stdout")
            self.pending += data
        line, self.pending = self.pending.split(b"\n", 1)
        return line + b"\n"

    def cmd(self, line, timeout=5):
        """Send one command line, return the reply line."""
        fd = os.open(self.fifo, os.O_WRONLY)
        try:
            os.write(fd, (line + "\n").encode())
        finally:
            os.close(fd)
        try:
            return self.readline(timeout).decode().rstrip("\n")
        except AssertionError:
            raise AssertionError("no reply to %r" % line) from None

    def close(self):
        for ue in self.ues:
            ue.close()
        if self.proc.poll() is None:
            self.proc.send_signal(signal.SIGTERM)
        try:
            self.proc.wait(5)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()
        self.proc.stdout.close()
        rmtree(self.tmp)


class CryptoTest(unittest.TestCase):
    """The reference answers of the test UE's crypto, so that its chain is
    pinned (a wrong key stream would otherwise show as a failed AKA only)."""

    def test_aes128_fips197_c1(self):
        # FIPS 197 appendix C.1
        key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
        pt = bytes.fromhex("00112233445566778899aabbccddeeff")
        self.assertEqual(fake_ue.aes128_encrypt(key, pt).hex(),
                         "69c4e0d86a7b0430d8cdb78070b4c55a")

    def test_milenage_test_set_1(self):
        # TS 35.208 test set 1 (values of TS 35.207): f1, f2, f3, f4, f5
        k = bytes.fromhex("465b5ce8b199b49faa5f0a2ee238a6bc")
        rand = bytes.fromhex("23553cbe9637a89d218ae64dae47bf35")
        sqn = bytes.fromhex("ff9bb4d0b607")
        amf = bytes.fromhex("b9b9")
        opc = bytes.fromhex("cd63cb71954a9f4e48a5994e37a02baf")
        self.assertEqual(fake_ue.milenage_f1(k, opc, rand, sqn, amf).hex(),
                         "4a9ffac354dfafb3")
        res, ck, ik, ak = fake_ue.milenage_f2345(k, opc, rand)
        self.assertEqual(res.hex(), "a54211d5e3ba50bf")
        self.assertEqual(ck.hex(), "b40ba9a3c58b2a05bbf0d987b21bf8cb")
        self.assertEqual(ik.hex(), "f769bcd751044604127672711c6d3441")
        self.assertEqual(ak.hex(), "aa689c648370")
        # f1* and f5* (MAC-S, AK*), as the C Milenage gives them.
        self.assertEqual(
            fake_ue.milenage_f1star(k, opc, rand, sqn, amf).hex(),
            "01cfaf9ec4e871e9")
        self.assertEqual(fake_ue.milenage_f5star(k, opc, rand).hex(),
                         "451e8beca43b")


@NEEDS_CORE
class AuthTest(unittest.TestCase):
    """5G-AKA: one SEQ counter per subscriber (SQN = SEQ || IND, IND 0), a
    fresh RAND per challenge, resynchronisation on an AUTS."""

    def core(self, *args):
        core = Core(args)
        self.addCleanup(core.close)
        return core

    def test_seq_per_subscriber_across_ue_records(self):
        core = self.core()
        self.assertEqual(fake_ue.seq_ind(core.ue().register()), (1, 0))
        # The same subscriber from another address: another UE record,
        # the same counter.
        self.assertEqual(fake_ue.seq_ind(core.ue().register()), (2, 0))
        # Another subscriber has its own.
        self.assertEqual(
            fake_ue.seq_ind(core.ue("208010123456790").register()), (1, 0))
        # `forget` drops the keys, not the counter.
        ue = core.ue()
        ue.register()                                   # SEQ 3
        self.assertEqual(core.cmd("forget"), "ok forget 4 ue")
        ue.rrc_setup(fake_ue.Ue.REG_REQUEST_GUTI)
        ue.recv_nas()                                   # Identity Request
        ue.send_nas(fake_ue.Ue.identity_response())
        rand, sqn = ue.challenge()
        self.assertEqual(fake_ue.seq_ind(sqn), (4, 0))

    def test_rand_differs_per_challenge(self):
        ue = self.core().ue()
        ue.rrc_setup(fake_ue.Ue.reg_request())
        first, _ = ue.challenge()
        ue.rrc_setup(fake_ue.Ue.reg_request())
        second, _ = ue.challenge()
        self.assertNotEqual(first, second)

    def test_initial_seq_option(self):
        core = self.core("--initial-seq", "1000")
        self.assertEqual(fake_ue.seq_ind(core.ue().register()), (1000, 0))
        for bad in ("0", "8796093022208", "x"):
            r = subprocess.run([FAKE_CORE, "-q", "-p", "0", "--initial-seq",
                                bad], capture_output=True, timeout=10)
            self.assertEqual(r.returncode, 2, bad)
            self.assertIn(b"--initial-seq", r.stderr)

    def test_subscriber_option_keys(self):
        """--subscriber IMSI:K:OPC: that subscriber is challenged with its
        own key and OPc, every other with the bench's."""
        k2 = bytes.fromhex("0f1e2d3c4b5a69788796a5b4c3d2e1f0")
        opc2 = bytes.fromhex("1032547698badcfe0123456789abcdef")
        core = self.core("--subscriber",
                         "208010000000002:%s:%s" % (k2.hex(), opc2.hex()))
        self.assertEqual(fake_ue.seq_ind(
            core.ue("208010000000002", k2, opc2).register()), (1, 0))
        # The bench's key does not verify for that subscriber.
        ue = core.ue("208010000000002")
        ue.rrc_setup(fake_ue.Ue.reg_request("208010000000002"))
        with self.assertRaisesRegex(AssertionError, "MAC-A"):
            ue.challenge()
        # Any other subscriber keeps the bench's key.
        self.assertEqual(fake_ue.seq_ind(core.ue().register()), (1, 0))
        good = "208010000000003:%s:%s" % (k2.hex(), opc2.hex())
        for bad in (["208010000000002:00:" + opc2.hex()],
                    ["2080100000000021:%s:%s" % (k2.hex(), opc2.hex())],
                    ["20801x000000002:%s:%s" % (k2.hex(), opc2.hex())],
                    ["208010000000002:%s" % k2.hex()],
                    ["208010000000002:%s:%sg" % (k2.hex(), opc2.hex()[:-1])],
                    [good, good]):
            argv = [FAKE_CORE, "-q", "-p", "0"]
            for one in bad:
                argv += ["--subscriber", one]
            r = subprocess.run(argv, capture_output=True, timeout=10)
            self.assertEqual(r.returncode, 2, bad)
            self.assertIn(b"--subscriber", r.stderr)
        log = core.log()
        for secret in (k2, opc2):
            self.assertNotIn(secret.hex(), log)

    def test_auts_resyncs_and_registers(self):
        core = self.core()
        ue = core.ue()
        ue.rrc_setup(fake_ue.Ue.reg_request())
        rand, sqn = ue.challenge()
        self.assertEqual(fake_ue.seq_ind(sqn), (1, 0))
        # The USIM is at SEQ 100 (IND 3).
        ue.synch_failure(rand, (100 << 5 | 3).to_bytes(6, "big"))
        rand2, sqn2 = ue.challenge()
        self.assertEqual(fake_ue.seq_ind(sqn2), (101, 0))
        self.assertNotEqual(rand2, rand)
        ue.answer(rand2)
        self.assertEqual(fake_ue.plain_nas(ue.recv_nas())[2], 0x42)
        log = core.log()
        for secret in (fake_ue.K, fake_ue.OPC, rand, rand2):
            self.assertNotIn(secret.hex(), log)

    def test_stats_count_nas_resync(self):
        """--stats-file: nas_resync counts the AUTS that verified (the
        bench's second-run report)."""
        path = os.path.join(short_tmpdir(), "stats.json")
        self.addCleanup(rmtree, os.path.dirname(path))
        core = self.core("--stats-file", path)
        ue = core.ue()
        ue.rrc_setup(fake_ue.Ue.reg_request())
        rand, _ = ue.challenge()
        ue.synch_failure(rand, (100 << 5 | 3).to_bytes(6, "big"))
        rand2, _ = ue.challenge()
        ue.answer(rand2)
        self.assertEqual(fake_ue.plain_nas(ue.recv_nas())[2], 0x42)
        core.proc.send_signal(signal.SIGTERM)
        self.assertEqual(core.proc.wait(timeout=10), 0)
        with open(path) as fh:
            self.assertEqual(json.load(fh)["nas_resync"], 1)

    def reauth_done(self, ue, rand, ngksi):
        """Answer the re-authentication: Security Mode Command (integrity
        protected with the new context, SHT 3) with the request's ngKSI."""
        smc = ue.answer(rand)
        self.assertEqual(smc[1], 3)
        self.assertEqual(fake_ue.plain_nas(smc)[4] & 7, ngksi)
        # No Registration Accept follows: the UE stays registered.
        self.assertIsNone(ue.recv_nas(0.3))

    def test_reauth_registered_ue(self):
        core = self.core()
        ue = core.ue()
        self.assertEqual(fake_ue.seq_ind(ue.register()), (1, 0))
        self.assertEqual(core.cmd("reauth 0"), "ok reauth 1 ue")
        rand, sqn, ngksi = ue.challenge_ksi()
        # Secure exchange is established: the request is integrity protected
        # with the current context (TS 24.501 4.4.4.2), its MAC checked.
        self.assertEqual(ue.last_challenge[1], 2)
        # A new challenge on the NAS connection: the next SEQ, a new ngKSI.
        self.assertEqual(fake_ue.seq_ind(sqn), (2, 0))
        self.assertEqual(ngksi, 1)
        self.reauth_done(ue, rand, 1)
        # Again, on every registered UE: ngKSI 2.
        self.assertEqual(core.cmd("reauth *"), "ok reauth 1 ue")
        rand, sqn, ngksi = ue.challenge_ksi()
        self.assertEqual((fake_ue.seq_ind(sqn), ngksi), ((3, 0), 2))
        self.reauth_done(ue, rand, 2)
        # Answered under the current context, completed under the new one.
        self.assertEqual(core.log().count("authentication response under the "
                                          "current context"), 2)
        self.assertEqual(core.log().count("security mode complete under the "
                                          "new context"), 2)
        # The session goes on: a PDU session is still served.
        ue.establish(1, 5)
        sm, _ = ue.sm_message()
        self.assertEqual(sm[3], 0xc2)
        self.assertIn("command: reauth 0", core.log())

    def test_reauth_behind_resyncs(self):
        core = self.core("--initial-seq", "50")
        ue = core.ue()
        self.assertEqual(fake_ue.seq_ind(ue.register()), (50, 0))
        self.assertEqual(core.cmd("reauth 0 seq=1"), "ok reauth 1 ue")
        rand, sqn, ngksi = ue.challenge_ksi()
        self.assertEqual(ue.last_challenge[1], 2)
        self.assertEqual(fake_ue.seq_ind(sqn), (1, 0))
        # The USIM has accepted SEQ 50: SEQ 1 is not fresh, synch failure,
        # sent under the current context; the new challenge is protected too.
        ue.synch_failure(rand, (50 << 5).to_bytes(6, "big"))
        rand2, sqn2, ngksi2 = ue.challenge_ksi()
        self.assertEqual(ue.last_challenge[1], 2)
        self.assertEqual(fake_ue.seq_ind(sqn2), (51, 0))
        self.assertEqual(ngksi2, ngksi)
        self.reauth_done(ue, rand2, ngksi)
        log = core.log()
        for secret in (fake_ue.K, fake_ue.OPC, rand, rand2):
            self.assertNotIn(secret.hex(), log)

    def test_reauth_answer_not_protected_ignored(self):
        """After secure exchange the core processes a challenge's answer only
        under the current context: a plain Authentication Response draws no
        Security Mode Command, the protected one does."""
        core = self.core()
        ue = core.ue()
        ue.register()
        self.assertEqual(core.cmd("reauth 0"), "ok reauth 1 ue")
        rand, _, ngksi = ue.challenge_ksi()
        ue.secure = False
        res, ck, ik, _ = fake_ue.milenage_f2345(ue.k, ue.opc, rand)
        ue.send_nas(bytes([0x7e, 0, 0x57, 0x2d, 0x10]) +
                    fake_ue.res_star(ck, ik, rand, res))
        self.assertIsNone(ue.recv_nas(0.5))
        self.assertIn("authentication response not under the current "
                      "context: ignored", core.log())
        ue.secure = True
        self.reauth_done(ue, rand, ngksi)

    def test_reauth_ul_count_checked(self):
        """The core checks the UL NAS COUNT of a re-authentication's
        answers: a replayed count (the one the registration's Security Mode
        Complete used) is ignored, and so is a count ahead of the next one
        (it must be the next); the Security Mode Complete under the new
        context must start at 0 (TS 24.501 4.4.3.1: the counts of a new
        context start at 0)."""
        core = self.core()
        ue = core.ue()
        ue.register()
        self.assertEqual(ue.ul_count, 1)
        self.assertEqual(core.cmd("reauth 0"), "ok reauth 1 ue")
        rand, _, ngksi = ue.challenge_ksi()
        res, ck, ik, _ = fake_ue.milenage_f2345(ue.k, ue.opc, rand)
        resp = bytes([0x7e, 0, 0x57, 0x2d, 0x10]) + fake_ue.res_star(ck, ik, rand, res)
        # Replayed count 0: no Security Mode Command.
        ue.ul_count = 0
        ue.send_ul(resp)
        self.assertIsNone(ue.recv_nas(0.5))
        self.assertIn("authentication response not under the current "
                      "context: ignored", core.log())
        # A count ahead of the next one (1): no Security Mode Command.
        ue.ul_count = 5
        ue.send_ul(resp)
        self.assertIsNone(ue.recv_nas(0.5))
        # The next count: answered.
        ue.ul_count = 1
        ue.send_ul(resp)
        nas = ue.recv_nas()
        self.assertIsNotNone(nas)
        self.assertEqual(fake_ue.plain_nas(nas)[2], 0x5d)
        new_int = fake_ue.knas_int(ue.k, ue.opc, rand, ue.sqn_of[rand], ue.imsi)
        ue.check_mac(nas, new_int)
        ue.cur_int, ue.secure = new_int, True
        # A Security Mode Complete under the new context at count 3: ignored.
        ue.ul_count = 3
        ue.send_ul(bytes([0x7e, 0, 0x5e]), sht=4)
        self.assertIsNone(ue.recv_nas(0.3))
        self.assertIn("security mode complete not under the new context: "
                      "ignored", core.log())
        self.assertNotIn("security mode complete under the new context",
                         core.log())
        # At count 0: re-authenticated.
        ue.ul_count = 0
        ue.send_ul(bytes([0x7e, 0, 0x5e]), sht=4)
        end = time.monotonic() + 3
        while ("security mode complete under the new context" not in
               core.log() and time.monotonic() < end):
            time.sleep(0.05)
        self.assertIn("security mode complete under the new context", core.log())
        self.assertEqual(ngksi, 1)

    def test_reauth_arguments(self):
        core = self.core()
        self.assertEqual(core.cmd("reauth"),
                         "err usage: reauth <ue|*> [seq=N]")
        self.assertEqual(core.cmd("reauth 7"), "err no such ue")
        for bad in ("seq=0", "seq=x", "seq=", "seq=8796093022208", "1"):
            self.assertEqual(core.cmd("reauth * " + bad), "err bad seq")
        # No registered UE: nothing to send.
        self.assertEqual(core.cmd("reauth *"), "ok reauth 0 ue")

    def test_bad_mac_s_rejected(self):
        core = self.core()
        ue = core.ue()
        ue.rrc_setup(fake_ue.Ue.reg_request())
        rand, _ = ue.challenge()
        ue.synch_failure(rand, (100 << 5).to_bytes(6, "big"), bad_mac=True)
        # Authentication Reject (TS 24.501 §8.2.5), and no new challenge.
        self.assertEqual(ue.recv_nas().hex(), "7e0058")
        self.assertIsNone(ue.recv_nas(0.3))
        self.assertIn("wrong MAC-S", core.log())
        # The counter did not move: the next challenge is SEQ 2.
        self.assertEqual(fake_ue.seq_ind(ue.register()), (2, 0))


@NEEDS_CORE
class CommandTest(unittest.TestCase):
    def setUp(self):
        self.core = Core()
        self.addCleanup(self.core.close)

    def err(self, line, reason=None):
        reply = self.core.cmd(line)
        self.assertTrue(reply.startswith("err "), "%r -> %r" % (line, reply))
        if reason:
            self.assertEqual(reply, "err " + reason)

    def test_unknown_command_err(self):
        self.assertEqual(self.core.cmd("bogus"), "err unknown")

    def test_release_command_parsed(self):
        reply = self.core.cmd("release * 1 36")
        self.assertTrue(reply.startswith("ok release"), reply)
        self.assertIn("0 ue", reply)

    def test_silence_toggle(self):
        self.assertEqual(self.core.cmd("silence on"), "ok silence on")
        self.assertEqual(self.core.cmd("silence off"), "ok silence off")

    def test_arguments_validated(self):
        for line in ["release", "release * 1", "release * 0 36",
                     "release * 16 36", "release * 1 0", "release * 1 256",
                     "release * 1 36 x", "release * 1 36 1 2",
                     "release 7 1 36", "release x 1 36",
                     "release * 1 36 4294967295",     # beyond GPRS timer 3
                     "forget now", "forget reject9 x",
                     "reject-est", "reject-est x", "reject-est 0",
                     "reject-est 26 x", "reject-est 26 - dnn extra",
                     "new-ip now", "silence", "silence maybe",
                     "silence on off",
                     "modify", "modify * 1", "modify * 1 zz",
                     "modify * 1 2e0100", "modify * 1 2e0100cb0",
                     "modify * 1 2e0100d3", "modify * 1 2e0200cb",
                     "modify * 0 2e0000cb", "modify 5 1 2e0100cb",
                     "mute", "mute x", "mute 9", "mute * x", "unmute",
                     "unmute 9"]:
            self.err(line)

    def test_every_command_acknowledged(self):
        for line, ok in [("forget", "ok forget 0 ue"),
                         ("forget reject9", "ok forget 0 ue"),
                         ("reject-est 26", "ok reject-est"),
                         ("reject-est 26 -", "ok reject-est"),
                         ("reject-est 26 100 ims", "ok reject-est"),
                         ("new-ip", "ok new-ip"),
                         ("modify * 1 2e0100cb", "ok modify 0 ue"),
                         ("mute *", "ok mute 0 ue"),
                         ("unmute *", "ok unmute 0 ue"),
                         ("release * 1 36 60", "ok release 0 ue")]:
            self.assertEqual(self.core.cmd(line), ok)

    def test_empty_line_and_overlong_line(self):
        fd = os.open(self.core.fifo, os.O_WRONLY)
        os.write(fd, b"\n" + b"x" * 1000 + b"\n")
        os.close(fd)
        self.assertEqual(self.core.readline(), b"err line too long\n")
        self.assertEqual(self.core.cmd("bogus"), "err unknown")

    def test_writer_close_does_not_spin(self):
        # Many writers come and go; once the last has closed the FIFO
        # must not wake the core (POLLHUP on a read-only open would).
        # On Linux this fails for such a spin; macOS does not report that
        # HUP, so there the test only guards the idle CPU, it cannot
        # detect a spin.
        for _ in range(5):
            self.assertEqual(self.core.cmd("new-ip"), "ok new-ip")
        time.sleep(0.2)
        before = _cpu(self.core.proc.pid)
        time.sleep(1.5)
        spent = _cpu(self.core.proc.pid) - before
        self.assertLess(spent, 0.1, "fake_core used %.2f s of CPU idle" % spent)
        self.assertEqual(self.core.cmd("bogus"), "err unknown")

    def test_fifo_removed_at_exit(self):
        self.core.proc.send_signal(signal.SIGTERM)
        self.core.proc.wait(5)
        self.assertFalse(os.path.exists(self.core.fifo))

    def test_existing_fifo_is_kept(self):
        self.core.proc.send_signal(signal.SIGTERM)
        self.core.proc.wait(5)
        other = os.path.join(self.core.tmp, "mine")
        os.mkfifo(other)
        with open(self.core.log_path, "wb") as log:
            proc = subprocess.Popen(
                [FAKE_CORE, "-q", "-p", "0", "--cmd-fifo", other],
                stdout=subprocess.PIPE, stderr=log)
        self.addCleanup(proc.stdout.close)
        self.addCleanup(proc.wait)
        self.addCleanup(proc.kill)
        fd = os.open(other, os.O_WRONLY)
        os.write(fd, b"bogus\n")
        os.close(fd)
        r, _, _ = select.select([proc.stdout], [], [], 5)
        self.assertTrue(r, "no reply line")
        self.assertEqual(proc.stdout.readline(), b"err unknown\n")
        proc.send_signal(signal.SIGTERM)
        proc.wait(5)
        self.assertTrue(os.path.exists(other))

    def test_not_a_fifo_refused(self):
        path = os.path.join(self.core.tmp, "plain")
        open(path, "w").close()
        r = subprocess.run([FAKE_CORE, "-q", "-p", "0", "--cmd-fifo", path],
                           capture_output=True, timeout=5)
        self.assertEqual(r.returncode, 2)


def _cpu(pid):
    """User + system CPU seconds of a process (`ps -o time` has a 1 s
    resolution on macOS, so the cputime is read in 10 ms units where the
    platform has them)."""
    if os.path.exists("/proc/%d/stat" % pid):
        with open("/proc/%d/stat" % pid) as f:
            fields = f.read().rsplit(")", 1)[1].split()
        return (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")
    out = subprocess.run(["ps", "-o", "cputime=", "-p", str(pid)],
                         capture_output=True, text=True).stdout.strip()
    parts = out.replace("-", ":").split(":")
    secs = 0.0
    for p in parts:
        secs = secs * 60 + float(p)
    return secs


@NEEDS_CORE
class NetworkTest(unittest.TestCase):
    """Commands against a UE that registered."""

    def setUp(self):
        self.core = Core()
        self.addCleanup(self.core.close)
        self.ue = self.core.ue()

    def registered(self):
        self.ue.register()

    def test_ue_registers(self):
        self.registered()

    def test_registration_in_rrc_setup_complete(self):
        other = self.core.ue("208010123456790")
        other.rrc_setup_complete(fake_ue.Ue.reg_request("208010123456790"))
        other.authenticate()
        self.assertEqual(fake_ue.plain_nas(other.recv_nas())[2], 0x42)

    def test_two_imsis_both_register(self):
        other = self.core.ue("208010123456790")
        self.registered()
        other.register()

    def test_non_null_scheme_refused(self):
        other = self.core.ue("208010123456790")
        other.rrc_setup(fake_ue.Ue.reg_request("208010123456790", scheme=1))
        self.assertIsNone(other.recv_nas(0.5))
        self.assertIn("no null-scheme SUCI", self.core.log())
        # Not a fallback to the default subscriber: nothing was sent, and
        # a SUCI of the null scheme is served on a new attempt.
        other.rrc_setup(fake_ue.Ue.reg_request("208010123456790"))
        other.authenticate()

    def test_guti_registration_ignored(self):
        self.ue.rrc_setup(fake_ue.Ue.REG_REQUEST_GUTI)
        self.assertIsNone(self.ue.recv_nas(0.5))

    def test_first_ul_dcch_unparsable_logged_and_consumed(self):
        # The first UL-DCCH PDU after the RRC setup is the setup complete,
        # whatever it holds: one without a NAS PDU is logged, and a later
        # Registration Request on the same RRC connection is not taken as
        # the setup complete.
        self.ue.rrc_setup_raw(b"\xff")
        self.assertIsNone(self.ue.recv_nas(0.5))
        self.assertIn("first UL-DCCH PDU without NAS", self.core.log())
        self.ue.send_nas(fake_ue.Ue.reg_request())
        self.assertIsNone(self.ue.recv_nas(0.5))
        # A new RRC setup starts over.
        self.ue.register()

    def test_fragmented_nas_length_refused(self):
        # X.691 11.9.3.8: a length determinant whose first octet starts
        # with 11 announces a fragment, not a 14-bit length (0xc0 0x20 is
        # no length of 32).
        nas = fake_ue.Ue.reg_request()
        nas += bytes(32 - len(nas))
        self.ue.rrc_setup_raw(fake_ue._setup_complete_raw([0xc0, 0x20], nas))
        self.assertIsNone(self.ue.recv_nas(0.5))
        self.assertIn("first UL-DCCH PDU without NAS", self.core.log())
        # The two-octet form (10xxxxxx) is still read.
        self.ue.rrc_setup_raw(fake_ue._setup_complete_raw([0x80, 0x20], nas))
        self.ue.authenticate()
        self.assertEqual(fake_ue.plain_nas(self.ue.recv_nas())[2], 0x42)

    def sm_of(self, expect_type, timeout=2.0):
        sm, psi = self.ue.sm_message(timeout)
        self.assertEqual(sm[0], 0x2e)
        self.assertEqual(sm[3], expect_type)
        return sm, psi

    def test_release_command_wire(self):
        self.registered()
        self.assertEqual(self.core.cmd("release * 1 36"), "ok release 1 ue")
        sm, psi = self.sm_of(0xd3)
        # TS 24.501 §8.3.14: EPD, PSI, PTI 0 (network-requested), type,
        # 5GSM cause (36: regular deactivation); PDU session ID IE.
        self.assertEqual(sm.hex(), "2e0100d324")
        self.assertEqual(psi, 1)

    def test_release_command_backoff_ie(self):
        self.registered()
        # GPRS timer 3 (TS 24.008 §10.5.7.4a) in IE 0x37: unit in bits 8-6,
        # value in bits 5-1. 60 s = 30 x 2 s; 100 s = 4 x 30 s (rounded up);
        # 3600 s = 6 x 10 min.
        for secs, byte in [(60, 0x7e), (100, 0x84), (3600, 0x06)]:
            self.assertEqual(self.core.cmd("release 0 2 26 %d" % secs),
                             "ok release 1 ue")
            sm, psi = self.sm_of(0xd3)
            self.assertEqual(sm.hex(), "2e0200d31a3701%02x" % byte)
            self.assertEqual(psi, 2)

    def test_release_selects_the_ue(self):
        self.registered()
        other = self.core.ue()
        other.rrc_setup(fake_ue.Ue.reg_request())
        other.authenticate()
        other.recv_nas()                        # Registration Accept
        self.assertEqual(self.core.cmd("release * 1 36"), "ok release 2 ue")
        self.sm_of(0xd3)
        self.assertEqual(fake_ue.plain_nas(other.recv_nas())[2], 0x68)
        # UE 1 only: the first UE (number 0) hears nothing.
        self.assertEqual(self.core.cmd("release 1 1 36"), "ok release 1 ue")
        self.assertIsNone(self.ue.recv_nas(0.3))
        self.assertEqual(fake_ue.plain_nas(other.recv_nas())[2], 0x68)

    def test_forget_identity_request(self):
        self.registered()
        self.assertEqual(self.core.cmd("forget"), "ok forget 1 ue")
        self.ue.rrc_setup(fake_ue.Ue.REG_REQUEST_GUTI)
        nas = fake_ue.plain_nas(self.ue.recv_nas())
        self.assertEqual(nas.hex(), "7e005b01")     # Identity Request: SUCI
        # The Identity Response restarts authentication.
        self.ue.send_nas(fake_ue.Ue.identity_response())
        self.ue.authenticate()
        self.assertEqual(fake_ue.plain_nas(self.ue.recv_nas())[2], 0x42)

    def test_forget_reject_9(self):
        self.registered()
        self.assertEqual(self.core.cmd("forget reject9"), "ok forget 1 ue")
        self.ue.rrc_setup(fake_ue.Ue.REG_REQUEST_GUTI)
        nas = fake_ue.plain_nas(self.ue.recv_nas())
        self.assertEqual(nas.hex(), "7e004409")     # Registration Reject #9
        # The UE then registers with its SUCI and is served again.
        self.ue.rrc_setup(fake_ue.Ue.reg_request())
        self.ue.authenticate()
        self.assertEqual(fake_ue.plain_nas(self.ue.recv_nas())[2], 0x42)

    def test_forget_logs_no_secret(self):
        self.registered()
        self.core.cmd("forget")
        log = self.core.log()
        for line in log.splitlines():
            if "forget" in line:
                self.assertRegex(line, r"\] (forget|forget: 1 ue)$")
        for secret in (fake_ue.K, fake_ue.OPC):
            self.assertNotIn(secret.hex(), log)

    def accepted(self, psi, dnn):
        self.ue.establish(psi, 5, dnn)
        sm, got = self.sm_of(0xc2)
        self.assertEqual(sm[1:3], bytes([psi, 5]))
        i = sm.index(b"\x29\x05\x01")
        return sm[i + 3:i + 7]

    def test_reject_est_with_backoff_on_dnn(self):
        self.registered()
        self.assertEqual(self.core.cmd("reject-est 26 100 ims"),
                         "ok reject-est")
        self.accepted(1, b"internet")           # another DNN: not rejected
        self.ue.establish(2, 7, b"ims")
        sm, psi = self.sm_of(0xc3)
        # TS 24.501 §8.3.3: 5GSM cause 26, Back-off timer value 0x37 (100 s
        # = 4 x 30 s); the PTI is the request's.
        self.assertEqual(sm.hex(), "2e0207c31a370184")
        self.assertEqual(psi, 2)
        self.ue.establish(2, 8, b"ims")         # one-shot: accepted now
        self.assertEqual(self.sm_of(0xc2)[0][3], 0xc2)

    def test_reject_est_without_backoff_any_dnn(self):
        self.registered()
        self.assertEqual(self.core.cmd("reject-est 27 -"), "ok reject-est")
        self.ue.establish(1, 3, b"internet")
        sm, _ = self.sm_of(0xc3)
        self.assertEqual(sm.hex(), "2e0103c31b")

    def test_new_ip_on_next_accept(self):
        self.registered()
        first = self.accepted(1, b"internet")
        self.assertEqual(self.accepted(1, b"internet"), first)
        self.assertEqual(self.core.cmd("new-ip"), "ok new-ip")
        changed = self.accepted(1, b"internet")
        self.assertNotEqual(changed, first)
        self.assertEqual(self.accepted(1, b"internet"), changed)  # one-shot

    def test_pdu_type_of_the_subscription(self):
        # (--pdu-type, requested): the type accepted, or the reject cause
        cases = {("ipv4", 1): 1, ("ipv4", 2): -50, ("ipv4", 3): 1,
                 ("ipv6", 1): -51, ("ipv6", 2): 2, ("ipv6", 3): 2,
                 ("ipv4v6", 1): 1, ("ipv4v6", 2): 2, ("ipv4v6", 3): 3}
        for allowed in ("ipv4", "ipv6", "ipv4v6"):
            core = Core(["--pdu-type", allowed])
            self.addCleanup(core.close)
            ue = core.ue()
            ue.register()
            for asked in (1, 2, 3):
                for psi in (1, 2):
                    ue.establish(psi, asked, pdu_type=asked)
                    sm, _ = ue.sm_message()
                    want = cases[allowed, asked]
                    if want < 0:
                        self.assertEqual(sm[3:], bytes([0xc3, -want]))
                    else:
                        self.assertEqual((sm[3], sm[4] & 7), (0xc2, want))
                        self.assertEqual(sm[23:26], bytes(
                            [0x29, {1: 5, 2: 9, 3: 13}[want], want]))

    def test_silence_stops_nas_answers(self):
        self.registered()
        self.assertEqual(self.core.cmd("silence on"), "ok silence on")
        self.ue.rrc_setup(fake_ue.Ue.reg_request())   # radio still answers
        self.assertIsNone(self.ue.recv_nas(0.5))
        self.ue.establish(1, 1)
        self.assertIsNone(self.ue.recv_nas(0.3))
        self.assertEqual(self.core.cmd("silence off"), "ok silence off")
        self.ue.rrc_setup(fake_ue.Ue.reg_request())
        self.ue.authenticate()
        self.assertEqual(fake_ue.plain_nas(self.ue.recv_nas())[2], 0x42)

    def heartbeat_acked(self, timeout):
        """Send a heartbeat; whether an RLS heartbeat ack (type 5) comes."""
        self.ue.heartbeat()
        end = time.monotonic() + timeout
        while True:
            left = end - time.monotonic()
            if left <= 0:
                return False
            self.ue.sock.settimeout(left)
            try:
                data, _ = self.ue.sock.recvfrom(16384)
            except socket.timeout:
                return False
            if len(data) >= 5 and data[4] == 5:
                return True

    def test_mute_stops_heartbeat_acks_only(self):
        self.registered()
        self.assertTrue(self.heartbeat_acked(1.0))
        self.assertEqual(self.core.cmd("mute *"), "ok mute 1 ue")
        self.assertFalse(self.heartbeat_acked(0.4))     # one-way loss
        self.assertEqual(self.core.cmd("unmute 0"), "ok unmute 1 ue")
        self.assertTrue(self.heartbeat_acked(1.0))

    def test_two_replies_in_one_read(self):
        self.registered()
        fd = os.open(self.core.fifo, os.O_WRONLY)
        try:
            os.write(fd, b"silence off\nsilence off\n")
        finally:
            os.close(fd)
        time.sleep(0.3)             # both replies are in the pipe
        self.assertEqual(self.core.readline(), b"ok silence off\n")
        self.assertEqual(self.core.readline(0.5), b"ok silence off\n")

    def test_accept_and_release_carry_the_pdu_session_id(self):
        self.registered()
        # DL NAS TRANSPORT (TS 24.501 §8.2.11, table 8.2.11.1.1): payload
        # container type 1 (N1 SM information), the payload container (LV-E),
        # then the PDU session ID IE 0x12 (TV), which §5.4.5.3.1 requires
        # for a 5GSM message.
        self.ue.establish(1, 5)
        nas = fake_ue.plain_nas(self.ue.recv_nas())
        n = int.from_bytes(nas[4:6], "big")
        self.assertEqual(nas[:4].hex(), "7e006801")
        self.assertEqual(nas[6:10].hex(), "2e0105c2")  # accept, PSI 1, PTI 5
        self.assertEqual(len(nas), 6 + n + 2)
        self.assertEqual(nas[6 + n:].hex(), "1201")
        # The UE's own release request: its Release Command carries it too.
        sm = bytes([0x2e, 1, 7, 0xd1])
        self.ue.send_nas(bytes([0x7e, 0, 0x67, 1]) +
                         len(sm).to_bytes(2, "big") + sm + bytes([0x12, 1]))
        nas = fake_ue.plain_nas(self.ue.recv_nas())
        self.assertEqual(nas.hex(), "7e006801000" "52e0107d3241201")

    def test_modify_command_sent(self):
        self.registered()
        mod = "2e0100cb2a0000"
        self.assertEqual(self.core.cmd("modify 0 1 " + mod), "ok modify 1 ue")
        sm, psi = self.sm_of(0xcb)
        self.assertEqual(sm.hex(), mod)
        self.assertEqual(psi, 1)


if __name__ == "__main__":
    unittest.main()
