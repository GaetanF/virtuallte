"""tools/bench/vlte-bench: what it makes of the control socket's `stats` and
of per-thread samples, without a daemon (Linux's /proc is not read)."""

import importlib.machinery
import importlib.util
import os
import unittest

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


if __name__ == "__main__":
    unittest.main()
