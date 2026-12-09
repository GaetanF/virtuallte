"""tools/run-tests: every test keeps its log; a failure names test, seed, platform."""
import os
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
RUNNER = os.path.join(ROOT, "tools", "run-tests")


class RunTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="run-tests-")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.logroot = os.path.join(self.tmp, "logs")

    def script(self, name, code, body=""):
        path = os.path.join(self.tmp, name)
        with open(path, "w") as f:
            f.write("#!/bin/sh\n%secho output-of-%s\nexit %d\n" % (body, name, code))
        os.chmod(path, 0o755)
        return path

    def run_runner(self, *bins, env=None):
        e = dict(os.environ)
        e.pop("VLTE_TEST_SEED", None)
        e.update(env or {})
        return subprocess.run([RUNNER, self.logroot, *bins], env=e,
                              capture_output=True, text=True)

    def rundirs(self):
        return sorted(os.listdir(self.logroot))

    def test_logs_kept_on_success(self):
        a = self.script("fake_a", 0)
        b = self.script("fake_b", 0)
        r = self.run_runner(a, b)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        (d,) = self.rundirs()
        d = os.path.join(self.logroot, d)
        for n in ("fake_a", "fake_b"):
            with open(os.path.join(d, n + ".log")) as f:
                self.assertIn("output-of-" + n, f.read())
        with open(os.path.join(d, "conditions.txt")) as f:
            cond = f.read()
        self.assertRegex(cond, r"VLTE_TEST_SEED=\d+")
        for key in ("TSAN=", "MAKEFLAGS=", "branch=", "commit=", "start="):
            self.assertIn(key, cond)
        self.assertFalse(os.path.exists(os.path.join(d, "FAILED")))

    def test_failure_names_test_seed_conditions(self):
        bad = self.script("fake_fail", 3)
        good = self.script("fake_after", 0)
        r = self.run_runner(bad, good, env={"TSAN": "1"})
        self.assertEqual(r.returncode, 1)
        (d,) = self.rundirs()
        d = os.path.join(self.logroot, d)
        with open(os.path.join(d, "FAILED")) as f:
            failed = f.read()
        self.assertRegex(failed, r"test=fake_fail exit=3 seed=\d+ platform=\S+ tsan=1")
        self.assertIn("test=fake_fail exit=3 seed=", r.stdout + r.stderr)
        self.assertTrue(os.path.exists(os.path.join(d, "fake_after.log")))
        self.assertTrue(os.path.exists(os.path.join(d, "fake_fail.log")))

    def test_seed_is_exported_and_recorded(self):
        t = self.script("fake_seed", 0, 'echo "seed=$VLTE_TEST_SEED"\n')
        r = self.run_runner(t, env={"VLTE_TEST_SEED": "4242"})
        self.assertEqual(r.returncode, 0)
        (d,) = self.rundirs()
        d = os.path.join(self.logroot, d)
        with open(os.path.join(d, "fake_seed.log")) as f:
            self.assertIn("seed=4242", f.read())
        with open(os.path.join(d, "conditions.txt")) as f:
            self.assertIn("VLTE_TEST_SEED=4242", f.read())

    def test_default_seed_is_a_non_negative_31_bit_number(self):
        t = self.script("fake_seed", 0, 'echo "seed=$VLTE_TEST_SEED"\n')
        self.run_runner(t)
        (d,) = self.rundirs()
        with open(os.path.join(self.logroot, d, "fake_seed.log")) as f:
            m = re.search(r"seed=(\d+)", f.read())
        self.assertTrue(m)
        self.assertLess(int(m.group(1)), 2 ** 31)

    def test_never_overwrites(self):
        t = self.script("fake_a", 0)
        for _ in range(3):
            self.assertEqual(self.run_runner(t).returncode, 0)
        dirs = self.rundirs()
        self.assertEqual(len(dirs), 3)
        self.assertEqual(len(set(dirs)), 3)

    def test_killed_test_is_reported_failed(self):
        t = self.script("fake_killed", 0, "kill -TERM $$\n")
        ok = self.script("fake_ok", 0)
        r = self.run_runner(t, ok)
        self.assertEqual(r.returncode, 1)
        (d,) = self.rundirs()
        with open(os.path.join(self.logroot, d, "FAILED")) as f:
            failed = f.read()
        self.assertIn("test=fake_killed", failed)
        self.assertNotIn("test=fake_ok", failed)

    def test_status_of_one_test_is_not_read_for_the_next(self):
        bad = self.script("fake_bad", 5)
        ok = self.script("fake_ok", 0)
        r = self.run_runner(bad, ok)
        (d,) = self.rundirs()
        with open(os.path.join(self.logroot, d, "FAILED")) as f:
            self.assertEqual(f.read().count("test="), 1)
        self.assertEqual(r.returncode, 1)

    def conditions(self):
        (d,) = self.rundirs()
        with open(os.path.join(self.logroot, d, "conditions.txt")) as f:
            return d, f.read()

    def copy_runner(self, where):
        os.makedirs(os.path.join(where, "tools"))
        dst = os.path.join(where, "tools", "run-tests")
        shutil.copy(RUNNER, dst)
        return dst

    def test_commit_and_branch_from_environment(self):
        tree = os.path.join(self.tmp, "export")
        runner = self.copy_runner(tree)
        t = self.script("fake_a", 0)
        subprocess.run([runner, self.logroot, t], capture_output=True,
                       env=dict(os.environ, VLTE_TEST_COMMIT="0123456789abcdef",
                                VLTE_TEST_BRANCH="topic"))
        d, cond = self.conditions()
        self.assertIn("commit=0123456789abcdef", cond)
        self.assertIn("branch=topic", cond)
        self.assertTrue(d.endswith("-0123456"), d)

    def test_parent_repository_is_not_mistaken_for_the_tree(self):
        parent = os.path.join(self.tmp, "parent")
        os.makedirs(parent)
        subprocess.run(["git", "init", "-q", parent], check=True)
        runner = self.copy_runner(os.path.join(parent, "sub"))
        t = self.script("fake_a", 0)
        env = {k: v for k, v in os.environ.items()
               if not k.startswith(("VLTE_TEST_", "GIT_"))}
        subprocess.run([runner, self.logroot, t], capture_output=True, env=env)
        d, cond = self.conditions()
        self.assertIn("commit=nogit", cond)
        self.assertIn("branch=nogit", cond)
        self.assertTrue(d.endswith("-nogit"), d)

    def test_tree_that_is_its_own_repository_records_commit_and_dirty(self):
        tree = os.path.join(self.tmp, "repo")
        runner = self.copy_runner(tree)
        g = ["git", "-C", tree, "-c", "user.name=t", "-c", "user.email=t@t"]
        subprocess.run(g + ["init", "-q"], check=True)
        subprocess.run(g + ["add", "."], check=True)
        subprocess.run(g + ["commit", "-q", "-m", "x"], check=True)
        head = subprocess.run(g + ["rev-parse", "HEAD"], check=True,
                              capture_output=True, text=True).stdout.strip()
        t = self.script("fake_a", 0)
        env = {k: v for k, v in os.environ.items()
               if not k.startswith(("VLTE_TEST_", "GIT_"))}
        subprocess.run([runner, self.logroot, t], capture_output=True, env=env)
        _, cond = self.conditions()
        self.assertIn("commit=" + head, cond)
        self.assertIn("dirty=0", cond)
        with open(os.path.join(tree, "new"), "w") as f:
            f.write("x")
        subprocess.run([runner, self.logroot, t], capture_output=True, env=env)
        dirs = self.rundirs()
        with open(os.path.join(self.logroot, dirs[-1], "conditions.txt")) as f:
            self.assertIn("dirty=1", f.read())

    def test_init_and_in_share_one_run_directory(self):
        ok = self.script("fake_a", 0)
        bad = self.script("fake_b", 4)
        r = subprocess.run([RUNNER, "--init", self.logroot], capture_output=True, text=True)
        rd = r.stdout.strip()
        self.assertTrue(os.path.isdir(rd))
        subprocess.run([RUNNER, "--in", rd, ok], capture_output=True)
        r = subprocess.run([RUNNER, "--in", rd, "--name", "suite", "--", bad, "arg"],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 1)
        self.assertEqual(len(self.rundirs()), 1)
        for n in ("fake_a.log", "suite.log", "conditions.txt"):
            self.assertTrue(os.path.exists(os.path.join(rd, n)), n)
        with open(os.path.join(rd, "FAILED")) as f:
            self.assertIn("test=suite exit=4", f.read())

    def test_conditions_record_build_flags(self):
        t = self.script("fake_a", 0)
        self.run_runner(t, env={"CFLAGS": "-O2 -fsanitize=thread", "LDFLAGS": "-ldl"})
        _, cond = self.conditions()
        self.assertIn("CFLAGS=-O2 -fsanitize=thread", cond)
        self.assertIn("LDFLAGS=-ldl", cond)

    @unittest.skipUnless(shutil.which("cc"), "no C compiler")
    def test_seed_header_validates_the_seed(self):
        src = os.path.join(self.tmp, "ts.c")
        with open(src, "w") as f:
            f.write('#include "test_seed.h"\nint main(void){return (int)test_seed();}\n')
        exe = os.path.join(self.tmp, "ts")
        subprocess.run(["cc", "-Wall", "-Wextra", "-Werror", "-I", os.path.join(ROOT, "tests"),
                        "-pthread", "-o", exe, src], check=True)
        def seed(v):
            env = dict(os.environ)
            env.pop("VLTE_TEST_SEED", None)
            if v is not None:
                env["VLTE_TEST_SEED"] = v
            r = subprocess.run([exe], env=env, capture_output=True, text=True)
            return r.returncode, r.stdout, r.stderr
        self.assertEqual(seed("42")[:2], (42, "SEED=42\n"))
        self.assertEqual(seed(None)[:2], (1, "SEED=1\n"))
        for bad in ("abc", "-5", "99999999999", "12x"):
            rc, out, err = seed(bad)
            self.assertEqual((rc, out), (1, "SEED=1\n"), bad)
            self.assertIn("VLTE_TEST_SEED", err)

    def test_concurrent_invocations_keep_their_own_status(self):
        rd = subprocess.run([RUNNER, "--init", self.logroot], capture_output=True,
                            text=True).stdout.strip()
        slow_ok = self.script("slow_ok", 0, "sleep 1\n")
        slow_bad = self.script("slow_bad", 6, "sleep 1\n")
        procs = [subprocess.Popen([RUNNER, "--in", rd, t], stdout=subprocess.PIPE,
                                  stderr=subprocess.STDOUT) for t in (slow_ok, slow_bad)]
        rcs = [p.wait() for p in procs]
        for p in procs:
            p.stdout.close()
        self.assertEqual(rcs, [0, 1])
        with open(os.path.join(rd, "FAILED")) as f:
            failed = f.read()
        self.assertIn("test=slow_bad exit=6", failed)
        self.assertNotIn("slow_ok", failed)
        self.assertEqual([n for n in os.listdir(rd) if n.startswith(".exit")], [])

    def test_dirty_is_unknown_when_git_has_no_answer(self):
        tree = os.path.join(self.tmp, "export")
        runner = self.copy_runner(tree)
        t = self.script("fake_a", 0)
        env = {k: v for k, v in os.environ.items()
               if not k.startswith(("VLTE_TEST_", "GIT_"))}
        # Run from the tree itself: a failed lookup must not resolve to it.
        subprocess.run([runner, self.logroot, t], capture_output=True, env=env, cwd=tree)
        _, cond = self.conditions()
        self.assertIn("dirty=unknown", cond)


if __name__ == "__main__":
    unittest.main()
