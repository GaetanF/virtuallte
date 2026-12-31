# Development

## Building

The [README](../README.md#building-from-source) gives the usual commands. In
addition:

- **Optional packages**: `libmbim-glib-dev` adds tests against libmbim's own
  parser to `make check`; `libusb-1.0-0-dev` builds the isochronous USB test
  client of `tools/usb-qual/`.
- **PJSIP**: the Makefile uses `third_party/pjproject` when it was built for
  the compiler's target, else the `libpjproject` that `pkg-config` finds. A
  copy built for another target is skipped with a message.
  `make PJPROJECT_PREFIX=<dir>` selects an installation explicitly, and stops
  the build if its target does not match.
  It must be built with IPv6 (`PJ_HAS_IPV6`), as `make pjproject` does;
  Homebrew's is not.
- **macOS**: only the USB/IP backend is built.
  Any OpenSSL 3.0 or later that `pkg-config libcrypto` finds works.

## Running the tests

`make check` (also `make test`) builds and runs every unit test through
`tools/run-tests`, then the Python tool tests (`check-tools`) and the daemon
shell tests. One `make check` gives one run directory holding the logs of all
of them. If a unit test fails, the later suites are not run and are listed in
`NOT_RUN`.

### Test logs

Each run writes a new directory:

```
test-logs/<UTC yyyymmddTHHMMSSZ>-<git short sha or "nogit">[-N]/
    <test>.log        stdout and stderr of the test, passed or not
    conditions.txt    uname -a, compiler, CFLAGS, LDFLAGS, TSAN, MAKEFLAGS,
                      VLTE_TEST_SEED, branch, commit, dirty, start time
    FAILED            one line per failing test (only after a failure)
    NOT_RUN           suites skipped after a unit-test failure
```

`TEST_LOG_ROOT` changes the root (default `test-logs` in the source tree).
A directory is never reused: two runs in the same second get a `-2` suffix.
Nothing deletes a log, on success or failure; `make clean-test-logs` removes
the whole root and is run by hand only.

A failing test does not stop the others. The runner prints, and writes to
`FAILED`, one line per failure:

```
test=<name> exit=<code> seed=<seed> platform=<uname -s> tsan=<0|1>
```

`tsan=1` when `CFLAGS` or `LDFLAGS` contain `-fsanitize=thread`.

Branch and commit come from `VLTE_TEST_COMMIT` and `VLTE_TEST_BRANCH` when
set, else from the git repository whose top level is the source tree (a parent
repository is never used), else they read `nogit`. `dirty=0|1` is recorded
from git (`VLTE_TEST_DIRTY` overrides; `unknown` without git). For a tree
exported with `git archive`, for example on a VM:

```sh
commit=$(git rev-parse HEAD); branch=$(git branch --show-current)
ssh HOST env VLTE_TEST_COMMIT=$commit VLTE_TEST_BRANCH=$branch \
  make -C ~/tree check
```

The tests see `VLTE_TEST_RUNDIR`, the run directory.

### Seed

`VLTE_TEST_SEED` is exported to every test. An existing value is kept, so a
run can be replayed with `VLTE_TEST_SEED=<n> make check`; otherwise a random
31-bit number is drawn. A test that draws random values includes
`tests/test_seed.h` and calls `test_seed()`, which returns the seed (1 when
unset, empty, non-numeric or above 2^32-1, with a note on stderr) and
prints `SEED=<n>` once into the log. It is safe to call from several threads.

### Intermittent failures

A few timing-sensitive tests fail now and then, seen on arm64 (Linux and
macOS). Most were traced to the tests themselves; some remain unexplained. When
reporting one, attach its log and the `conditions.txt` of the run: they hold
the seed, the platform and the commit. A later successful run does not explain
a failure.

## Benchmark

`tools/bench/vlte-bench` starts several instances against `fake_core`, a
scripted gNB, core and IMS registrar, and measures their wake-ups, CPU time,
memory and latencies. From the build tree:

```sh
tools/bench/vlte-bench run --profile registered
tools/bench/vlte-bench --help
```

The profiles that register (`radio-on`, `registered`, `registered-ipsec`)
provision real USIM states on the host, as root (`sudo -n` on Linux; on macOS,
run the bench as root). Instance `b0` uses the IMSI 208010123456789, `b1` the
next one, and so on. These states persist and are reused by later runs. Retire
them with the [`vlte usim`](cli.md#usim) commands, not by deleting files.

## Voice contract with Cuttlefish

`tools/check-cuttlefish-contract.sh CHECKOUT` compiles the MBIM voice codec and
the audio bridge of a Cuttlefish tree that has them with VirtualLTE's own, and
compares the bytes both ways.
