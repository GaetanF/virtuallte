# L0 reference point

Reproducible anchor for lot L0 (SMS/MBIM consolidation + PJSIP/PJMEDIA PoC),
captured before starting L1. Nothing is committed to a branch and nothing is
pushed: both anchors are lightweight tags on snapshot commits created from the
working tree (HEAD and the real index are untouched).

## Anchors

| Tag | Commit | Content |
|---|---|---|
| `l0-wip-baseline` | `a3707890d359a37fa2b5a9c7f78d3872d2b7c92a` | Snapshot of tracked WIP before L0 (`git stash create`, never applied); it does not include untracked files. |
| `l0-reference` | `256d03256101f2ec0d72f344f91c77e9e758976f` | Full tree snapshot of `feature/ims-voice` at L0 close: user WIP **plus** all L0 work. |

- **Reviewing changes since the tracked WIP snapshot:**

  ```sh
  git diff l0-wip-baseline l0-reference
  ```

  This includes all files absent from that snapshot, including any pre-existing
  untracked user files. Their attribution to L0 cannot be established from
  these two snapshots alone. The diff is 42 files, +4190/−72 (SMS/MBIM hardening in `mbim_handlers.c`, deferred
  `SMS_SEND` lifecycle in `core.c`, RP-MR correlation in `ims_sms_tracker.*`,
  PCAP capture, the PoC under `poc/pjsip/`, its tests and docs).

- **Reproducing the exact L0 tree** (build + tests were validated from this
  state):

  ```sh
  git worktree add --detach /path/to/clean-l0 l0-reference
  cd /path/to/clean-l0
  make check
  ```

- The working tree remains dirty; the snapshots did not change HEAD or the real
  index. No merge or push was performed.

## Validation recorded at this anchor

| Check | Result |
|---|---|
| PoC PJSIP/PJMEDIA, macOS (Homebrew pjproject 2.18) | GO — 47 checks, 0 failures |
| PoC PJSIP/PJMEDIA, Linux (pinned upstream 2.18, SHA-256 verified) | GO — 47 checks, 0 failures |
| `make check` (macOS) | All tests passed |
| `make` (Linux, Docker debian:trixie) | BUILD_OK |
| `make check` (Linux, Docker) | All tests passed, incl. the deferred SMS_SEND lifecycle scenario |
| Open5GS/Kamailio lab qualification (`ims-qualification.md`) | **Pending network validation — not claimed as passed.** To be replayed separately; L0 is not closed until it is. |

## Pinned pjproject (Linux)

```sh
PJPROJECT_VERSION=2.18
PJPROJECT_SHA256=3b5e875d6023e608b3230901cc50b08582d8483a647d0c11578ac29f39101634
```

Recorded in `poc/pjsip/build-pjproject.sh`, verified on every build.

## Cleanup

```sh
git tag -d l0-reference l0-wip-baseline
```
