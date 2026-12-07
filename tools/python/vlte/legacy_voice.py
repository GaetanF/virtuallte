#!/usr/bin/env python3
"""vlte-voice: drive VirtualLTE IMS calls over MBIM, without Cuttlefish.

Speaks raw MBIM on the host's cdc-wdm node of the VirtualLTE gadget and uses
the VirtualLTE voice vendor service (Cuttlefish voice contract v1, UUID
4c0a7e3d-5b61-4f0e-9d2a-6b8f13c5e9a1). The node must not be held by another
MBIM client (stop ModemManager, or use a second gadget instance).

  vlte-voice [-d /dev/cdc-wdm0] caps
  vlte-voice list
  vlte-voice dial +33611223344 [--wait]   # --wait: follow until released
  vlte-voice answer [CALL_ID]             # default: the incoming call
  vlte-voice hangup [CALL_ID]             # default: the first live call
  vlte-voice dtmf CALL_ID DIGITS [--ms 100]
  vlte-voice mute on|off
  vlte-voice radio on|off                 # MBIM RADIO_STATE (basic connect)
  vlte-voice monitor [--auto-answer]      # print CALL_LIST indications
  vlte-voice shell [--auto-answer] [< script]

Each command opens its own MBIM session (OPEN ... CLOSE), so never run two
at once: the second OPEN resets the function under the first one. To act
during a call while following it, use `shell`: one session, indications
printed as they arrive, one command per line from the terminal or a script:

  dial NUMBER | answer [ID] | hangup [ID] | dtmf ID DIGITS [MS]
  mute on|off | radio on|off | list | wait STATE [ID] [SECONDS]
  sleep SECONDS | quit

Audio is separate: see tools/vlte-audio.
"""

import argparse
import select
import struct
import sys
import time

from vlte.mbim import (CID, STATES, Mbim, MbimError, auto_answer_incoming,
                       call_list, check, decode_call_list, mbim_string, pick,
                       set_radio, show)


def shell(dev, auto_answer):
    """One MBIM session; commands from stdin, indications as they come."""
    state = {"calls": []}

    def pump(timeout):
        for buf in dev.poll_indications(timeout):
            state["calls"] = decode_call_list(buf)
            show(state["calls"], time.strftime("%H:%M:%S "))
            if auto_answer:
                auto_answer_incoming(dev, state["calls"])

    def wait_state(want, call_id, seconds):
        end = time.monotonic() + seconds
        while True:
            for c in state["calls"]:
                if c["state"] == want and (call_id is None or c["id"] == call_id):
                    return c["id"]
            left = end - time.monotonic()
            if left <= 0:
                raise MbimError("timeout waiting for %s" % STATES[want])
            pump(min(left, 0.2))

    state["calls"] = call_list(dev)
    show(state["calls"])
    interactive = sys.stdin.isatty()
    while True:
        if interactive:
            sys.stdout.write("> ")
            sys.stdout.flush()
        while True:
            r, _, _ = select.select([sys.stdin, dev.fd], [], [], 0.2)
            if dev.fd in r or dev.pending_ind:
                pump(0)
            if sys.stdin in r:
                break
        line = sys.stdin.readline()
        if not line:
            return 0
        words = line.split("#", 1)[0].split() if not line.lstrip().startswith(
            "dtmf") else line.split()
        if not words:
            continue
        cmd, a = words[0], words[1:]
        try:
            if cmd == "quit":
                return 0
            elif cmd == "sleep":
                end = time.monotonic() + float(a[0])
                while time.monotonic() < end:
                    pump(min(0.2, end - time.monotonic()))
            elif cmd == "list":
                state["calls"] = call_list(dev)
                show(state["calls"])
            elif cmd == "dial":
                st, ib = dev.command(CID["dial"], True, mbim_string(a[0]))
                check(st, "DIAL")
                state["calls"] = decode_call_list(ib)
                show(state["calls"])
            elif cmd in ("answer", "hangup"):
                cid = int(a[0]) if a else pick(
                    dev, [4] if cmd == "answer" else [0, 2, 3, 4, 5])
                st, _ = dev.command(CID[cmd], True, struct.pack("<I", cid))
                check(st, cmd.upper())
                print("%s call %d: accepted" % (cmd, cid))
            elif cmd == "dtmf":
                ms = int(a[2]) if len(a) > 2 else 100
                for d in a[1]:
                    st, _ = dev.command(CID["dtmf"], True,
                                        struct.pack("<III", int(a[0]), ord(d), ms))
                    check(st, "DTMF %s" % d)
                    pump(ms / 1000.0 + 0.05)
                print("sent %s" % a[1])
            elif cmd == "mute":
                st, _ = dev.command(CID["mute"], True,
                                    struct.pack("<I", 1 if a[0] == "on" else 0))
                check(st, "MUTE")
                print("mute %s" % a[0])
            elif cmd == "radio":
                set_radio(dev, a[0] == "on")
                print("radio %s" % a[0])
            elif cmd == "wait":
                want = STATES.index(a[0])
                cid = wait_state(want, int(a[1]) if len(a) > 1 else None,
                                 float(a[2]) if len(a) > 2 else 30.0)
                print("call %d %s" % (cid, a[0]))
            else:
                print("unknown command: %s" % cmd)
            pump(0)
        except (MbimError, IndexError, ValueError) as e:
            print("error: %s" % e)
            if not interactive:
                return 1


def follow(dev, call_id=None, auto_answer=False, until_released=True):
    """Print every CALL_LIST indication; stop once call_id is released."""
    while True:
        buf = dev.indication(3600)
        if buf is None:
            continue
        calls = decode_call_list(buf)
        show(calls, time.strftime("%H:%M:%S "))
        if auto_answer:
            auto_answer_incoming(dev, calls)
        if until_released and call_id is not None:
            mine = [c for c in calls if c["id"] == call_id]
            if not mine or mine[0]["state"] == 6:
                return


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("-d", "--device", default="/dev/cdc-wdm0")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("caps")
    sub.add_parser("list")
    p = sub.add_parser("dial")
    p.add_argument("number")
    p.add_argument("--wait", action="store_true")
    p = sub.add_parser("answer")
    p.add_argument("call_id", nargs="?", type=int)
    p = sub.add_parser("hangup")
    p.add_argument("call_id", nargs="?", type=int)
    p = sub.add_parser("dtmf")
    p.add_argument("call_id", type=int)
    p.add_argument("digits")
    p.add_argument("--ms", type=int, default=100)
    p = sub.add_parser("mute")
    p.add_argument("on", choices=["on", "off"])
    p = sub.add_parser("radio")
    p.add_argument("on", choices=["on", "off"])
    p = sub.add_parser("monitor")
    p.add_argument("--auto-answer", action="store_true")
    p = sub.add_parser("shell")
    p.add_argument("--auto-answer", action="store_true")
    args = ap.parse_args(argv)

    dev = Mbim(args.device)
    try:
        if args.cmd == "caps":
            st, ib = dev.command(CID["caps"], False)
            check(st, "CAPABILITIES")
            ver, fmts = struct.unpack_from("<II", ib, 0)
            print("voice contract v%d, audio formats 0x%x%s%s" % (
                ver, fmts, " pcm8k" if fmts & 1 else "",
                " pcm16k" if fmts & 2 else ""))
        elif args.cmd == "list":
            show(call_list(dev))
        elif args.cmd == "dial":
            st, ib = dev.command(CID["dial"], True, mbim_string(args.number))
            check(st, "DIAL")
            calls = decode_call_list(ib)
            show(calls)
            if args.wait:
                new = [c["id"] for c in calls if not c["mt"] and c["state"] != 6]
                follow(dev, new[-1] if new else None)
        elif args.cmd in ("answer", "hangup"):
            cid = args.call_id
            if cid is None:
                cid = pick(dev, [4] if args.cmd == "answer" else [0, 2, 3, 4, 5])
            st, _ = dev.command(CID[args.cmd], True, struct.pack("<I", cid))
            check(st, args.cmd.upper())
            print("%s call %d: accepted" % (args.cmd, cid))
        elif args.cmd == "dtmf":
            for d in args.digits:
                st, _ = dev.command(CID["dtmf"], True,
                                    struct.pack("<III", args.call_id, ord(d),
                                                args.ms))
                check(st, "DTMF %s" % d)
                time.sleep(args.ms / 1000.0 + 0.05)
            print("sent %s" % args.digits)
        elif args.cmd == "mute":
            st, _ = dev.command(CID["mute"], True,
                                struct.pack("<I", 1 if args.on == "on" else 0))
            check(st, "MUTE")
        elif args.cmd == "radio":
            set_radio(dev, args.on == "on")
        elif args.cmd == "shell":
            return shell(dev, args.auto_answer)
        elif args.cmd == "monitor":
            show(call_list(dev))
            follow(dev, auto_answer=args.auto_answer, until_released=False)
    except MbimError as e:
        print("error: %s" % e, file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        pass
    finally:
        dev.close()
    return 0
