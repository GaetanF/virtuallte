"""vlte: drive running VirtualLTE instances through their control socket.

Every daemon instance serves <runtime>/<instance>/control.sock (runtime:
VLTE_RUNTIME_DIR, else /run/virtuallte and $XDG_RUNTIME_DIR/virtuallte).
The instance is --instance NAME, else $VLTE_INSTANCE, else the only one
running (never a guess among several).

exit codes: 0 ok, 1 command refused by the daemon, 2 usage, 3 instance
absent or ambiguous, 4 daemon unreachable or no answer in time, 5 permission
denied (join the 'virtuallte' group).
"""

import argparse
import contextlib
import io
import json
import os
import queue
import select as _select
import shlex
import sys
import threading
import time

from vlte import audio
from vlte import ctl
from vlte import legacy_voice
from vlte import usim
from vlte.mbim import STATES, show

SMS_SEND_TIMEOUT = 50.0     # the daemon answers a deferred send within 45 s

DEVICE_HELP = """\
legacy MBIM path (no daemon socket):
  vlte --device /dev/cdc-wdmN voice <vlte-voice command>
talks raw MBIM to the gadget's cdc-wdm node exactly like tools/vlte-voice
(same commands: caps, list, dial, answer, hangup, dtmf, mute, radio,
monitor, shell; same output). The node must not be held by another MBIM
client. --instance/--json do not apply there.
"""

SHELL_HELP = """\
shell lines: the vlte-voice grammar
  dial NUMBER | answer [ID] | hangup [ID] | dtmf ID DIGITS [MS]
  mute on|off | radio on|off | list | wait STATE [ID] [SECONDS]
  sleep SECONDS | quit | # comment
plus every one-shot command: status, stats, data ..., voice ..., sms ...
"""


class ShellError(Exception):
    pass


def _out(lines):
    for line in lines:
        print(line)
    sys.stdout.flush()


def _json_line(obj):
    print(json.dumps(obj, ensure_ascii=False, separators=(",", ":")))
    sys.stdout.flush()


# ---- rendering ------------------------------------------------------------

def mbim_calls(calls):
    """Daemon calls -> the dicts vlte.mbim.show() prints (state index, mt)."""
    out = []
    for call in calls or []:
        state = call.get("state")
        out.append({"id": call.get("id", 0),
                    # an out-of-range state ("unknown"): printed as a number
                    "state": STATES.index(state) if state in STATES else 255,
                    "mt": call.get("direction") == "mt",
                    "cause": call.get("end_cause", 0),
                    "reason": call.get("end_reason", ""),
                    "number": call.get("number", "")})
    return out


def show_lines(calls, prefix=""):
    """vlte-voice's call lines, through vlte.mbim.show itself."""
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        show(mbim_calls(calls), prefix)
    return buf.getvalue().splitlines()


def _value(val):
    if isinstance(val, bool):
        return "yes" if val else "no"
    if isinstance(val, list):
        return ", ".join(str(x) for x in val)
    if isinstance(val, dict):
        return " ".join("%s=%s" % (k, _value(v)) for k, v in val.items())
    return str(val)


STATUS_ORDER = ("modem", "sim", "radio", "registration", "data", "ims",
                "voice", "sms", "mm", "link", "host", "ims_session")


def render_status(res):
    lines = []
    if "instance" in res:
        lines.append("instance: %s" % res["instance"])
    extra = [k for k in res if k not in STATUS_ORDER and isinstance(res[k], dict)]
    for sec in list(STATUS_ORDER) + extra:
        body = res.get(sec)
        if not isinstance(body, dict):
            continue
        lines.append("%s:" % sec)
        for key, val in body.items():
            if sec == "voice" and key == "calls":
                lines.append("  calls:")
                lines.extend(show_lines(val, "    "))
            else:
                lines.append("  %s: %s" % (key, _value(val)))
    backoffs = res.get("backoff")
    if isinstance(backoffs, list):
        lines.append("backoff:" if backoffs else "backoff: none")
        for bo in backoffs:
            lines.append("  " + _value(bo))
    return lines


def _flat(sections):
    parts = []
    for sec, body in sections.items():
        if isinstance(body, dict):
            parts.append("%s %s" % (sec, " ".join(
                "%s=%s" % (k, _value(v)) for k, v in body.items())))
        else:
            parts.append("%s=%s" % (sec, _value(body)))
    return "; ".join(parts)


# What each IMS IPsec reason (the daemon's names, src/ims_service/ims_ipsec.c)
# means; the tests check that every reason has one.
IPSEC_REASONS = {
    "none": "no failure",
    "no-server": "the 401 carries no Security-Server",
    "bad-server": "the P-CSCF's Security-Server is malformed or unusable",
    "no-common": "no algorithm in common with the P-CSCF",
    "auth": "the AKA challenge could not be answered (reserved: not produced today)",
    "rejected-494": "the P-CSCF refused the security agreement (494)",
    "rejected-421": "the P-CSCF required an extension (421)",
    "unprotected-ok": "a REGISTER was accepted without protection: refused",
    "icv-on-register": "a protected answer to a REGISTER failed its integrity check",
    "temp-expired": "the temporary set expired before the 200",
    "no-port": "no protected port left to offer",
    "rand-reused": "the challenge's RAND was already used by a set",
    "retransmit": "a retransmitted 401 (same RAND), answered once",
    "state-io": "the USIM state could not record the challenge",
    "crypto": "the SA keys could not be derived or installed",
    "sa-dead": "the set in use is gone (reserved: not produced today)",
    "spi-clash": "the P-CSCF's SPIs clash with SPIs already in use",
    "no-room": "two sets already held: no room for another",
}


def _reason_note(reason):
    desc = IPSEC_REASONS.get(reason)
    return " (%s)" % desc if desc and reason != "none" else ""


def render_event(ev):
    stamp = time.strftime("%H:%M:%S ")
    kind, data = ev.get("event"), ev.get("data") or {}
    if kind == "calls":
        return show_lines(data.get("calls"), stamp)
    if kind == "state":
        return [stamp + "state " + _flat(data)]
    if kind == "sms":
        return [stamp + "sms received, index %s" % data.get("index")]
    if kind == "ims":
        rest = dict(data)
        typ = rest.pop("type", "?")
        words = " ".join("%s=%s" % (k, _value(v)) for k, v in rest.items())
        if typ == "ims_registration":
            return [stamp + "ims " + words]
        return [stamp + "ims %s %s%s" % (typ, words,
                                         _reason_note(rest.get("reason")))]
    return [stamp + json.dumps(ev, ensure_ascii=False)]


# ---- one-shot commands: cmd_<name>(client, args) -> (result, lines) --------

def cmd_status(client, args):
    res = client.request("status")
    return res, render_status(res)


def render_stats(res):
    return [
        "engine wake-ups: %s (event %s, deadline %s, backstop %s)" % (
            res.get("loops"), res.get("by_event"), res.get("by_deadline"),
            res.get("by_backstop")),
        "still progressing after the tick cap: %s"
        % res.get("still_progressing"),
        "progress mark: %s bytes" % res.get("progress_size"),
        "UE context: %s bytes" % res.get("context_size")]


def cmd_stats(client, args):
    res = client.request("stats")
    return res, render_stats(res)


def render_ims_status(res):
    lines = ["%s: %s" % (k, _value(v)) for k, v in res.items()]
    reason = (res.get("ipsec") or {}).get("reason")
    if reason and reason != "none":
        lines.append("  reason %s: %s" % (reason, IPSEC_REASONS.get(reason, "?")))
    return lines


def _ipsec_head(res):
    reason = res.get("reason")
    return "ipsec: %s, %s (reason %s)%s" % (res.get("mode"), res.get("state"),
                                            reason, _reason_note(reason))


def render_ipsec(res, stats):
    lines = [_ipsec_head(res)]
    for s in res.get("sets") or []:
        body = dict(s.get("counters") or {}) if stats else {
            k: v for k, v in s.items() if k not in ("id", "role")}
        lines.append("set %s %s: %s" % (s.get("id"), s.get("role"), " ".join(
            "%s=%s" % (k, _value(v)) for k, v in body.items())))
    if stats:
        lines.extend("%s: %s" % (k, _value(v)) for k, v in res.items()
                     if k not in ("mode", "state", "reason", "sets"))
    return lines


def cmd_ims_status(client, args):
    res = client.request("ims", "status")
    return res, render_ims_status(res)


EXPORT_WARNING = ("warning: %s lets anyone who reads it decrypt and "
                  "authenticate the captured IMS traffic")
EXPORT_FLAGS = (os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW |
                getattr(os, "O_CLOEXEC", 0))


class ExportError(ctl.CtlError):
    """The export file could not be made or written (exit 1)."""


def _zero(buf):
    """Every byte of a bytearray to 0, in place."""
    buf[:] = bytes(len(buf))


def _write_secret(fd, data):
    """All of data to fd, then fsync: the file is complete on return."""
    view = memoryview(data)
    try:
        while view:
            n = os.write(fd, view)
            view = view[n:]
        os.fsync(fd)
    finally:
        view.release()


def _remove_created(path, fd):
    """Unlink path only if it is still the file this process created, fd
    still open on it (its inode cannot be reused meanwhile)."""
    try:
        st = os.fstat(fd)
        now = os.lstat(path)
    except OSError:
        return
    if (now.st_dev, now.st_ino) == (st.st_dev, st.st_ino):
        try:
            os.unlink(path)
        except OSError:
            pass


def cmd_ims_ipsec_export(client, args):
    """vlte ims ipsec export --wireshark FILE (S3-A3): the daemon returns
    the ESP SAs, this process writes FILE as the requesting user. FILE is
    created first (never an overwrite, never through a symlink, 0600 from
    the open): an existing FILE fails before the daemon is asked. Removed
    again on any failure after its creation."""
    path = args.wireshark
    try:
        fd = os.open(path, EXPORT_FLAGS, 0o600)
    except FileExistsError:
        raise ExportError("exists", "%s: already exists (never overwritten)" % path)
    except OSError as e:
        raise ExportError("file", "%s: %s" % (path, os.strerror(e.errno)
                                              if e.errno else e))
    data = bytearray()
    done = False
    try:
        os.fchmod(fd, 0o600)
        res = client.request("ims", "ipsec", "export", "wireshark")
        if res.get("format") != "wireshark-esp_sa" or \
                not isinstance(res.get("esp_sa"), str):
            raise ExportError("failure", "the daemon's answer holds no export")
        data.extend(res["esp_sa"].encode("utf-8"))
        res["esp_sa"] = None
        sas = res.get("sa_count", 0)
        try:
            _write_secret(fd, data)
        except OSError as e:
            raise ExportError("file", "%s: %s" % (path, os.strerror(e.errno)
                                                  if e.errno else e))
        done = True
    finally:
        _zero(data)
        try:
            if not done:
                _remove_created(path, fd)
        finally:
            os.close(fd)
    print(EXPORT_WARNING % path, file=sys.stderr)
    out = {"file": path, "format": "wireshark-esp_sa", "sa_count": sas}
    return out, ["%s: %d security associations (Wireshark esp_sa)" % (path, sas)]


def cmd_ims_ipsec(client, args):
    wireshark = getattr(args, "wireshark", None)
    if args.what == "export":
        if not wireshark:
            raise ctl.BadArgument("ims ipsec export needs --wireshark FILE")
        return cmd_ims_ipsec_export(client, args)
    if wireshark:
        raise ctl.BadArgument("--wireshark goes with ims ipsec export only")
    res = client.request("ims", "ipsec", args.what)
    return res, render_ipsec(res, args.what == "stats")


def cmd_radio(client, args):
    return client.request("radio", args.on), ["radio %s" % args.on]


def cmd_diag_crypto(client, args):
    res = client.request("diag", "crypto", args.on)
    if args.on == "status":
        return res, ["crypto: %s" % ("on" if res.get("crypto") else "off")]
    return res, ["diag crypto %s" % args.on]


def cmd_data_connect(client, args):
    res = client.request("data", "connect", *([args.apn] if args.apn else []))
    if res.get("already"):
        return res, ["data already active (dnn %s)" % res.get("dnn")]
    return res, ["data connect requested (dnn %s)" % res.get("dnn")]


def cmd_data_disconnect(client, args):
    res = client.request("data", "disconnect", *(["force"] if args.force else []))
    if res.get("already"):
        return res, ["data already inactive"]
    return res, ["data disconnect requested"]


def cmd_data_switch(client, args):
    return client.request("data", args.on), ["data %s" % args.on]


def cmd_attach(client, args):
    return client.request("attach", args.on), ["attach %s" % args.on]


def cmd_voice_list(client, args):
    res = client.request("voice", "list")
    return res, show_lines(res.get("calls"))


def cmd_voice_dial(client, args):
    if getattr(args, "wait", False) and not client.subscribed:
        client.subscribe()          # before dialing: no event is missed
    res = client.request("voice", "dial", args.number)
    if getattr(args, "json", False):
        return res, []
    # vlte-voice prints the call list DIAL answers; here it is asked for.
    return res, show_lines(client.request("voice", "list").get("calls"))


def _on_call(client, args, verb):
    words = ["voice", verb] + ([str(args.call_id)] if args.call_id is not None else [])
    res = client.request(*words)
    return res, ["%s call %s: accepted" % (verb, res.get("id", args.call_id))]


def cmd_voice_answer(client, args):
    return _on_call(client, args, "answer")


def cmd_voice_hangup(client, args):
    return _on_call(client, args, "hangup")


def cmd_voice_dtmf(client, args):
    """One request per digit, paced as vlte-voice (ms/1000 + 50 ms)."""
    pause = getattr(args, "pump", None) or time.sleep
    res = {}
    for digit in args.digits:
        res = client.request("voice", "dtmf", str(args.call_id), digit,
                             str(args.ms))
        pause(args.ms / 1000.0 + 0.05)
    return res, ["sent %s" % args.digits]


def cmd_voice_mute(client, args):
    return client.request("voice", "mute", args.on), ["mute %s" % args.on]


def cmd_sms_list(client, args):
    res = client.request("sms", "list")
    msgs = res.get("messages") or []
    lines = ["%d %s from %s at %s" % (
        msg.get("index", 0), "unread" if msg.get("unread") else "read",
        msg.get("from", "?"), msg.get("time", "?")) for msg in msgs]
    return res, lines or ["no messages"]


def cmd_sms_read(client, args):
    res = client.request("sms", "read", str(args.index))
    head = "%s from %s at %s" % (res.get("index", args.index),
                                 res.get("from", "?"), res.get("time", "?"))
    return res, [head] + res.get("text", "").split("\n")


def cmd_sms_delete(client, args):
    return client.request("sms", "delete", str(args.index)), [
        "deleted %d" % args.index]


def cmd_sms_send(client, args):
    text = " ".join(args.text)
    escaped = text.replace("\\", "\\\\").replace("\n", "\\n")
    if not args.number or any(c in args.number for c in " \r\n"):
        raise ctl.BadArgument("invalid number %r" % args.number)
    res = client.request_line("sms send %s %s" % (args.number, escaped),
                              timeout=max(SMS_SEND_TIMEOUT, client.timeout))
    return res, ["sent, mr %s" % res.get("mr")]


COMMANDS = {
    "status": cmd_status,
    "stats": cmd_stats,
    "radio": cmd_radio,
    "diag crypto": cmd_diag_crypto,
    "data connect": cmd_data_connect,
    "data disconnect": cmd_data_disconnect,
    "data on": cmd_data_switch,
    "data off": cmd_data_switch,
    "attach": cmd_attach,
    "voice list": cmd_voice_list,
    "voice dial": cmd_voice_dial,
    "voice answer": cmd_voice_answer,
    "voice hangup": cmd_voice_hangup,
    "voice dtmf": cmd_voice_dtmf,
    "voice mute": cmd_voice_mute,
    "sms list": cmd_sms_list,
    "sms read": cmd_sms_read,
    "sms delete": cmd_sms_delete,
    "sms send": cmd_sms_send,
    "ims status": cmd_ims_status,
    "ims ipsec": cmd_ims_ipsec,
}


def command_key(args):
    sub = getattr(args, "sub", None)
    return "%s %s" % (args.cmd, sub) if sub else args.cmd


def emit(args, res, lines):
    if args.json:
        _json_line(res)
    else:
        _out(lines)


# ---- streaming ------------------------------------------------------------

def auto_answer(client, calls):
    """As vlte.mbim.auto_answer_incoming, over the control socket."""
    for call in calls or []:
        if call.get("state") == "incoming":
            try:
                client.request("voice", "answer", str(call.get("id")))
                status = "SUCCESS"
            except ctl.CtlError as e:
                status = e.code
            print("  auto-answer call %s: %s" % (call.get("id"), status))
            sys.stdout.flush()


def print_event(args, ev):
    if args.json:
        _json_line(ev)
    else:
        _out(render_event(ev))


def monitor(client, args, calls_only=False):
    """Every event (or the calls ones), until EOF or Ctrl-C."""
    snap = client.subscribe()
    if calls_only and not args.json:
        _out(show_lines((snap.get("voice") or {}).get("calls")))
    try:
        for ev in client.events(None):
            if calls_only and ev.get("event") != "calls":
                continue
            print_event(args, ev)
            if getattr(args, "auto_answer", False) and ev.get("event") == "calls":
                auto_answer(client, (ev.get("data") or {}).get("calls"))
    except KeyboardInterrupt:
        return 0
    print("error: connection closed by the daemon", file=sys.stderr)
    return 4


def follow_call(client, args, call_id):
    """dial --wait: print the calls events until call_id is released, or
    leaves the list after having been in it."""
    seen = False
    for ev in client.events(None):
        if ev.get("event") != "calls":
            continue
        print_event(args, ev)
        calls = (ev.get("data") or {}).get("calls") or []
        mine = [c for c in calls if c.get("id") == call_id]
        if mine and mine[0].get("state") == "released":
            return 0
        if mine:
            seen = True
        elif seen:
            return 0
    print("error: connection closed by the daemon", file=sys.stderr)
    return 4


# ---- shell ----------------------------------------------------------------

LEGACY = {"dial": ["voice", "dial"], "answer": ["voice", "answer"],
          "hangup": ["voice", "hangup"], "mute": ["voice", "mute"],
          "list": ["voice", "list"]}
NOT_IN_SHELL = ("shell", "monitor", "audio", "voice monitor")


def shell_words(line):
    """Words of one shell line. '#' starts a comment, except where it is a
    digit: a dtmf line is taken whole (as vlte-voice), a dial number and an
    sms text verbatim; the sms text is the rest of the line (no quoting)."""
    words = line.split()
    verb = words[:2] if words[:1] == ["voice"] else words[:1]
    if verb in (["dtmf"], ["voice", "dtmf"]):
        return words
    if verb == ["sms"] and words[1:2] == ["send"]:
        parts = line.strip().split(None, 3)
        return parts[:3] + (["--", parts[3]] if len(parts) > 3 else [])
    if verb in (["dial"], ["voice", "dial"]):
        keep = len(verb) + 1            # the verb and the number
        return words[:keep] + shlex.split(" ".join(words[keep:]).split("#", 1)[0])
    return shlex.split(line.split("#", 1)[0])


def legacy_argv(words):
    """vlte-voice shell words -> the one-shot argv."""
    head, rest = words[0], words[1:]
    if head in LEGACY:
        return LEGACY[head] + rest
    if head == "dtmf":
        return ["voice", "dtmf"] + rest[:2] + (["--ms", rest[2]] if len(rest) > 2 else [])
    return words


class _StdinLines:
    """Lines of a non-tty stdin, read from its fd (select-safe)."""

    def __init__(self, stream):
        self.fd = stream.fileno()
        self.buf = b""
        self.eof = False

    def fileno(self):
        return self.fd

    def ready(self):
        return b"\n" in self.buf or self.eof

    def fill(self):
        data = os.read(self.fd, 4096)
        if data:
            self.buf += data
        else:
            self.eof = True

    def again(self):
        pass

    def line(self):
        if b"\n" in self.buf:
            line, self.buf = self.buf.split(b"\n", 1)
            return line.decode("utf-8", errors="replace") + "\n"
        if self.buf:
            line, self.buf = self.buf, b""
            return line.decode("utf-8", errors="replace")
        return None


def _tty_save(stream):
    """(fd, termios attributes) of a terminal, else None."""
    try:
        import termios
        fileno = stream.fileno()
        return fileno, termios.tcgetattr(fileno)
    except (ImportError, OSError, ValueError, io.UnsupportedOperation):
        return None
    except Exception:           # termios.error
        return None


def _tty_restore(saved):
    if saved is None:
        return
    try:
        import termios
        termios.tcsetattr(saved[0], termios.TCSANOW, saved[1])
    except Exception:           # termios.error, OSError: nothing more to do
        pass


class _TtyLines:
    """input() (with readline when available) in a thread, one line at a
    time on request; select() sees a pipe."""

    def __init__(self):
        try:
            import readline  # noqa: F401  (line editing and history)
        except ImportError:
            pass
        self.rfd, self.wfd = os.pipe()
        self.lines = queue.Queue()
        self.want = threading.Event()
        self.eof = False
        threading.Thread(target=self._run, daemon=True).start()
        self.want.set()

    def _run(self):
        while True:
            self.want.wait()
            self.want.clear()
            try:
                line = input("> ") + "\n"
            except (EOFError, KeyboardInterrupt):
                line = None
            self.lines.put(line)
            os.write(self.wfd, b"x")
            if line is None:
                return

    def fileno(self):
        return self.rfd

    def ready(self):
        return False

    def fill(self):
        os.read(self.rfd, 1)
        line = self.lines.get()
        if line is None:
            self.eof = True
        else:
            self.pending = line

    def line(self):
        line, self.pending = getattr(self, "pending", None), None
        return line

    def again(self):
        """The line is done: prompt for the next one."""
        if not self.eof:
            self.want.set()


class Shell:
    def __init__(self, client, args, parser):
        self.client = client
        self.args = args
        self.parser = parser
        self.calls = []

    def pump(self, timeout):
        for ev in self.client.poll(timeout):
            if ev.get("event") == "calls":
                self.calls = (ev.get("data") or {}).get("calls") or []
            print_event(self.args, ev)
            if self.args.auto_answer and ev.get("event") == "calls":
                auto_answer(self.client, self.calls)

    def sleep(self, seconds):
        end = time.monotonic() + seconds
        while True:
            left = end - time.monotonic()
            if left <= 0:
                return
            self.pump(min(left, 0.2))

    def wait_state(self, want, call_id, seconds):
        end = time.monotonic() + seconds
        while True:
            for call in self.calls:
                if call.get("state") == want and (
                        call_id is None or call.get("id") == call_id):
                    return call.get("id")
            left = end - time.monotonic()
            if left <= 0:
                raise ShellError("timeout waiting for %s" % want)
            self.pump(min(left, 0.2))

    def next_line(self, src):
        while True:
            if src.ready():
                return src.line()
            if self.client.pending():   # buffered: select() would not see it
                self.pump(0)
            ready, _, _ = _select.select([src, self.client], [], [], 0.2)
            if self.client in ready:
                self.pump(0)
            if src in ready:
                src.fill()
                if src.eof or src.ready() or getattr(src, "pending", None):
                    return src.line()

    def run_line(self, words):
        """One line; False to quit."""
        cmd, a = words[0], words[1:]
        if cmd == "quit":
            return False
        if cmd == "sleep":
            self.sleep(float(a[0]))
        elif cmd == "wait":
            STATES.index(a[0])      # ValueError on an unknown state
            cid = self.wait_state(a[0], int(a[1]) if len(a) > 1 else None,
                                  float(a[2]) if len(a) > 2 else 30.0)
            print("call %d %s" % (cid, a[0]))
        else:
            self.run_command(legacy_argv(words))
        self.pump(0)
        return True

    def run_command(self, argv):
        if not argv[0].startswith("-") and argv[0] not in self.parser.commands:
            print("unknown command: %s" % argv[0])
            return
        err = io.StringIO()
        try:
            with contextlib.redirect_stderr(err):
                parsed = self.parser.parse_args(argv)
        except SystemExit:
            raise ShellError(err.getvalue().strip().splitlines()[-1]
                             if err.getvalue().strip() else "invalid command")
        key = command_key(parsed)
        if key in NOT_IN_SHELL or key not in COMMANDS:
            raise ShellError("%s: not available in the shell" % key)
        parsed.json = getattr(parsed, "json", False) or self.args.json
        parsed.pump = self.sleep
        res, lines = COMMANDS[key](self.client, parsed)
        if key == "voice list":
            self.calls = res.get("calls") or []
        emit(parsed, res, lines)

    def run(self):
        snap = self.client.subscribe()
        self.calls = (snap.get("voice") or {}).get("calls") or []
        if not self.args.json:
            _out(show_lines(self.calls))
        interactive = sys.stdin.isatty()
        if not interactive:
            return self.loop(_StdinLines(sys.stdin), False)
        # readline switches the terminal (no ECHO, no ICANON) while its
        # thread waits at the prompt: give it back on every way out.
        saved = _tty_save(sys.stdin)
        try:
            return self.loop(_TtyLines(), True)
        finally:
            _tty_restore(saved)

    def loop(self, src, interactive):
        while True:
            line = self.next_line(src)
            if line is None:
                return 0
            try:
                words = shell_words(line)
                if words and not self.run_line(words):
                    return 0
            except (ctl.CtlError, ShellError, IndexError, ValueError) as e:
                print("error: %s" % e)
                sys.stdout.flush()
                if not interactive:
                    return 1
            sys.stdout.flush()
            src.again()


# ---- argument parsing -----------------------------------------------------

def build_parser():
    common = argparse.ArgumentParser(add_help=False, allow_abbrev=False)
    common.add_argument("-i", "--instance", default=argparse.SUPPRESS,
                        help=argparse.SUPPRESS)
    common.add_argument("--json", action="store_true",
                        default=argparse.SUPPRESS, help=argparse.SUPPRESS)
    common.add_argument("--timeout", type=float, default=argparse.SUPPRESS,
                        help=argparse.SUPPRESS)
    parser = argparse.ArgumentParser(
        prog="vlte", description=__doc__.split("\n\n")[0] + "\n\n" +
        __doc__.split("\n\n", 1)[1].strip(),
        epilog=DEVICE_HELP + "\n" + SHELL_HELP, allow_abbrev=False,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("-i", "--instance", metavar="NAME",
                    help="instance to drive (default: $VLTE_INSTANCE, else "
                    "the only one running)")
    parser.add_argument("--json", action="store_true",
                    help="print the daemon's result as one JSON object per line")
    parser.add_argument("--timeout", type=float, default=10.0, metavar="S",
                    help="seconds to wait for an answer (default 10; "
                    "sms send waits at least 50)")
    parser.add_argument("-d", "--device", metavar="/dev/cdc-wdmN",
                    help="legacy MBIM path for `voice` commands, as "
                    "vlte-voice (see below)")
    sub = parser.add_subparsers(dest="cmd", required=True, metavar="COMMAND")

    def add(parent, name, **kw):
        return parent.add_parser(name, parents=[common], allow_abbrev=False, **kw)

    add(sub, "list", help="instances: running, stopped, stale, denied")
    add(sub, "status", help="modem, SIM, radio, registration, data, IMS, voice, SMS")
    add(sub, "stats", help="engine wake-ups by cause, progress mark and "
        "UE context sizes")
    opt = add(sub, "radio", help="software radio (as AT+CFUN / MBIM RADIO_STATE)")
    opt.add_argument("on", choices=["on", "off"])
    diag = add(sub, "diag", help="diagnostics")
    dgsub = diag.add_subparsers(dest="sub", required=True, metavar="TOPIC")
    opt = add(dgsub, "crypto", help="crypto diagnostic log (keys, AKA values)")
    opt.add_argument("on", choices=["on", "off", "status"], metavar="on|off|status")
    data = add(sub, "data", help="data session")
    dsub = data.add_subparsers(dest="sub", required=True, metavar="ACTION")
    opt = add(dsub, "connect")
    opt.add_argument("apn", nargs="?", metavar="APN")
    opt = add(dsub, "disconnect")
    opt.add_argument("--force", action="store_true",
                   help="also when the MBIM host owns the session")
    opt = add(dsub, "on", help="data switch on (the usual rules bring the session back)")
    opt.set_defaults(on="on")
    opt = add(dsub, "off", help="data switch off: release the host's session, keep the "
              "registration")
    opt.set_defaults(on="off")
    opt = add(sub, "attach", help="the host's attach wish (as AT+CGATT=1|0)")
    opt.add_argument("on", choices=["on", "off"])
    voice = add(sub, "voice", help="IMS calls")
    vsub = voice.add_subparsers(dest="sub", required=True, metavar="ACTION")
    add(vsub, "list")
    opt = add(vsub, "dial")
    opt.add_argument("number")
    opt.add_argument("--wait", action="store_true", help="follow until released")
    for verb in ("answer", "hangup"):
        opt = add(vsub, verb)
        opt.add_argument("call_id", nargs="?", type=int, metavar="ID")
    opt = add(vsub, "dtmf")
    opt.add_argument("call_id", type=int, metavar="ID")
    opt.add_argument("digits")
    opt.add_argument("--ms", type=int, default=100)
    opt = add(vsub, "mute")
    opt.add_argument("on", choices=["on", "off"])
    opt = add(vsub, "monitor", help="print call list changes")
    opt.add_argument("--auto-answer", action="store_true")
    sms = add(sub, "sms", help="SMS over IMS")
    ssub = sms.add_subparsers(dest="sub", required=True, metavar="ACTION")
    add(ssub, "list", help="headers only")
    opt = add(ssub, "read", help="marks the message read")
    opt.add_argument("index", type=int)
    opt = add(ssub, "delete")
    opt.add_argument("index", type=int)
    opt = add(ssub, "send")
    opt.add_argument("number")
    opt.add_argument("text", nargs="+",
                     help="message text, words joined by one space "
                     "(put -- before a text starting with '-')")
    ims = add(sub, "ims", help="IMS registration, AKA and IPsec")
    isub = ims.add_subparsers(dest="sub", required=True, metavar="WHAT")
    add(isub, "status", help="registration, P-CSCF, identity, AKA, IPsec summary")
    opt = add(isub, "ipsec", help="IPsec security associations")
    opt.add_argument("what", choices=["status", "stats", "export"],
                     metavar="status|stats|export",
                     help="per-set parameters, the counters, or (export "
                     "--wireshark FILE, crypto diagnostic on) the ESP keys of "
                     "every SA for Wireshark: FILE decrypts the capture")
    opt.add_argument("--wireshark", metavar="FILE",
                     help="export: write Wireshark's esp_sa table to FILE "
                     "(created 0600, never overwritten)")
    add(sub, "monitor", help="every event (state, calls, sms, ims)")
    opt = add(sub, "shell", help="commands from stdin, events as they come")
    opt.add_argument("--auto-answer", action="store_true")
    add(sub, "audio", help="vlte-audio on the instance's audio socket "
        "(options of vlte-audio but -s)")
    add(sub, "usim", help="the durable USIM state: status, provision, recover, "
        "migrate... (vlte usim help)")
    parser.commands = set(sub.choices)
    return parser


def split_device(argv):
    """(device, rest) when the global options hold --device, else (None, _)."""
    takes_value = ("-i", "--instance", "--timeout")
    idx = 0
    while idx < len(argv) and argv[idx].startswith("-"):
        opt = argv[idx]
        if opt in ("-d", "--device"):
            if idx + 1 >= len(argv):
                return None, argv
            return argv[idx + 1], argv[:idx] + argv[idx + 2:]
        if opt.startswith("--device="):
            return opt.split("=", 1)[1], argv[:idx] + argv[idx + 1:]
        idx += 2 if opt in takes_value else 1
    return None, argv


def device_mode(device, rest):
    """vlte --device DEV voice ARGS == vlte-voice -d DEV ARGS."""
    if not rest or rest[0] != "voice" or len(rest) < 2:
        print("usage: vlte --device /dev/cdc-wdmN voice <vlte-voice command>"
              "\n(the legacy MBIM path takes voice commands only, and no "
              "other option)", file=sys.stderr)
        return 2
    return legacy_voice.main(["-d", device] + rest[1:])


# ---- main -----------------------------------------------------------------

def run_list(args):
    insts = ctl.discover()
    if args.json:
        _json_line({"instances": [i.as_dict() for i in insts]})
        return 0
    if not insts:
        _out(["no instance"])
        return 0
    rows = [("NAME", "STATE", "PID", "VERSION", "PATH")]
    for inst in insts:
        hello = inst.hello or {}
        rows.append((inst.name, inst.state, str(hello.get("pid", "-")),
                     str(hello.get("version", "-")), inst.path))
    widths = [max(len(r[col]) for r in rows) for col in range(4)]
    _out(["  ".join(r[col].ljust(widths[col]) for col in range(4)) + "  " + r[4]
          for r in rows])
    return 0


def run_audio(client, extra):
    if any(x in ("-s", "--socket") or x.startswith("--socket=") for x in extra):
        print("error: the audio socket comes from the instance (no -s)",
              file=sys.stderr)
        return 2
    path = client.hello.get("audio_socket")
    if not path:
        print("error: instance %s has no audio socket ([voice] audio_socket)"
              % client.hello.get("instance", "?"), file=sys.stderr)
        return 1
    client.close()
    return audio.main(["-s", path] + list(extra))


def run(parser, args, extra):
    if args.cmd == "list":
        return run_list(args)
    env = os.environ.get("VLTE_INSTANCE") or None
    name = args.instance if args.instance is not None else env
    if name is not None and not ctl.valid_name(name):
        print("usage error: invalid instance name %r (want "
              "[a-z0-9][a-z0-9_-]{0,31})" % name, file=sys.stderr)
        return 2
    found = ctl.discover(name=name)
    if name is not None and not found:
        # Unknown name: the message lists the running ones, so probe them
        # all (only on this error path).
        found = ctl.discover()
    inst = ctl.select(found, args.instance, env)
    with ctl.Client(inst.path, args.timeout) as client:
        if args.cmd == "audio":
            return run_audio(client, extra)
        if args.cmd == "monitor":
            return monitor(client, args)
        if args.cmd == "shell":
            return Shell(client, args, parser).run()
        key = command_key(args)
        if key == "voice monitor":
            return monitor(client, args, calls_only=True)
        res, lines = COMMANDS[key](client, args)
        emit(args, res, lines)
        if key == "voice dial" and args.wait:
            return follow_call(client, args, res.get("id"))
    return 0


def split_usim(argv):
    """(global options, usim words) when the command is `usim`, else None:
    its verbs take options of their own (--new-usim, --sqn-file...)."""
    takes_value = ("-i", "--instance", "--timeout")
    idx = 0
    while idx < len(argv) and argv[idx].startswith("-"):
        idx += 2 if argv[idx] in takes_value else 1
    if idx < len(argv) and argv[idx] == "usim":
        return argv[:idx], argv[idx + 1:]
    return None


def run_usim(head, words):
    opts = argparse.ArgumentParser(prog="vlte", add_help=False, allow_abbrev=False)
    opts.add_argument("-i", "--instance")
    opts.add_argument("--json", action="store_true")
    opts.add_argument("--timeout", type=float, default=10.0)
    known = opts.parse_args(head)
    if known.instance is not None and not ctl.valid_name(known.instance):
        print("usage error: invalid instance name %r" % known.instance, file=sys.stderr)
        return 2
    return usim.main(words, usim.Args(known.instance, known.json, known.timeout))


def main(argv=None):
    argv = sys.argv[1:] if argv is None else list(argv)
    device, rest = split_device(argv)
    if device is not None:
        return device_mode(device, rest)
    split = split_usim(argv)
    if split is not None:
        return run_usim(*split)
    parser = build_parser()
    args, extra = parser.parse_known_args(argv)
    if extra and args.cmd != "audio":
        parser.error("unrecognized arguments: %s" % " ".join(extra))
    try:
        return run(parser, args, extra)
    except ctl.SelectError as e:
        print("error: %s" % e.message, file=sys.stderr)
        return e.code
    except ctl.CtlError as e:
        print("error: %s" % e, file=sys.stderr)
        return 1
    except ctl.BadArgument as e:
        print("usage error: %s" % e, file=sys.stderr)
        return 2
    except ctl.Denied as e:
        print("error: %s" % e, file=sys.stderr)
        return 5
    except ctl.Unreachable as e:
        print("error: %s" % e, file=sys.stderr)
        return 4
    except KeyboardInterrupt:
        return 130
    except BrokenPipeError:
        # `vlte monitor --json | head -1`: the reader left, not an error.
        try:
            devnull = os.open(os.devnull, os.O_WRONLY)
            os.dup2(devnull, sys.stdout.fileno())
        except (OSError, ValueError, io.UnsupportedOperation):
            pass
        return 0
