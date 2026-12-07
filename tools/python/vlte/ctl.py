"""Client side of the VirtualLTE control socket (protocol v1).

One daemon instance serves `<runtime>/<instance>/control.sock` (AF_UNIX
SOCK_STREAM, one JSON object per line). The server speaks first with a
hello; a request is `<id> <verb> [args...]` and is answered by the object
carrying the same id; after `subscribe` the server also sends events.

Side-effect free: nothing runs at import time.
"""

import errno
import json
import os
import re
import select as _select
import socket
import time

SYSTEM_RUNTIME = "/run/virtuallte"     # module constants: patched by tests
CONF_DIR = "/etc/virtuallte"
CONTROL_NAME = "control.sock"
HELLO_TIMEOUT = 2.0                    # discovery: connect + hello
LINE_MAX = 1024                        # request line, newline included
NAME_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,31}\Z")   # as the daemon

LIVE = ("running", "denied")           # a daemon holds the socket
GROUP_HINT = ("permission denied: join the 'virtuallte' group "
              "(or run as root)")


class CtlError(Exception):
    """The daemon answered with an error (exit 1)."""

    def __init__(self, code, message):
        Exception.__init__(self, "%s: %s" % (code, message))
        self.code = code
        self.message = message


class Unreachable(Exception):
    """No answer: connection refused or lost, or timeout (exit 4)."""


class BadArgument(ValueError):
    """A word the line protocol cannot carry (exit 2)."""


class Denied(Exception):
    """EACCES on connect (exit 5)."""


class SelectError(Exception):
    """No usable instance: 3 (absent or ambiguous) or 5 (permission)."""

    def __init__(self, code, message):
        Exception.__init__(self, message)
        self.code = code
        self.message = message


class Instance:
    """name, state (running|stopped|stale|denied), path (socket, or the
    .conf of a stopped instance), hello (dict when running, else None)."""

    def __init__(self, name, state, path, hello=None):
        self.name = name
        self.state = state
        self.path = path
        self.hello = hello

    def as_dict(self):
        out = {"name": self.name, "state": self.state, "path": self.path}
        if self.hello:
            for key in ("pid", "version", "config", "audio_socket"):
                if key in self.hello:
                    out[key] = self.hello[key]
        return out

    def __repr__(self):
        return "Instance(%r, %r, %r)" % (self.name, self.state, self.path)


def runtime_dir():
    """The base the daemon would use (src/runtime/instance.c)."""
    env = os.environ.get("VLTE_RUNTIME_DIR")
    if env:
        return env
    xdg = os.environ.get("XDG_RUNTIME_DIR")
    if os.geteuid() != 0 and xdg and xdg.startswith("/"):
        return os.path.join(xdg, "virtuallte")
    return SYSTEM_RUNTIME


def runtime_dirs():
    """Every base to scan: VLTE_RUNTIME_DIR alone when set, else the system
    base and the per-user one ($XDG_RUNTIME_DIR/virtuallte), whoever we are
    (a user's daemon and a systemd one can both exist)."""
    env = os.environ.get("VLTE_RUNTIME_DIR")
    if env:
        return [env]
    bases = [SYSTEM_RUNTIME]
    xdg = os.environ.get("XDG_RUNTIME_DIR")
    if xdg and xdg.startswith("/"):
        user = os.path.join(xdg, "virtuallte")
        if os.path.realpath(user) != os.path.realpath(SYSTEM_RUNTIME):
            bases.append(user)
    return bases


def _connect(path, timeout):
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect(path)
    except OSError:
        sock.close()
        raise
    return sock


def _probe(path, timeout):
    """(state, hello) of one control socket."""
    try:
        sock = _connect(path, timeout)
    except OSError as exc:
        if exc.errno in (errno.EACCES, errno.EPERM):
            return "denied", None
        return "stale", None        # ECONNREFUSED, ENOENT (raced away)...
    try:
        hello = _LineReader(sock).read(time.monotonic() + timeout)
    except Unreachable:
        hello = None
    finally:
        sock.close()
    if not hello or hello.get("event") != "hello":
        hello = None                # busy (overloaded) or hung: still alive
    return "running", hello


def valid_name(name):
    """The daemon's instance name format."""
    return bool(NAME_RE.match(name or ""))


def _listdir(path):
    try:
        return sorted(os.listdir(path))
    except OSError:
        return []


def discover(runtime=None, conf_dir=None, timeout=None, name=None):
    """Instances under `runtime` (one base; None: every base of
    runtime_dirs()), plus the configured-but-stopped ones of conf_dir;
    only the instance `name` when given (nothing else is probed).

    Each socket is probed for at most `timeout` (HELLO_TIMEOUT) seconds."""
    bases = runtime_dirs() if runtime is None else [runtime]
    conf_dir = CONF_DIR if conf_dir is None else conf_dir
    timeout = HELLO_TIMEOUT if timeout is None else timeout
    out = []
    for base in bases:
        names = [name] if name is not None else _listdir(base)
        for inst in names:
            path = os.path.join(base, inst, CONTROL_NAME)
            if not os.path.lexists(path):
                continue            # stopped cleanly (or <name>.lock)
            state, hello = _probe(path, timeout)
            out.append(Instance(inst, state, path, hello))
    known = {i.name for i in out}
    for conf in _listdir(conf_dir):
        inst = conf[:-5]
        if (conf.endswith(".conf") and inst and inst not in known and
                (name is None or inst == name)):
            out.append(Instance(inst, "stopped", os.path.join(conf_dir, conf)))
    out.sort(key=lambda i: (i.name, i.path))
    return out


def _paths(insts):
    return "".join("\n  %s  %s  %s" % (i.name, i.state, i.path) for i in insts)


def select(instances, arg, env):
    """--instance (arg) > VLTE_INSTANCE (env) > the only live instance.

    A name found live under two bases is ambiguous. A stale instance (its
    socket refuses connections) is not running: 3, as a stopped or unknown
    one; a denied one raises 5."""
    live = [i for i in instances if i.state in LIVE]
    name = arg if arg is not None else (env or None)
    if name is not None:
        mine = [i for i in instances if i.name == name]
        mine_live = [i for i in mine if i.state in LIVE]
        if len(mine_live) > 1:
            raise SelectError(3, "instance %s is ambiguous, found under "
                              "several runtime directories (set "
                              "VLTE_RUNTIME_DIR to pick one):%s"
                              % (name, _paths(mine_live)))
        if mine_live:
            inst = mine_live[0]
        else:
            stale = [i for i in mine if i.state == "stale"]
            if stale:
                raise SelectError(3, "instance %s is not running (stale "
                                  "socket %s)" % (name, stale[0].path))
            if mine:
                raise SelectError(3, "instance %s is stopped (%s)"
                                  % (name, mine[0].path))
            raise SelectError(3, "no instance %s%s" % (
                name, ("; running:" + _paths(live)) if live
                else " (no instance is running)"))
    else:
        if not live:
            raise SelectError(3, "no instance is running")
        if len(live) > 1:
            raise SelectError(3, "several instances are running; choose one "
                              "with --instance NAME or VLTE_INSTANCE:%s"
                              % _paths(live))
        inst = live[0]
    if inst.state == "denied":
        raise SelectError(5, "instance %s: %s (%s)"
                          % (inst.name, GROUP_HINT, inst.path))
    return inst


class _LineReader:
    """JSON lines from a stream socket, against absolute deadlines."""

    def __init__(self, sock):
        self.sock = sock
        self.buf = b""
        self.eof = False

    def pending(self):
        return b"\n" in self.buf

    def read(self, deadline):
        """Next object; None at the deadline; Unreachable on EOF/error.
        deadline None: wait forever."""
        while b"\n" not in self.buf:
            if self.eof:
                raise Unreachable("connection closed by the daemon")
            left = (None if deadline is None
                    else max(0.0, deadline - time.monotonic()))
            try:
                ready, _, _ = _select.select([self.sock], [], [], left)
            except InterruptedError:
                continue
            if not ready:
                return None
            try:
                data = self.sock.recv(65536)
            except BlockingIOError:
                continue
            except OSError as e:
                raise Unreachable("connection lost: %s" % e)
            if not data:
                self.eof = True
            self.buf += data
        line, self.buf = self.buf.split(b"\n", 1)
        try:
            obj = json.loads(line.decode("utf-8", errors="replace"))
        except ValueError:
            raise Unreachable("malformed line from the daemon: %r" % line[:80])
        if not isinstance(obj, dict):
            raise Unreachable("malformed line from the daemon: %r" % line[:80])
        return obj


class Client:
    """One connection to an instance's control socket.

    .hello is the server's hello. request() correlates by id; events that
    arrive meanwhile are kept for events() once subscribed, else dropped."""

    def __init__(self, path, timeout=10.0):
        self.path = path
        self.timeout = timeout
        self.subscribed = False
        self.queue = []
        self._error = None              # Unreachable met by poll()'s drain
        self._id = 0
        try:
            self.sock = _connect(path, timeout)
        except OSError as e:
            if e.errno in (errno.EACCES, errno.EPERM):
                raise Denied("%s: %s" % (path, GROUP_HINT))
            if e.errno in (errno.ECONNREFUSED, errno.ENOENT):
                raise Unreachable("%s: not running (%s)"
                                  % (path, os.strerror(e.errno)))
            raise Unreachable("%s: %s" % (path, e))
        self.sock.setblocking(False)
        self.reader = _LineReader(self.sock)
        try:
            hello = self.reader.read(time.monotonic() + timeout)
        except Unreachable:
            self.close()
            raise
        if hello is None:
            self.close()
            raise Unreachable("%s: no hello within %g s" % (path, timeout))
        if hello.get("event") != "hello":
            self.close()
            raise Unreachable("%s: refused (%s)" % (
                path, hello.get("code", "no hello")))
        self.hello = hello

    def fileno(self):
        return self.sock.fileno()

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False

    def _send(self, line):
        data = (line + "\n").encode("utf-8")
        if len(data) > LINE_MAX:
            raise CtlError("too_long", "request longer than %d bytes" % LINE_MAX)
        self.sock.setblocking(True)
        self.sock.settimeout(self.timeout)
        try:
            self.sock.sendall(data)
        except socket.timeout:
            raise Unreachable("%s: send timed out" % self.path)
        except OSError as e:
            raise Unreachable("%s: connection lost: %s" % (self.path, e))
        finally:
            self.sock.setblocking(False)

    def _keep(self, obj):
        if self.subscribed and "event" in obj:
            self.queue.append(obj)

    def request(self, *words, timeout=None):
        """Result dict of `<verb> <args>`; raises CtlError or Unreachable."""
        for w in words:
            if not w or any(c in w for c in " \r\n"):
                raise BadArgument("invalid argument %r" % w)
        return self.request_line(" ".join(words), timeout)

    def request_line(self, line, timeout=None):
        """As request() for a preformatted line (sms send keeps its spaces)."""
        self._id += 1
        rid = str(self._id)
        self._send("%s %s" % (rid, line))
        deadline = time.monotonic() + (self.timeout if timeout is None
                                       else timeout)
        while True:
            obj = self.reader.read(deadline)
            if obj is None:
                raise Unreachable("%s: no answer within %g s" % (
                    self.path, self.timeout if timeout is None else timeout))
            if "event" in obj:
                self._keep(obj)
                continue
            oid = obj.get("id")
            if oid != rid and not (oid is None and obj.get("ok") is False):
                continue            # not ours (stale id): ignore
            if obj.get("ok"):
                res = obj.get("result")
                return res if isinstance(res, dict) else {}
            err = obj.get("error") or {}
            raise CtlError(err.get("code", "failure"),
                           err.get("message", ""))

    def subscribe(self):
        """The status snapshot (+ seq); events follow, via events()."""
        self.subscribed = True
        try:
            return self.request("subscribe")
        except Exception:
            self.subscribed = False
            raise

    def poll(self, timeout=0.0):
        """Every event available: waits up to `timeout` for the first one,
        then takes all those already received (a burst comes out whole).
        May be []; Unreachable on EOF with nothing left. An error met after
        some events (EOF, malformed line) is raised by the next call."""
        if self._error is not None:
            err, self._error = self._error, None
            raise err
        deadline = time.monotonic() + timeout
        while not self.queue:
            obj = self.reader.read(deadline)
            if obj is None:
                return []
            self._keep(obj)
        while True:
            try:
                obj = self.reader.read(time.monotonic())
            except Unreachable as e:
                self._error = e     # reported by the next call
                break
            if obj is None:
                break
            self._keep(obj)
        out, self.queue = self.queue, []
        if not out and self._error is not None:
            err, self._error = self._error, None
            raise err
        return out

    def pending(self):
        """Something is already buffered (select() would not tell), or an
        error is waiting for the next poll()."""
        return (bool(self.queue) or self.reader.pending() or
                self._error is not None)

    def events(self, timeout=None):
        """Yield events until EOF (returns) or `timeout` seconds elapse
        (None: forever)."""
        deadline = None if timeout is None else time.monotonic() + timeout
        while True:
            while self.queue:
                yield self.queue.pop(0)
            try:
                obj = self.reader.read(deadline)
            except Unreachable:
                return
            if obj is None:
                return
            if "event" in obj:
                self.queue.append(obj)
