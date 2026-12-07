"""Fake VirtualLTE control socket for the tools/ tests.

FakeServer(runtime, name, responses) serves <runtime>/<name>/control.sock
(AF_UNIX SOCK_STREAM, one JSON object per line, protocol v1): a hello on
connect, then one answer per request `<id> <command>`, looked up by the
command text (without the id):

    responses = {"status": {...},                 # ok, this result
                 "radio on": Err("busy", "busy"),  # error reply
                 "voice list": Seq([{...}, {...}]),# one per call, last repeats
                 "status": SILENT,                 # never answered
                 "status": DROP}                   # connection closed
    before/after = {"status": [line, ...]}        # sent around the answer;
                   a line is a dict (JSON), a str (raw) or DROP

Unscripted `subscribe` answers {"instance": name, "seq": 0}; any other
unscripted command gets `unknown_command`. .requests records the commands
in arrival order; push(obj) sends to every subscribed connection.
"""
import json
import os
import shutil
import socket
import tempfile
import threading
import time

SILENT = object()
DROP = object()


class Err:
    def __init__(self, code, message=""):
        self.code = code
        self.message = message or code


class Seq(list):
    pass


class Chunked:
    """An ok reply written in `size`-byte pieces, `delay` s apart."""

    def __init__(self, result, size=4096, delay=0.005):
        self.result = result
        self.size = size
        self.delay = delay


def short_tmpdir():
    """A temp dir short enough for sun_path (104 bytes on macOS)."""
    base = "/tmp" if os.path.isdir("/tmp") else None
    return os.path.realpath(tempfile.mkdtemp(prefix="vlte", dir=base))


def rmtree(path):
    for root, dirs, files in os.walk(path):
        for name in dirs + files:
            try:
                os.chmod(os.path.join(root, name), 0o700)
            except OSError:
                pass
    shutil.rmtree(path, ignore_errors=True)


class FakeServer:
    def __init__(self, runtime, name, responses=None, hello=None,
                 before=None, after=None):
        self.name = name
        self.dir = os.path.join(runtime, name)
        self.path = os.path.join(self.dir, "control.sock")
        self.responses = dict(responses or {})
        self.before = dict(before or {})
        self.after = dict(after or {})
        self.hello = {"event": "hello", "proto": 1, "instance": name,
                      "pid": os.getpid(), "version": "test",
                      "config": "/etc/virtuallte/%s.conf" % name}
        self.hello.update(hello or {})
        self.requests = []
        self.conns = []
        self._counts = {}
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._srv = None
        self._threads = []

    def __enter__(self):
        return self.start()

    def __exit__(self, *exc):
        self.stop()
        return False

    def start(self):
        os.makedirs(self.dir, exist_ok=True)
        if os.path.lexists(self.path):
            os.unlink(self.path)
        self._srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._srv.bind(self.path)
        self._srv.listen(16)
        self._srv.settimeout(0.05)
        self._spawn(self._accept)
        return self

    def stop(self, unlink=True):
        """unlink=False leaves the socket file: a stale instance."""
        self._stop.set()
        for t in self._threads:
            t.join()
        self._srv.close()
        with self._lock:
            for c in self.conns:
                c[0].close()
        if unlink and os.path.lexists(self.path):
            os.unlink(self.path)

    def _spawn(self, fn, *args):
        t = threading.Thread(target=fn, args=args, daemon=True)
        self._threads.append(t)
        t.start()

    def _accept(self):
        while not self._stop.is_set():
            try:
                conn, _ = self._srv.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            conn.settimeout(0.05)
            entry = [conn, False]       # socket, subscribed
            with self._lock:
                self.conns.append(entry)
            self._spawn(self._serve, entry)

    def _send(self, entry, obj):
        if obj is DROP:
            try:
                entry[0].shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            return False
        line = obj if isinstance(obj, str) else json.dumps(obj)
        try:
            entry[0].sendall(line.encode() + b"\n")
        except OSError:
            return False
        return True

    def push(self, *objs):
        """Events to every subscribed connection, all in one send(); a str
        is sent as is (a raw line)."""
        raw = "\n".join(o if isinstance(o, str) else json.dumps(o)
                        for o in objs)
        with self._lock:
            subs = [c for c in self.conns if c[1]]
        for c in subs:
            self._send(c, raw)

    def drop(self):
        with self._lock:
            conns = list(self.conns)
        for c in conns:
            self._send(c, DROP)

    def _serve(self, entry):
        conn = entry[0]
        self._send(entry, self.hello)
        buf = b""
        while not self._stop.is_set():
            try:
                data = conn.recv(4096)
            except socket.timeout:
                continue
            except OSError:
                return
            if not data:
                return
            buf += data
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                rid, _, cmd = line.decode().partition(" ")
                if not self._answer(entry, rid, cmd):
                    return

    def _response(self, cmd):
        if cmd not in self.responses:
            if cmd == "subscribe":
                return {"instance": self.name, "seq": 0}
            return Err("unknown_command", "unknown command: %s" % cmd)
        resp = self.responses[cmd]
        if isinstance(resp, Seq):
            n = self._counts.get(cmd, 0)
            self._counts[cmd] = n + 1
            resp = resp[min(n, len(resp) - 1)]
        return resp

    def _answer(self, entry, rid, cmd):
        with self._lock:
            self.requests.append(cmd)
        if cmd == "subscribe":
            entry[1] = True
        resp = self._response(cmd)
        for line in self.before.get(cmd, []):
            if not self._send(entry, line):
                return False
        if resp is DROP:
            return self._send(entry, DROP)
        if isinstance(resp, Err):
            self._send(entry, {"id": rid, "ok": False, "error": {
                "code": resp.code, "message": resp.message}})
        elif isinstance(resp, Chunked):
            data = (json.dumps({"id": rid, "ok": True, "result": resp.result})
                    + "\n").encode()
            for off in range(0, len(data), resp.size):
                try:
                    entry[0].sendall(data[off:off + resp.size])
                except OSError:
                    return False
                time.sleep(resp.delay)
        elif resp is not SILENT:
            self._send(entry, {"id": rid, "ok": True, "result": resp})
        for line in self.after.get(cmd, []):
            if not self._send(entry, line):
                return False
        return True
