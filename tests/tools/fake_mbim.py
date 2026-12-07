"""Fake MBIM modem + in-process tool runner for the tools/ tests.

FakeModem replaces os.open() for /dev/cdc-wdm* with the client end of an
AF_UNIX SOCK_DGRAM socketpair (message boundaries preserved, works on macOS).
A thread plays the modem: it answers OPEN / CLOSE / COMMAND, and can inject
INDICATE messages.  Reusable by any test that runs an MBIM client tool.

    script = {(VOICE_UUID, 6): (0, call_list([]))}
    with FakeModem(script) as modem:
        out, err, rc = run_tool(path, ["list"])
    assert modem.commands == [...]
"""

import contextlib
import io
import os
import re
import runpy
import socket
import struct
import sys
import threading
import time

VOICE_UUID = bytes.fromhex("4c0a7e3d5b614f0e9d2a6b8f13c5e9a1")
BASIC_CONNECT_UUID = bytes.fromhex("a289cc33bcbb8b4fb6b0133ec2aae6df")

OPEN, CLOSE, COMMAND = 1, 2, 3
OPEN_DONE, CLOSE_DONE, COMMAND_DONE, INDICATE = (
    0x80000001, 0x80000002, 0x80000003, 0x80000007)


def call_list(calls):
    """CALL_LIST info buffer from (id, state, mt, cause, number) tuples."""
    recs = []
    for cid, state, mt, cause, number in calls:
        num = number.encode("utf-16-le")
        rec = struct.pack("<IIIIII", cid, state, 1 if mt else 0, cause,
                          24 if num else 0, len(num)) + num
        recs.append(rec + b"\0" * ((-len(rec)) % 4))
    off = 4 + 8 * len(recs)
    head = struct.pack("<I", len(recs))
    body = b""
    for rec in recs:
        head += struct.pack("<II", off + len(body), len(rec))
        body += rec
    return head + body


def norm_time(text):
    """Replace %H:%M:%S timestamps by HH:MM:SS."""
    return re.sub(r"\b\d\d:\d\d:\d\d\b", "HH:MM:SS", text)


class FakeModem:
    """script: {(service_uuid_bytes, cid): (status, info) | [(status, info),..]}

    A list is consumed one entry per command (the last one repeats).
    after: {(service_uuid, cid): [(service_uuid, cid, info_buffer), ...]}
    indications sent right after that command's COMMAND_DONE.
    Unscripted commands get status 2 (FAILURE) and are recorded anyway.
    """

    def __init__(self, script, after=None):
        self.script = dict(script)
        self.after = dict(after or {})
        self.commands = []          # (service_uuid, cid, set_, payload)
        self._counts = {}
        self._real_open = os.open
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._srv = self._thread = None
        self._cli_fd = None

    def __enter__(self):
        srv, cli = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
        srv.settimeout(0.05)
        self._srv = srv
        self._cli_fd = cli.detach()
        self._opened = False
        modem = self

        def fake_open(path, *a, **kw):
            if isinstance(path, str) and path.startswith("/dev/cdc-wdm"):
                modem._opened = True
                return modem._cli_fd
            return modem._real_open(path, *a, **kw)

        self._fake_open = fake_open
        os.open = fake_open
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *exc):
        os.open = self._real_open
        self._stop.set()
        self._thread.join()
        self._srv.close()
        if not self._opened:
            os.close(self._cli_fd)
        return False

    def inject(self, service, cid, info):
        """Send an INDICATE to the client now."""
        self._send(self._indicate(service, cid, info))

    @staticmethod
    def _indicate(service, cid, info):
        return (struct.pack("<IIIII", INDICATE, 44 + len(info), 0, 1, 0)
                + service + struct.pack("<II", cid, len(info)) + info)

    def _send(self, msg):
        with self._lock:
            self._srv.send(msg)

    def _next_response(self, key):
        resp = self.script.get(key, (2, b""))
        if isinstance(resp, list):
            n = self._counts.get(key, 0)
            self._counts[key] = n + 1
            resp = resp[min(n, len(resp) - 1)]
        return resp

    def _serve(self):
        while not self._stop.is_set():
            try:
                m = self._srv.recv(65536)
            except socket.timeout:
                continue
            except OSError:
                return
            if len(m) < 12:
                continue
            mtype, _, tid = struct.unpack_from("<III", m, 0)
            if mtype == OPEN:
                self._send(struct.pack("<IIII", OPEN_DONE, 16, tid, 0))
            elif mtype == CLOSE:
                self._send(struct.pack("<IIII", CLOSE_DONE, 16, tid, 0))
            elif mtype == COMMAND:
                service = m[20:36]
                cid, set_, plen = struct.unpack_from("<III", m, 36)
                self.commands.append((service, cid, bool(set_),
                                      m[48:48 + plen]))
                status, info = self._next_response((service, cid))
                self._send(struct.pack("<IIIII", COMMAND_DONE, 48 + len(info),
                                       tid, 1, 0)
                           + service + struct.pack("<III", cid, status,
                                                   len(info)) + info)
                for svc, icid, ibuf in self.after.get((service, cid), []):
                    self._send(self._indicate(svc, icid, ibuf))


def run_tool(path, argv, stdin=None):
    """Run the script at `path` in this process; return (stdout, stderr, rc).

    stdin: text fed through a pipe (a real, non-tty fd so select() works);
    None means an empty pipe.  Works for any tool path (scripts or shims that
    import a package: sys.path[0] is the script's directory, as for a real run).
    """
    r, w = os.pipe()
    with os.fdopen(w, "w") as wf:
        wf.write(stdin or "")
    out, err = io.StringIO(), io.StringIO()
    old = (sys.argv, sys.stdin, sys.path[:])
    rc = 0
    sys.argv = [path] + list(argv)
    sys.stdin = os.fdopen(r, "r")
    sys.path.insert(0, os.path.dirname(os.path.abspath(path)))
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                runpy.run_path(path, run_name="__main__")
            except SystemExit as e:
                if e.code is None:
                    rc = 0
                elif isinstance(e.code, int):
                    rc = e.code
                else:
                    err.write("%s\n" % e.code)
                    rc = 1
    finally:
        sys.stdin.close()
        sys.argv, sys.stdin, sys.path[:] = old
    return out.getvalue(), err.getvalue(), rc
