"""Golden output of tools/vlte-audio (frozen from the legacy script).

Needs AF_UNIX SOCK_SEQPACKET (absent on macOS): probed at runtime, SKIP if so.
"""

import errno
import os
import shutil
import socket
import struct
import tempfile
import threading
import unittest
import wave

from fake_mbim import run_tool

TOOL = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                    "..", "..", "tools", "vlte-audio")
HDR = struct.Struct("<IIII")
START, STOP, AUDIO = 1, 2, 3
FRAMES = 50
FRAME_BYTES = 160 * 2


def probe_seqpacket():
    """Return None if SOCK_SEQPACKET works, else the reason."""
    try:
        socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET).close()
    except OSError as e:
        return "AF_UNIX SOCK_SEQPACKET unavailable: %s (%s)" % (
            errno.errorcode.get(e.errno, e.errno), e.strerror)
    return None


class AudioGolden(unittest.TestCase):
    def test_start_audio_stop_and_record(self):
        reason = probe_seqpacket()
        if reason:
            self.skipTest(reason)
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        path, wav = os.path.join(d, "audio.sock"), os.path.join(d, "rec.wav")
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        self.addCleanup(srv.close)
        srv.bind(path)
        srv.listen(1)
        srv.settimeout(10)

        def serve():
            conn, _ = srv.accept()
            with conn:
                conn.send(HDR.pack(START, 7, 0, 1))
                for i in range(FRAMES):
                    pcm = struct.pack("<160h", *([i + 1] * 160))
                    conn.send(HDR.pack(AUDIO, 7, i, 1) + pcm)
                conn.send(HDR.pack(STOP, 7, 0, 0))
                # Drain the tool's uplink so close() does not reset it.
                conn.settimeout(0.3)
                try:
                    while conn.recv(4096):
                        pass
                except (socket.timeout, OSError):
                    pass

        t = threading.Thread(target=serve)
        t.start()
        try:
            out, err, rc = run_tool(TOOL, ["-s", path, "--record", wav])
        finally:
            t.join()
        self.assertEqual(out, "connected to %s\n"
                              "START call 7 format 1\n"
                              "STOP call 7\n"
                              "server closed the socket\n" % path)
        self.assertEqual((err, rc), ("", 0))
        with wave.open(wav, "rb") as w:
            self.assertEqual((w.getframerate(), w.getnchannels(),
                              w.getsampwidth()), (8000, 1, 2))
            self.assertEqual(w.getnframes(), FRAMES * 160)
            data = w.readframes(w.getnframes())
        self.assertEqual(len(data), FRAMES * FRAME_BYTES)
        for i in range(FRAMES):
            self.assertEqual(data[i * FRAME_BYTES:(i + 1) * FRAME_BYTES],
                             struct.pack("<160h", *([i + 1] * 160)))


if __name__ == "__main__":
    unittest.main()
