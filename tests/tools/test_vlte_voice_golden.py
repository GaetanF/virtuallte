"""Golden output of tools/vlte-voice (frozen from the legacy script).

Expected texts are literal on purpose: a refactor of the tool must reproduce
them byte for byte.
"""

import os
import struct
import unittest

from fake_mbim import (BASIC_CONNECT_UUID, FakeModem, VOICE_UUID, call_list,
                       norm_time, run_tool)

TOOL = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                    "..", "..", "tools", "vlte-voice")
V = VOICE_UUID
NUM = "+33611223344"
EMPTY = (0, b"")


def run(script, argv, stdin=None, after=None):
    with FakeModem(script, after) as modem:
        out, err, rc = run_tool(TOOL, argv, stdin)
    return norm_time(out), norm_time(err), rc, modem.commands


class VoiceGolden(unittest.TestCase):
    def test_caps(self):
        out, err, rc, cmds = run({(V, 1): (0, struct.pack("<II", 1, 3))},
                                 ["caps"])
        self.assertEqual(out, "voice contract v1, audio formats 0x3 pcm8k pcm16k\n")
        self.assertEqual((err, rc), ("", 0))
        self.assertEqual(cmds, [(V, 1, False, b"")])

    def test_list_no_call(self):
        out, err, rc, _ = run({(V, 6): (0, call_list([]))}, ["list"])
        self.assertEqual((out, err, rc), ("no calls\n", "", 0))

    def test_list_two_calls(self):
        calls = call_list([(2, 0, False, 0, NUM), (3, 4, True, 0, "")])
        out, err, rc, _ = run({(V, 6): (0, calls)}, ["list"])
        self.assertEqual(out, "call 2 MO active +33611223344\n"
                              "call 3 MT incoming (unknown)\n")
        self.assertEqual((err, rc), ("", 0))

    def test_dial(self):
        script = {(V, 2): (0, call_list([(1, 2, False, 0, NUM)]))}
        out, err, rc, cmds = run(script, ["dial", NUM])
        self.assertEqual(out, "call 1 MO dialing +33611223344\n")
        self.assertEqual((err, rc), ("", 0))
        self.assertEqual(cmds, [(V, 2, True, struct.pack("<II", 8, 24)
                                 + NUM.encode("utf-16-le"))])

    def test_answer_picks_incoming(self):
        script = {(V, 6): (0, call_list([(2, 0, False, 0, NUM),
                                         (3, 4, True, 0, "")])),
                  (V, 3): EMPTY}
        out, err, rc, cmds = run(script, ["answer"])
        self.assertEqual(out, "answer call 3: accepted\n")
        self.assertEqual((err, rc), ("", 0))
        self.assertEqual(cmds, [(V, 6, False, b""),
                                (V, 3, True, struct.pack("<I", 3))])

    def test_hangup_explicit(self):
        out, err, rc, cmds = run({(V, 4): EMPTY}, ["hangup", "3"])
        self.assertEqual(out, "hangup call 3: accepted\n")
        self.assertEqual((err, rc), ("", 0))
        self.assertEqual(cmds, [(V, 4, True, struct.pack("<I", 3))])

    def test_dtmf(self):
        out, err, rc, cmds = run({(V, 5): EMPTY},
                                 ["dtmf", "1", "12", "--ms", "10"])
        self.assertEqual(out, "sent 12\n")
        self.assertEqual((err, rc), ("", 0))
        self.assertEqual(cmds, [(V, 5, True, struct.pack("<III", 1, 0x31, 10)),
                                (V, 5, True, struct.pack("<III", 1, 0x32, 10))])

    def test_mute_on_is_silent(self):
        out, err, rc, cmds = run({(V, 7): EMPTY}, ["mute", "on"])
        self.assertEqual((out, err, rc), ("", "", 0))
        self.assertEqual(cmds, [(V, 7, True, struct.pack("<I", 1))])

    def test_radio_off_is_silent(self):
        out, err, rc, cmds = run({(BASIC_CONNECT_UUID, 3): EMPTY},
                                 ["radio", "off"])
        self.assertEqual((out, err, rc), ("", "", 0))
        self.assertEqual(cmds, [(BASIC_CONNECT_UUID, 3, True,
                                 struct.pack("<I", 0))])

    def test_status_error(self):
        out, err, rc, _ = run({(V, 6): (7, b"")}, ["list"])
        self.assertEqual((out, err, rc),
                         ("", "error: CALL_LIST: NOT_REGISTERED\n", 1))

    def test_shell_script_with_injected_indication(self):
        script = {(V, 6): (0, call_list([])),
                  (V, 2): (0, call_list([(1, 2, False, 0, NUM)]))}
        after = {(V, 2): [(V, 6, call_list([(1, 0, False, 0, NUM)]))]}
        out, err, rc, cmds = run(
            script, ["shell"],
            stdin="list\ndial +33611223344\nwait active 1 2\nquit\n",
            after=after)
        self.assertEqual(out, "no calls\n"
                              "no calls\n"
                              "call 1 MO dialing +33611223344\n"
                              "HH:MM:SS call 1 MO active +33611223344\n"
                              "call 1 active\n")
        self.assertEqual((err, rc), ("", 0))
        self.assertEqual([(c[1], c[2]) for c in cmds],
                         [(6, False), (6, False), (2, True)])


if __name__ == "__main__":
    unittest.main()
