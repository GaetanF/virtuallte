"""MBIM transport and VirtualLTE voice-service helpers shared by the vlte tools."""

import os
import select
import struct
import time

VOICE_UUID = bytes.fromhex("4c0a7e3d5b614f0e9d2a6b8f13c5e9a1")
BASIC_CONNECT_UUID = bytes.fromhex("a289cc33bcbb8b4fb6b0133ec2aae6df")
CID_RADIO_STATE = 3
CID = {"caps": 1, "dial": 2, "answer": 3, "hangup": 4, "dtmf": 5,
       "list": 6, "mute": 7}
STATES = ["active", "held", "dialing", "alerting", "incoming", "waiting",
          "released"]
STATUS = {0: "SUCCESS", 1: "BUSY", 2: "FAILURE", 7: "NOT_REGISTERED",
          9: "NO_DEVICE_SUPPORT", 21: "INVALID_PARAMETERS"}

OPEN, CLOSE, COMMAND = 1, 2, 3
OPEN_DONE, CLOSE_DONE, COMMAND_DONE, INDICATE = (
    0x80000001, 0x80000002, 0x80000003, 0x80000007)


class MbimError(Exception):
    pass


class Mbim:
    def __init__(self, path):
        self.fd = os.open(path, os.O_RDWR)
        self.tid = 0
        self.pending_ind = []
        st = self._transact(struct.pack("<IIII", OPEN, 16, self._next(), 4096),
                            OPEN_DONE)
        status = struct.unpack_from("<I", st, 12)[0]
        if status:
            raise MbimError("MBIM OPEN failed: status %d" % status)

    def _next(self):
        self.tid += 1
        return self.tid

    def _read(self, timeout):
        r, _, _ = select.select([self.fd], [], [], timeout)
        if not r:
            return None
        return os.read(self.fd, 4096)

    def _transact(self, msg, done_type, timeout=10.0):
        tid = struct.unpack_from("<I", msg, 8)[0]
        os.write(self.fd, msg)
        end = time.monotonic() + timeout
        while True:
            left = end - time.monotonic()
            if left <= 0:
                raise MbimError("no answer within %.0f s" % timeout)
            m = self._read(left)
            if not m or len(m) < 12:
                continue
            mtype, _, mtid = struct.unpack_from("<III", m, 0)
            if mtype == INDICATE:
                self.pending_ind.append(m)
            elif mtype == done_type and mtid == tid:
                return m

    def command(self, cid, set_, payload=b"", service=VOICE_UUID):
        hdr = struct.pack("<IIIII", COMMAND, 48 + len(payload), self._next(),
                          1, 0)
        msg = hdr + service + struct.pack("<III", cid, 1 if set_ else 0,
                                          len(payload)) + payload
        m = self._transact(msg, COMMAND_DONE)
        status, ib_len = struct.unpack_from("<II", m, 40)
        return status, m[48:48 + ib_len]

    def indication(self, timeout):
        """Next voice indication buffer (CALL_LIST), or None on timeout."""
        end = time.monotonic() + timeout
        while True:
            while self.pending_ind:
                m = self.pending_ind.pop(0)
                if m[20:36] == VOICE_UUID:
                    cid, ib_len = struct.unpack_from("<II", m, 36)
                    if cid == CID["list"]:
                        return m[44:44 + ib_len]
            left = end - time.monotonic()
            if left <= 0:
                return None
            m = self._read(left)
            if m and len(m) >= 12 and struct.unpack_from("<I", m, 0)[0] == INDICATE:
                self.pending_ind.append(m)

    def poll_indications(self, timeout):
        """Voice CALL_LIST buffers that arrive within timeout (may be [])."""
        out = []
        end = time.monotonic() + timeout
        while True:
            buf = self.indication(0)
            if buf is not None:
                out.append(buf)
                continue
            left = end - time.monotonic()
            if left <= 0 or out:
                return out
            m = self._read(left)
            if m and len(m) >= 12 and struct.unpack_from("<I", m, 0)[0] == INDICATE:
                self.pending_ind.append(m)

    def close(self):
        try:
            self._transact(struct.pack("<III", CLOSE, 12, self._next()),
                           CLOSE_DONE, timeout=2.0)
        except MbimError:
            pass
        os.close(self.fd)


def mbim_string(text):
    data = text.encode("utf-16-le")
    pad = (-len(data)) % 4
    return struct.pack("<II", 8, len(data)) + data + b"\0" * pad


def decode_call_list(buf):
    count = struct.unpack_from("<I", buf, 0)[0]
    calls = []
    for i in range(count):
        off, size = struct.unpack_from("<II", buf, 4 + 8 * i)
        rec = buf[off:off + size]
        cid, state, direction, cause, noff, nlen = struct.unpack_from(
            "<IIIIII", rec, 0)
        number = rec[noff:noff + nlen].decode("utf-16-le") if nlen else ""
        calls.append({"id": cid, "state": state, "mt": direction == 1,
                      "cause": cause, "number": number})
    return calls


def show(calls, prefix=""):
    if not calls:
        print(prefix + "no calls")
    for c in calls:
        print("%scall %d %s %s %s%s" % (
            prefix, c["id"], "MT" if c["mt"] else "MO",
            STATES[c["state"]] if c["state"] < len(STATES) else c["state"],
            c["number"] or "(unknown)",
            (" cause=%d" % c["cause"] +
             (" reason=%s" % c["reason"] if c.get("reason") else ""))
            if c["state"] == 6 else ""))


def check(status, what):
    if status:
        raise MbimError("%s: %s" % (what, STATUS.get(status, status)))


def call_list(dev):
    st, ib = dev.command(CID["list"], False)
    check(st, "CALL_LIST")
    return decode_call_list(ib)


def pick(dev, want_states):
    for c in call_list(dev):
        if c["state"] in want_states:
            return c["id"]
    raise MbimError("no call in state %s" %
                    "/".join(STATES[s] for s in want_states))


def set_radio(dev, on):
    st, _ = dev.command(CID_RADIO_STATE, True, struct.pack("<I", 1 if on else 0),
                        service=BASIC_CONNECT_UUID)
    check(st, "RADIO_STATE")


def auto_answer_incoming(dev, calls):
    for c in calls:
        if c["state"] == 4:
            st, _ = dev.command(CID["answer"], True, struct.pack("<I", c["id"]))
            print("  auto-answer call %d: %s" % (c["id"], STATUS.get(st, st)))

