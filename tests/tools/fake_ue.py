"""A minimal UE for tests/tools/test_fake_core_cmds.py: RLS over UDP to
fake_core, RRC setup, 5G-AKA (Milenage, TS 35.206; RES*, TS 33.501 A.4)
and plain uplink NAS. It never checks a downlink MAC: it reads what the
network sends and keeps no security context.

Credentials and PLMN are the bench's (tools/bench/fake_core.c)."""

import hashlib
import hmac
import socket
import struct
import time

K = bytes.fromhex("00112233445566778899aabbccddeeff")
OPC = bytes.fromhex("63bfa50ee6523365ff14c1f45f88737d")
SNN = b"5G:mnc001.mcc208.3gppnetwork.org"
STI = 0x0102030405060708

CH_DL_CCCH, CH_DL_DCCH, CH_UL_CCCH, CH_UL_DCCH = 2, 3, 5, 7
RLS_HEARTBEAT, RLS_PDU = 4, 6


def _rotl8(x, n):
    return ((x << n) | (x >> (8 - n))) & 0xff


def _sbox():
    # The AES S-box from its definition: multiplicative inverse in
    # GF(2^8), then the affine transform (FIPS 197 §5.1.1).
    box = [0] * 256
    p = q = 1
    while True:
        p ^= ((p << 1) & 0xff) ^ (0x1b if p & 0x80 else 0)
        q ^= q << 1
        q ^= q << 2
        q ^= q << 4
        q &= 0xff
        if q & 0x80:
            q ^= 0x09
        x = q ^ _rotl8(q, 1) ^ _rotl8(q, 2) ^ _rotl8(q, 3) ^ _rotl8(q, 4)
        box[p] = x ^ 0x63
        if p == 1:
            break
    box[0] = 0x63
    return box


SBOX = _sbox()


def _xt(a):
    return ((a << 1) ^ 0x1b) & 0xff if a & 0x80 else a << 1


def aes128_encrypt(key, block):
    w = [list(key[i:i + 4]) for i in range(0, 16, 4)]
    rcon = 1
    for i in range(4, 44):
        t = list(w[i - 1])
        if i % 4 == 0:
            t = [SBOX[b] for b in t[1:] + t[:1]]
            t[0] ^= rcon
            rcon = _xt(rcon)
        w.append([a ^ b for a, b in zip(w[i - 4], t)])

    def rk(r):
        return sum(w[4 * r:4 * r + 4], [])

    s = [b ^ k for b, k in zip(block, rk(0))]
    for rnd in range(1, 11):
        s = [SBOX[b] for b in s]
        s = [s[(i + 4 * (i % 4)) % 16] for i in range(16)]      # ShiftRows
        if rnd != 10:                                           # MixColumns
            out = []
            for c in range(4):
                a = s[4 * c:4 * c + 4]
                for r in range(4):
                    out.append(_xt(a[r]) ^ _xt(a[(r + 1) % 4]) ^
                               a[(r + 1) % 4] ^ a[(r + 2) % 4] ^
                               a[(r + 3) % 4])
            s = out
        s = [b ^ k for b, k in zip(s, rk(rnd))]
    return bytes(s)


def _xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def milenage_f2345(k, opc, rand):
    """(RES, CK, IK, AK) of TS 35.206 with r2..r4 = 0, 32, 64 and
    c2..c4 = 1, 2, 4."""
    temp = aes128_encrypt(k, _xor(rand, opc))
    base = _xor(temp, opc)

    def out(r, c):
        rot = base[r // 8:] + base[:r // 8]
        rot = rot[:15] + bytes([rot[15] ^ c])
        return _xor(aes128_encrypt(k, rot), opc)

    o2, o3, o4 = out(0, 1), out(32, 2), out(64, 4)
    return o2[8:], o3, o4, o2[:6]


def res_star(ck, ik, rand, res):
    s = (b"\x6b" + SNN + struct.pack(">H", len(SNN)) + rand +
         struct.pack(">H", 16) + res + struct.pack(">H", 8))
    return hmac.new(ck + ik, s, hashlib.sha256).digest()[16:]


def _ul_rrc(nas):
    """UL information transfer (the layout fake_core reads): 5 bits 7, 1
    bit 0, 3 bits 4, 8 bits length, then the NAS bytes."""
    head = 7 << 12 | 0 << 11 | 4 << 8 | len(nas)
    v = head << (8 * len(nas)) | int.from_bytes(nas, "big")
    nbits = 17 + 8 * len(nas)
    pad = -nbits % 8
    return (v << pad).to_bytes((nbits + pad) // 8, "big")


def dl_rrc_nas(rrc):
    """The NAS PDU of a DL information transfer: 1+4+2+1+3 bits, an 8-bit
    length, then the bytes."""
    v = int.from_bytes(rrc, "big")
    nbits = 8 * len(rrc)
    n = (v >> (nbits - 19)) & 0xff
    body = (v >> (nbits - 19 - 8 * n)) & ((1 << (8 * n)) - 1)
    return body.to_bytes(n, "big")


def plain_nas(nas):
    """The plain message of a (possibly integrity protected) NAS PDU."""
    return nas[7:] if nas[1] != 0 else nas


class Ue:
    def __init__(self, port):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.addr = ("127.0.0.1", port)
        self.pdu_id = 0

    def close(self):
        self.sock.close()

    def _hdr(self, typ):
        return bytes([3, 3, 4, 0, typ]) + struct.pack(">Q", STI)

    def heartbeat(self):
        self.sock.sendto(self._hdr(RLS_HEARTBEAT) + bytes(12), self.addr)

    def send_pdu(self, channel, pdu):
        self.pdu_id += 1
        self.sock.sendto(self._hdr(RLS_PDU) + struct.pack(
            ">BIII", 1, self.pdu_id, channel, len(pdu)) + pdu, self.addr)

    def send_nas(self, nas, channel=CH_UL_DCCH):
        self.send_pdu(channel, _ul_rrc(nas))

    def _next_pdu(self, timeout):
        """(channel, pdu) of the next DL PDU transmission, or None."""
        end = time.monotonic() + timeout
        while True:
            left = end - time.monotonic()
            if left <= 0:
                return None
            self.sock.settimeout(left)
            try:
                data, _ = self.sock.recvfrom(16384)
            except socket.timeout:
                return None
            if len(data) >= 26 and data[4] == RLS_PDU:
                _, _, channel, n = struct.unpack(">BIII", data[13:26])
                return channel, data[26:26 + n]

    def recv_nas(self, timeout=2.0):
        """The next DL NAS PDU, or None on timeout."""
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            got = self._next_pdu(max(end - time.monotonic(), 0.001))
            if got and got[0] == CH_DL_DCCH:
                return dl_rrc_nas(got[1])
        return None

    def recv_ccch(self, timeout=2.0):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            got = self._next_pdu(max(end - time.monotonic(), 0.001))
            if got and got[0] == CH_DL_CCCH:
                return got[1]
        return None

    def rrc_setup(self, first_nas):
        """RRC setup request, then the setup complete carrying first_nas."""
        self.send_pdu(CH_UL_CCCH, b"\x00")
        assert self.recv_ccch() is not None, "no RRC Setup"
        self.send_nas(first_nas)

    # Registration Request, 5GS mobile identity of type 1 (SUCI).
    REG_REQUEST_SUCI = bytes([0x7e, 0, 0x41, 0x79, 0, 2, 0x01, 0])
    # The same with a 5G-GUTI (type 2).
    REG_REQUEST_GUTI = bytes([0x7e, 0, 0x41, 0x79, 0, 2, 0xf2, 0])

    def register(self):
        """Registration Request, AKA and SMC; returns the Registration
        Accept's plain NAS."""
        self.rrc_setup(self.REG_REQUEST_SUCI)
        self.authenticate()
        accept = plain_nas(self.recv_nas())
        assert accept[2] == 0x42, "expected Registration Accept"
        return accept

    def authenticate(self):
        """Answer an Authentication Request and the Security Mode Command."""
        auth = plain_nas(self.recv_nas())
        assert auth[2] == 0x56, "expected Authentication Request"
        rand = auth[8:24]
        res, ck, ik, _ = milenage_f2345(K, OPC, rand)
        self.send_nas(bytes([0x7e, 0, 0x57, 0x2d, 0x10]) +
                      res_star(ck, ik, rand, res))
        smc = plain_nas(self.recv_nas())
        assert smc[2] == 0x5d, "expected Security Mode Command"
        self.send_nas(bytes([0x7e, 0, 0x5e]))

    def establish(self, psi, pti, dnn=b"internet"):
        """UL NAS Transport carrying a PDU Session Establishment Request."""
        sm = bytes([0x2e, psi, pti, 0xc1])
        self.send_nas(bytes([0x7e, 0, 0x67, 1]) + struct.pack(">H", len(sm)) +
                      sm + bytes([0x12, psi, 0x25, len(dnn) + 1, len(dnn)]) +
                      dnn)

    def sm_message(self, timeout=2.0):
        """(5GSM message, PSI IE) of the next DL NAS Transport."""
        nas = self.recv_nas(timeout)
        assert nas is not None, "no DL NAS"
        nas = plain_nas(nas)
        assert nas[2] == 0x68, "not a DL NAS Transport: %s" % nas.hex()
        n = struct.unpack(">H", nas[4:6])[0]
        sm = nas[6:6 + n]
        psi = nas[7 + n] if len(nas) > 7 + n and nas[6 + n] == 0x12 else None
        return sm, psi
