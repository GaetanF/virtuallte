"""A minimal UE for tests/tools/test_fake_core_cmds.py: RLS over UDP to
fake_core, RRC setup, 5G-AKA (Milenage, TS 35.206; RES*, TS 33.501 A.4).
It keeps the integrity key of its current 5G NAS security context (TS
33.501 A.2, A.6-A.8; NIA2, D.3): it checks the MAC of a protected
Authentication Request and of the Security Mode Command, and protects its
answers to a challenge once secure exchange is established. Other uplink
NAS is plain, other downlink MACs are not checked.

Credentials and PLMN are the bench's (tools/bench/fake_core.c)."""

import hashlib
import hmac
import socket
import struct
import subprocess
import time

K = bytes.fromhex("00112233445566778899aabbccddeeff")
OPC = bytes.fromhex("63bfa50ee6523365ff14c1f45f88737d")
SNN = b"5G:mnc001.mcc208.3gppnetwork.org"
STI = 0x0102030405060708

CH_DL_CCCH, CH_DL_DCCH, CH_UL_CCCH, CH_UL_DCCH = 2, 3, 5, 7
RLS_HEARTBEAT, RLS_PDU = 4, 6


def aes128_ecb(key, data):
    """AES-128-ECB (no padding) of whole blocks by the system openssl CLI:
    the block cipher is not reimplemented here. The key is test data."""
    assert len(key) == 16 and len(data) % 16 == 0
    try:
        r = subprocess.run(
            ["openssl", "enc", "-aes-128-ecb", "-nopad", "-nosalt",
             "-K", key.hex()], input=data, capture_output=True, timeout=20)
    except FileNotFoundError:
        raise RuntimeError("the tests need the `openssl` command line tool "
                           "in PATH (AES for Milenage)") from None
    if r.returncode != 0 or len(r.stdout) != len(data):
        raise RuntimeError("openssl enc failed (exit %d)" % r.returncode)
    return r.stdout


def aes128_encrypt(key, block):
    return aes128_ecb(key, block)


def aes128_cbc_last(key, data):
    """The last block of AES-128-CBC (IV 0, no padding) of whole blocks."""
    assert len(key) == 16 and len(data) % 16 == 0 and data
    r = subprocess.run(
        ["openssl", "enc", "-aes-128-cbc", "-nopad", "-nosalt",
         "-K", key.hex(), "-iv", "00" * 16], input=data, capture_output=True,
        timeout=20)
    if r.returncode != 0 or len(r.stdout) != len(data):
        raise RuntimeError("openssl enc failed (exit %d)" % r.returncode)
    return r.stdout[-16:]


def aes_cmac(key, msg):
    """AES-CMAC (RFC 4493)."""
    def dbl(b):
        v = int.from_bytes(b, "big") << 1
        if v >> 128:
            v ^= 0x87
        return (v & ((1 << 128) - 1)).to_bytes(16, "big")
    k1 = dbl(aes128_encrypt(key, bytes(16)))
    k2 = dbl(k1)
    if msg and len(msg) % 16 == 0:
        last = _xor(msg[-16:], k1)
        body = msg[:-16]
    else:
        n = len(msg) - len(msg) % 16
        tail = msg[n:] + b"\x80"
        last = _xor(tail + bytes(16 - len(tail)), k2)
        body = msg[:n]
    return aes128_cbc_last(key, body + last)


def nia2(key, count, direction, msg):
    """128-NIA2 MAC-I (TS 33.501 D.3, TS 33.401 B.2.3): bearer 1, as the
    daemon and fake_core use."""
    head = struct.pack(">I", count) + bytes([1 << 3 | direction << 2, 0, 0, 0])
    return aes_cmac(key, head + msg)[:4]


def kdf(key, fc, *params):
    """The 3GPP KDF (TS 33.220 B.2): HMAC-SHA-256(key, FC || P || L ...)."""
    s = bytes([fc])
    for p in params:
        s += p + struct.pack(">H", len(p))
    return hmac.new(key, s, hashlib.sha256).digest()


def _xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def _rot(x, bits):
    n = bits // 8
    return x[n:] + x[:n]


def milenage_f1(k, opc, rand, sqn, amf):
    """MAC-A of TS 35.206 (r1 = 64, c1 = 0)."""
    temp = aes128_encrypt(k, _xor(rand, opc))
    in1 = sqn + amf + sqn + amf
    out1 = _xor(aes128_encrypt(k, _xor(temp, _rot(_xor(in1, opc), 64))), opc)
    return out1[:8]


def milenage_f1star(k, opc, rand, sqn, amf):
    """MAC-S of TS 35.206 (the second half of OUT1)."""
    temp = aes128_encrypt(k, _xor(rand, opc))
    in1 = sqn + amf + sqn + amf
    out1 = _xor(aes128_encrypt(k, _xor(temp, _rot(_xor(in1, opc), 64))), opc)
    return out1[8:]


def milenage_f5star(k, opc, rand):
    """AK* of TS 35.206 (r5 = 96, c5 = 8)."""
    temp = aes128_encrypt(k, _xor(rand, opc))
    rot = _rot(_xor(temp, opc), 96)
    out5 = _xor(aes128_encrypt(k, rot[:15] + bytes([rot[15] ^ 8])), opc)
    return out5[:6]


def milenage_f2345(k, opc, rand):
    """(RES, CK, IK, AK) of TS 35.206 with r2..r4 = 0, 32, 64 and
    c2..c4 = 1, 2, 4."""
    temp = aes128_encrypt(k, _xor(rand, opc))
    base = _xor(temp, opc)
    blocks = b""
    for r, c in ((0, 1), (32, 2), (64, 4)):
        rot = _rot(base, r)
        blocks += rot[:15] + bytes([rot[15] ^ c])
    enc = aes128_ecb(k, blocks)
    o2, o3, o4 = (_xor(enc[i:i + 16], opc) for i in (0, 16, 32))
    return o2[8:], o3, o4, o2[:6]


def knas_int(k, opc, rand, sqn, supi):
    """K_NASint for NIA2 of the challenge (TS 33.501 A.2, A.6, A.7 with
    ABBA 0000, A.8)."""
    _, ck, ik, ak = milenage_f2345(k, opc, rand)
    kausf = kdf(ck + ik, 0x6A, SNN, _xor(sqn, ak))
    kseaf = kdf(kausf, 0x6C, SNN)
    kamf = kdf(kseaf, 0x6D, supi.encode(), b"\0\0")
    return kdf(kamf, 0x69, b"\x02", b"\x02")[16:]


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


def _setup_complete(nas):
    """RRC Setup Complete (what the daemon sends): c1 index 2, transaction
    id 0, no optional IE, PLMN 0, one length octet, the NAS bytes."""
    head = 2 << 13 | 0                       # 5 + 2 + 1 + 6 + 4 = 18 bits
    v = (head << 8 | len(nas)) << (8 * len(nas)) | int.from_bytes(nas, "big")
    nbits = 18 + 8 + 8 * len(nas)
    pad = -nbits % 8
    return (v << pad).to_bytes((nbits + pad) // 8, "big")


def _setup_complete_raw(length_octets, body):
    """RRC Setup Complete as _setup_complete, with the length determinant
    given octet by octet (to send an encoding fake_core must refuse)."""
    tail = bytes(length_octets) + body
    v = (2 << 13) << (8 * len(tail)) | int.from_bytes(tail, "big")
    nbits = 18 + 8 * len(tail)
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


def seq_ind(sqn):
    """(SEQ, IND) of a 6-octet SQN: SEQ (43 bits) || IND (5 bits)."""
    v = int.from_bytes(sqn, "big")
    return v >> 5, v & 31


def plain_nas(nas):
    """The plain message of a (possibly integrity protected) NAS PDU."""
    return nas[7:] if nas[1] != 0 else nas


class Ue:
    def __init__(self, port, imsi="208010123456789", k=K, opc=OPC):
        self.k, self.opc = k, opc
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.addr = ("127.0.0.1", port)
        self.pdu_id = 0
        self.imsi = imsi
        self.cur_int = None     # K_NASint of the current context
        self.secure = False     # secure exchange established
        self.ul_count = 0
        self.sqn_of = {}        # RAND -> SQN of the challenges seen
        self.last_challenge = None  # the last Authentication Request PDU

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

    def send_ul(self, plain, sht=2):
        """plain, protected with the current context (UL NAS COUNT, NIA2)
        once secure exchange is established; plain before."""
        if not self.secure:
            self.send_nas(plain)
            return
        seq = bytes([self.ul_count & 0xff])
        mac = nia2(self.cur_int, self.ul_count, 0, seq + plain)
        self.ul_count += 1
        self.send_nas(bytes([0x7e, sht]) + mac + seq + plain)

    def check_mac(self, nas, key):
        """The MAC of a protected DL NAS PDU under key, DL NAS COUNT = its
        sequence number (overflow 0: a test connection sends few)."""
        assert nas[1] != 0, "not protected"
        assert key is not None, "no security context"
        assert nia2(key, nas[6], 1, nas[6:]) == nas[2:6], \
            "DL MAC does not verify"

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
                nas = dl_rrc_nas(got[1])
                self._check_dl_count(nas)
                return nas
        return None

    def _check_dl_count(self, nas):
        """The UE's downlink anti-replay rule (TS 24.501 §4.4.3): the DL NAS
        sequence number of a protected message must exceed the last one. A
        Security Mode Command (SHT 3) starts a new context."""
        if nas[1] == 0:
            return
        seq = nas[6]
        if nas[1] == 3:
            self._dl_seq = None
        last = getattr(self, "_dl_seq", None)
        assert last is None or seq > last, \
            "DL NAS COUNT %d not above %d (the UE would discard it)" % (seq, last)
        self._dl_seq = seq

    def recv_ccch(self, timeout=2.0):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            got = self._next_pdu(max(end - time.monotonic(), 0.001))
            if got and got[0] == CH_DL_CCCH:
                return got[1]
        return None

    def rrc_setup_complete(self, first_nas):
        """As rrc_setup, with the NAS in an RRC Setup Complete."""
        self.send_pdu(CH_UL_CCCH, b"\x00")
        assert self.recv_ccch() is not None, "no RRC Setup"
        self.send_pdu(CH_UL_DCCH, _setup_complete(first_nas))

    def rrc_setup_raw(self, ul_dcch):
        """RRC setup request, then ul_dcch (any bytes) as the first UL-DCCH
        PDU."""
        self.send_pdu(CH_UL_CCCH, b"\x00")
        assert self.recv_ccch() is not None, "no RRC Setup"
        self.send_pdu(CH_UL_DCCH, ul_dcch)

    def rrc_setup(self, first_nas):
        """RRC setup request, then the setup complete carrying first_nas."""
        self.secure = False     # a new N1 connection
        self.send_pdu(CH_UL_CCCH, b"\x00")
        assert self.recv_ccch() is not None, "no RRC Setup"
        self.send_nas(first_nas)

    @staticmethod
    def suci(imsi="208010123456789", scheme=0):
        """5GS mobile identity value: SUCI of a 2-digit-MNC IMSI (TS 24.501
        9.11.3.4), routing indicator 0, the given protection scheme."""
        d = [int(c) for c in imsi]
        msin = d[5:]
        out = bytes([0x01, d[1] << 4 | d[0], 0xf0 | d[2], d[4] << 4 | d[3],
                     0, 0, scheme, 0])
        for i in range(0, len(msin), 2):
            hi = msin[i + 1] if i + 1 < len(msin) else 0xf
            out += bytes([hi << 4 | msin[i]])
        return out

    @staticmethod
    def reg_request(imsi="208010123456789", scheme=0):
        sc = Ue.suci(imsi, scheme)
        return bytes([0x7e, 0, 0x41, 0x79]) + struct.pack(">H", len(sc)) + sc

    @staticmethod
    def identity_response(imsi="208010123456789"):
        sc = Ue.suci(imsi)
        return bytes([0x7e, 0, 0x5c]) + struct.pack(">H", len(sc)) + sc

    # The same with a 5G-GUTI (type 2).
    REG_REQUEST_GUTI = bytes([0x7e, 0, 0x41, 0x79, 0, 2, 0xf2, 0])

    def register(self):
        """Registration Request, AKA and SMC; returns the challenge's SQN
        (the Registration Accept checked)."""
        self.rrc_setup(self.reg_request(self.imsi))
        sqn = self.authenticate()
        accept = plain_nas(self.recv_nas())
        assert accept[2] == 0x42, "expected Registration Accept"
        return sqn

    def challenge(self):
        """(RAND, SQN) of the next Authentication Request, its MAC-A
        checked (TS 33.102 §6.3.3)."""
        return self.challenge_ksi()[:2]

    def challenge_ksi(self):
        """As challenge, and the request's ngKSI."""
        nas = self.recv_nas()
        assert nas is not None, "no Authentication Request"
        self.last_challenge = nas
        if self.secure:
            # After secure exchange only a message that passes the
            # integrity check is processed (TS 24.501 4.4.4.2).
            self.check_mac(nas, self.cur_int)
        auth = plain_nas(nas)
        assert auth[2] == 0x56, "expected Authentication Request"
        rand, autn = auth[8:24], auth[26:42]
        sqn = _xor(autn[:6], milenage_f2345(self.k, self.opc, rand)[3])
        assert milenage_f1(self.k, self.opc, rand, sqn, autn[6:8]) == autn[8:], \
            "MAC-A does not verify"
        self.sqn_of[rand] = sqn
        return rand, sqn, auth[3] & 7

    def answer(self, rand):
        """The Authentication Response to RAND, then the Security Mode
        Complete; returns the Security Mode Command as received (its
        security header included)."""
        res, ck, ik, _ = milenage_f2345(self.k, self.opc, rand)
        # Protected with the current context, not the new one (TS 24.501
        # 5.4.1.3.2: the new one is taken into use by the SMC).
        self.send_ul(bytes([0x7e, 0, 0x57, 0x2d, 0x10]) +
                     res_star(ck, ik, rand, res))
        new_int = knas_int(self.k, self.opc, rand, self.sqn_of[rand],
                           self.imsi)
        nas = self.recv_nas()
        assert nas is not None, "no Security Mode Command"
        smc = plain_nas(nas)
        assert smc[2] == 0x5d, "expected Security Mode Command"
        assert nas[1] == 3, "SMC not protected with a new context"
        self.check_mac(nas, new_int)
        self.cur_int, self.ul_count, self.secure = new_int, 0, True
        self.send_ul(bytes([0x7e, 0, 0x5e]), sht=4)
        return nas

    def authenticate(self):
        """Answer an Authentication Request and the Security Mode Command;
        returns the challenge's SQN."""
        rand, sqn = self.challenge()
        self.answer(rand)
        return sqn

    def synch_failure(self, rand, sqn_ms, bad_mac=False):
        """Authentication Failure #21 with the AUTS of a USIM at SQN_MS
        (6 octets): SQN_MS xor AK* || MAC-S over AMF 0000."""
        mac_s = milenage_f1star(self.k, self.opc, rand, sqn_ms, b"\0\0")
        if bad_mac:
            mac_s = mac_s[:7] + bytes([mac_s[7] ^ 1])
        auts = _xor(sqn_ms, milenage_f5star(self.k, self.opc, rand)) + mac_s
        self.send_ul(bytes([0x7e, 0, 0x59, 21, 0x30, len(auts)]) + auts)

    def establish(self, psi, pti, dnn=b"internet", pdu_type=None):
        """UL NAS Transport carrying a PDU Session Establishment Request, with
        a PDU session type IE when pdu_type is given (1 to 3)."""
        sm = bytes([0x2e, psi, pti, 0xc1])
        if pdu_type:
            sm += bytes([0xff, 0xff, 0x90 | pdu_type])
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
