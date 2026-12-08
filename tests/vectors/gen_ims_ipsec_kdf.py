#!/usr/bin/env python3
"""Known-answer vectors for the IMS IPsec ESP key expansion.

TS 33.203 Annex I with the KDF of TS 33.220 Annex B.2.0:
    KDF(FC, P0) = HMAC-SHA-256(CK_IM || IK_IM, FC || P0 || be16(len(P0)))
CK_IM / IK_IM are the CK / IK of TS 35.208 test set 1.

Offline only (never run by `make check`); standard library only:
    python3 -I tests/vectors/gen_ims_ipsec_kdf.py
Its output is pasted into tests/ims_ipsec_kdf_test.c.
"""
import hashlib
import hmac

CK_IM = bytes.fromhex("b40ba9a3c58b2a05bbf0d987b21bf8cb")
IK_IM = bytes.fromhex("f769bcd751044604127672711c6d3441")

# UE view: slot, direction (0 UE->P-CSCF, 1 P-CSCF->UE), role of the sending
# port (0 client port, 1 server port).
SLOTS = (
    ("OUT_UC_PS", 0, 0),
    ("OUT_US_PC", 0, 1),
    ("IN_PC_US", 1, 0),
    ("IN_PS_UC", 1, 1),
)


def s_of(fc, p0):
    p = p0.encode("ascii")
    return bytes([fc]) + p + len(p).to_bytes(2, "big")


def kdf(s):
    return hmac.new(CK_IM + IK_IM, s, hashlib.sha256).digest()


def main():
    print("CK_IM            =", CK_IM.hex())
    print("IK_IM            =", IK_IM.hex())

    s = s_of(0x5A, "HMAC-SHA2-256-128")
    print("SHA256 S         =", s.hex())
    print("SHA256 IK_ESP    =", kdf(s).hex())

    print("SHA1 IK_ESP      =", (IK_IM + bytes(4)).hex())
    print("CK_ESP           =", CK_IM.hex())

    s = s_of(0x59, "AES_GCM_SALT")
    out = kdf(s)
    base = out[28:32]
    print("GCM S            =", s.hex())
    print("GCM KDF out      =", out.hex())
    print("GCM salt base    =", base.hex())
    for name, d, r in SLOTS:
        salt = bytearray(base)
        salt[3] ^= d | (r << 1)
        print("salt %-11s =" % name, bytes(salt).hex())


if __name__ == "__main__":
    main()
