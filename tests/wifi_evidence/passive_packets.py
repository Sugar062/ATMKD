"""Synthetic byte-level fixtures. Nothing in this module transmits frames."""
from struct import pack

from tests.wifi_evidence.fixtures import BSSID

AP = bytes.fromhex(BSSID.replace(":", ""))
CLIENT = bytes.fromhex("02123456abcd")
OTHER = bytes.fromhex("02123456eeee")
BROADCAST = b"\xff" * 6
RADIO = pack("<BBHIHh", 0, 0, 12, 8, 2412, 0x00A0)
FIXED_AD = b"\0" * 8 + pack("<HH", 100, 0x11)
SUITE = b"\x00\x0f\xac"
SECRET = b"synthetic-private-bytes"


def tag(number, value):
    return bytes((number, len(value))) + value


def rsn(akm=2, *, pmkid=False, bits=0x80):
    body = b"\x01\0" + SUITE + b"\x04" + b"\x01\0" + SUITE + b"\x04" + b"\x01\0" + SUITE + bytes((akm,)) + pack("<H", bits)
    if pmkid:
        body += b"\x01\0" + b"P" * 16 + SUITE + b"\x06"
    return tag(48, body)


def frame(subtype, body=b"", *, sender=AP, receiver=CLIENT, target=AP, flags=0, kind=0):
    return (RADIO + bytes((subtype << 4 | kind, flags)) + b"\0\0" +
            receiver + sender + target + b"\x80\x12" + body)


def beacon():
    return frame(8, FIXED_AD + tag(0, b"TestAP") + tag(3, b"\x01") + rsn(), receiver=BROADCAST)


def classic(*frames):
    return b"\xd4\xc3\xb2\xa1" + pack("<HHIIII", 2, 4, 0, 0, 4096, 127) + b"".join(
        pack("<IIII", 1_700_000_000 + index, 123_000, len(packet), len(packet)) + packet
        for index, packet in enumerate(frames)
    )
