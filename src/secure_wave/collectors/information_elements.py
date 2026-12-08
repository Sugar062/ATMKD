"""Bounds-checked IEEE 802.11 RSN/WPA/WPS information-element parsing."""
from __future__ import annotations

import struct

CIPHERS = {0: "USE_GROUP", 1: "WEP40", 2: "TKIP", 4: "CCMP", 5: "WEP104",
           8: "GCMP", 9: "GCMP-256", 10: "CCMP-256"}
AKMS = {1: "802.1X", 2: "PSK", 3: "FT-802.1X", 4: "FT-PSK", 5: "802.1X-SHA256",
        6: "PSK-SHA256", 8: "SAE", 9: "FT-SAE", 11: "802.1X-SUITE-B",
        12: "802.1X-192", 18: "OWE"}


def _suite(value: bytes, registry: dict, oui: bytes) -> str:
    return registry.get(value[3], "UNKNOWN:" + value.hex()) if value[:3] == oui else "UNKNOWN:" + value.hex()


def parse_rsn(body: bytes, wpa: bool = False) -> dict:
    """Reject truncated counts; absent capabilities never imply disabled PMF."""
    offset = 0

    def take(n: int) -> bytes:
        nonlocal offset
        if n < 0 or offset + n > len(body):
            raise ValueError("Truncated RSN/WPA element")
        result = body[offset:offset + n]
        offset += n
        return result

    def u16() -> int:
        return struct.unpack("<H", take(2))[0]

    if u16() != 1:
        raise ValueError("Unsupported RSN/WPA version")
    oui = b"\x00\x50\xf2" if wpa else b"\x00\x0f\xac"
    group = _suite(take(4), CIPHERS, oui)
    count = u16()
    if not 1 <= count <= 64:
        raise ValueError("Invalid pairwise suite count")
    pairwise = [_suite(take(4), CIPHERS, oui) for _ in range(count)]
    count = u16()
    if not 1 <= count <= 64:
        raise ValueError("Invalid AKM count")
    akms = [_suite(take(4), AKMS, oui) for _ in range(count)]
    result = {"group_cipher": group, "pairwise_ciphers": pairwise, "akm_suites": akms,
              "cipher_suites_complete": True}
    if not wpa and offset < len(body):
        capabilities = u16()
        result.update(pmf_capable=bool(capabilities & 0x80), pmf_required=bool(capabilities & 0x40))
        if offset < len(body):
            pmkids = u16()
            take(pmkids * 16)
            if offset < len(body):
                take(4)  # group management cipher is not a data cipher
        if offset != len(body):
            raise ValueError("Invalid RSN optional fields")
    if wpa:
        result["protocol"] = "WPA1"
    elif any(a.startswith("UNKNOWN:") or a == "802.1X-192" for a in akms):
        result["protocol"] = "UNKNOWN"
    elif "OWE" in akms and len(akms) == 1:
        result["protocol"] = "OWE"
    elif any(a in {"SAE", "FT-SAE"} for a in akms):
        result["protocol"] = "WPA2/WPA3-Transition" if any("PSK" in a for a in akms) else "WPA3-Personal"
    elif any("PSK" in a for a in akms):
        result["protocol"] = "WPA2-Personal"
    elif any("802.1X" in a for a in akms):
        # RSN 802.1X alone does not establish WPA3-Enterprise certification/mode.
        result["protocol"] = "RSN-Enterprise"
    else:
        result["protocol"] = "UNKNOWN"
    return result


def parse_elements(data: bytes, privacy: bool | None = None) -> tuple[dict, list[str]]:
    result, warnings = {}, []
    offset, rsn, wpa = 0, None, None
    malformed_security = False
    while offset < len(data):
        if offset + 2 > len(data):
            warnings.append("Truncated information-element header")
            malformed_security = True
            break
        tag, length = data[offset:offset + 2]
        offset += 2
        body = data[offset:offset + length]
        offset += length
        if len(body) != length:
            warnings.append("Truncated information element")
            malformed_security = True
            break
        try:
            if tag == 48:
                if rsn is not None:
                    raise ValueError("Duplicate RSN element")
                rsn = parse_rsn(body)
            elif tag == 221 and body[:4] == b"\x00\x50\xf2\x01":
                wpa = parse_rsn(body[4:], wpa=True)
            elif tag == 221 and body[:4] == b"\x00\x50\xf2\x04":
                # Validate WPS TLVs before declaring an advertisement.
                pos = 4
                while pos < len(body):
                    if pos + 4 > len(body):
                        raise ValueError("Truncated WPS attribute")
                    _, size = struct.unpack_from(">HH", body, pos)
                    pos += 4 + size
                    if pos > len(body):
                        raise ValueError("Truncated WPS value")
                result["wps_advertised"] = True
        except ValueError as exc:
            malformed_security = True
            warnings.append(str(exc))
    if rsn:
        result.update(rsn)
    elif wpa:
        result.update(wpa)
    elif not malformed_security and privacy is False:
        result.update(protocol="Open", cipher_summary="NONE")
    # A privacy bit without RSN/WPA is insufficient to assert WEP.
    if wpa:
        result["wpa1_offered"] = True
        if rsn:
            result["legacy_cipher_offered"] = any(c in {"TKIP", "WEP40", "WEP104"}
                                                     for c in wpa["pairwise_ciphers"] + [wpa["group_cipher"]])
    if malformed_security:
        # Retain independently parsed WPS metadata, but never certify an incomplete suite list.
        result.pop("cipher_suites_complete", None)
        result["protocol"] = "UNKNOWN"
        result.pop("pmf_capable", None)
        result.pop("pmf_required", None)
        result["security_ie_invalid"] = True
    return result, warnings
