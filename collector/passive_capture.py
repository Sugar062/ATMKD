"""Reduce a bounded libpcap stream to a private, metadata-only management PCAPNG.

Only the reducer opens the Assessment path for writing. The unredacted stream
uses an anonymous pipe, never a scratch capture. All sizes and layouts are
validated before any packet is written.
"""
from dataclasses import dataclass, field
from struct import pack, unpack, unpack_from

BEACON = 8
ACTION = 13
REQUESTS = {0, 2}
RESPONSES = {1, 3}
DISCONNECTS = {10, 12}
EVENTS = REQUESTS | RESPONSES | DISCONNECTS | {11, ACTION}
SUBTYPES = EVENTS | {5, BEACON}
LINK_RADIOTAP = 127
SNAPLEN = 4096
FILE_LIMIT = 16 * 1024 * 1024
PACKET_LIMIT = 20_000
PROJECTION_MARKER = b"Secure Wave Analyzer advanced_passive 1.2"
FIXED_LENGTHS = {0: 4, 1: 6, 2: 10, 3: 6, 5: 12, 8: 12, 10: 2, 11: 6, 12: 2, 13: 2}
# WPS numeric/configuration attributes only. No device UUID, text, key or vendor blob.
WPS_LENGTHS = {0x104A: 1, 0x1044: 1, 0x1008: 2, 0x1041: 1, 0x1012: 2,
               0x1057: 1, 0x1053: 2, 0x103C: 1}
# Advertisement IEs needed by the existing normalizer.
PUBLIC_LENGTHS = {3: 1, 45: 26, 61: 22, 191: 12, 192: 5}


@dataclass
class StreamResult:
    retained: int = 0
    advertisements: int = 0
    bytes_written: int = 0
    error: Exception | None = field(default=None, repr=False)


def radio_metadata(packet):
    """Rebuild only frequency and signal radiotap fields, retaining no vendor data."""
    if len(packet) < 8 or packet[0] != 0:
        return None
    length, mask = unpack_from("<HI", packet, 2)
    if not 8 <= length <= len(packet):
        return None
    offset = 8
    extended = mask
    while extended & (1 << 31):
        if offset + 4 > length:
            return None
        extended = unpack_from("<I", packet, offset)[0]
        offset += 4
    fields = {}
    for index, (alignment, size) in enumerate(((8, 8), (1, 1), (1, 1), (2, 4), (2, 2), (1, 1))):
        if mask & (1 << index):
            offset += (-offset) % alignment
            if offset + size > length:
                return None
            fields[index] = packet[offset:offset + size]
            offset += size
    flags = fields.get(1, b"\0")[0]
    if flags & 0x40:  # bad FCS
        return None
    data = packet[length:]
    if flags & 0x10:  # remove original FCS after redaction
        if len(data) < 4:
            return None
        data = data[:-4]
    selected = [index for index in (3, 5) if index in fields]
    radio = b"".join(fields[index] for index in selected)
    return pack("<BBHI", 0, 0, 8 + len(radio), sum(1 << index for index in selected)) + radio, data


def security_ie(value, *, rsn):
    """Keep announced suites and capability bits, discarding the PMKID list."""
    if len(value) < 8 or value[:2] != b"\x01\0":
        return None
    end = 6  # version and group data cipher
    for _ in range(2):  # pairwise and AKM lists
        if end + 2 > len(value):
            return None
        count = unpack_from("<H", value, end)[0]
        end += 2 + count * 4
        if not count or end > len(value):
            return None
    if end == len(value):
        return value
    if end + 2 > len(value):
        return None
    core = value[:end + 2]  # capabilities
    remainder = value[end + 2:]
    if not rsn or not remainder:
        return core
    if len(remainder) < 2:
        return None
    skip = 2 + 16 * unpack_from("<H", remainder)[0]
    if skip > len(remainder) or len(remainder) - skip not in (0, 4):
        return None
    # A zero count describes the projection, not the original number of PMKIDs.
    return core + (b"\0\0" + remainder[skip:] if len(remainder) > skip else b"")


def wps_metadata(value):
    offset = 0
    result = bytearray()
    while offset + 4 <= len(value):
        key, size = unpack_from(">HH", value, offset)
        end = offset + 4 + size
        if end > len(value):
            break
        if WPS_LENGTHS.get(key) == size:
            result.extend(value[offset:end])
        elif key == 0x1049:
            vendor = value[offset + 4:end]
            # WFA Version2 only, with all other vendor subelements removed.
            if vendor[:3] == b"\x00\x37\x2a":
                pos = 3
                while pos + 2 <= len(vendor):
                    tag, count = vendor[pos:pos + 2]
                    stop = pos + 2 + count
                    if stop > len(vendor):
                        break
                    if tag == 0 and count == 1:
                        result.extend(pack(">HH", key, 6) + vendor[:3] + vendor[pos:stop])
                        break
                    pos = stop
        offset = end
    return bytes(result)


def clean_elements(data, *, advertised):
    result = bytearray()
    offset = 0
    while offset + 2 <= len(data):
        tag, size = data[offset:offset + 2]
        offset += 2
        end = offset + size
        if end > len(data):
            break
        value = data[offset:end]
        offset = end
        kept = None
        if tag == 48:
            kept = security_ie(value, rsn=True)
        elif tag == 244 and 1 <= size <= 16:  # RSNX capabilities
            kept = value
        elif advertised:
            if (tag == 0 and size <= 32) or PUBLIC_LENGTHS.get(tag) == size:
                kept = value
            elif tag == 255 and size >= 2 and value[0] in (35, 36):  # HE capabilities/operation
                kept = value
            elif tag == 221 and value[:4] == b"\x00\x50\xf2\x01":
                suites = security_ie(value[4:], rsn=False)
                if suites is not None:
                    kept = value[:4] + suites
            elif tag == 221 and value[:4] == b"\x00\x50\xf2\x04":
                attributes = wps_metadata(value[4:])
                if attributes:
                    kept = value[:4] + attributes
        if kept is not None and len(kept) <= 255:
            result.extend(bytes((tag, len(kept))) + kept)
    return bytes(result)


def projected_packet(packet, target):
    decoded = radio_metadata(packet)
    if decoded is None:
        return None
    radio, frame = decoded
    if len(frame) < 24 or frame[0] & 0x0F or frame[1] & 0xC7 or frame[22] & 0x0F:
        return None  # other frame types, DS/protected/fragmented/ordered management
    subtype = frame[0] >> 4
    if subtype not in SUBTYPES or frame[16:22] != target:
        return None
    receiver, sender = frame[4:10], frame[10:16]
    if (receiver == target) == (sender == target):
        return None
    if subtype in (BEACON, 5, *RESPONSES) and sender != target:
        return None
    if subtype in REQUESTS and receiver != target:
        return None
    other = receiver if sender == target else sender
    broadcast = b"\xff" * 6
    if other[0] & 1 and (other != broadcast or subtype not in {BEACON, 5, *DISCONNECTS} or sender != target):
        return None
    if subtype == BEACON and receiver != broadcast:
        return None
    size = FIXED_LENGTHS[subtype]
    body = frame[24:]
    if len(body) < size:
        return None
    fixed = body[:size]
    if subtype == ACTION and (len(body) < 4 or fixed not in (b"\x08\0", b"\x08\x01")):
        return None  # visible SA Query only, without the transaction identifier
    if subtype == 2:  # current (previous) AP address in Reassociation Request
        fixed = fixed[:4] + b"\0" * 6
    if subtype in RESPONSES:  # redact association identifier
        fixed = fixed[:4] + b"\0\0"
    placeholder = b"\x02\0\0\0\0\x01"
    if target == placeholder:
        placeholder = b"\x02\0\0\0\0\x02"
    rx = receiver if receiver in (target, broadcast) else placeholder
    tx = sender if sender == target else placeholder
    header = frame[:2] + b"\0\0" + rx + tx + target + b"\0\0"
    ies = b""
    if subtype in {BEACON, 5, *REQUESTS, *RESPONSES}:
        ies = clean_elements(body[size:], advertised=subtype in (BEACON, 5))
    return subtype, radio + header + fixed + ies


def block(kind, body):
    size = len(body) + 12
    return pack("<II", kind, size) + body + pack("<I", size)


def read_exact(stream, size, *, optional=False):
    data = stream.read(size)
    if len(data) != size and (data or not optional):
        raise ValueError("Truncated dumpcap stream")
    return data


def reduce_stream(stream, destination, bssid, result):
    """Convert one classic pcap stream into sanitized PCAPNG with microsecond timestamps."""
    target = bytes.fromhex(bssid.replace(":", ""))
    header = read_exact(stream, 24, optional=True)
    if not header:
        raise ValueError("dumpcap produced no PCAP header")
    formats = {b"\xd4\xc3\xb2\xa1": ("<", 1), b"\xa1\xb2\xc3\xd4": (">", 1),
               b"\x4d\x3c\xb2\xa1": ("<", 1000), b"\xa1\xb2\x3c\x4d": (">", 1000)}
    if header[:4] not in formats:
        raise ValueError("Expected classic pcap from dumpcap")
    order, divisor = formats[header[:4]]
    major, minor, _, _, snaplen, link = unpack(order + "HHIIII", header[4:])
    if (major, minor) != (2, 4) or not 1 <= snaplen <= SNAPLEN or link != LINK_RADIOTAP:
        raise ValueError("Unexpected dumpcap stream link type or snaplen")
    option = pack("<HH", 4, len(PROJECTION_MARKER)) + PROJECTION_MARKER
    option += b"\0" * ((-len(PROJECTION_MARKER)) % 4 + 4)
    destination.write(block(0x0A0D0D0A, pack("<IHHq", 0x1A2B3C4D, 1, 0, -1) + option))
    destination.write(block(1, pack("<HHI", LINK_RADIOTAP, 0, SNAPLEN)))
    result.bytes_written = destination.tell()
    for index in range(PACKET_LIMIT + 1):
        header = read_exact(stream, 16, optional=True)
        if not header:
            return
        seconds, micros, included, original = unpack(order + "IIII", header)
        if index == PACKET_LIMIT or not 0 < included <= min(snaplen, original) or micros >= 1_000_000 * divisor:
            raise ValueError("Invalid or unbounded dumpcap packet")
        packet = read_exact(stream, included)
        if included != original:
            continue
        projection = projected_packet(packet, target)
        if projection is None:
            continue
        subtype, reduced = projection
        timestamp = seconds * 1_000_000 + micros // divisor
        data = reduced + b"\0" * ((-len(reduced)) % 4)
        epb = block(6, pack("<IIIII", 0, timestamp >> 32, timestamp & 0xFFFFFFFF, len(reduced), len(reduced)) + data)
        if destination.tell() + len(epb) > FILE_LIMIT:
            raise ValueError("Projected capture exceeded file limit")
        destination.write(epb)
        destination.flush()
        result.bytes_written = destination.tell()
        result.retained += 1
        result.advertisements += subtype in (5, BEACON)


def has_projection_marker(path):
    """Identify our PCAPNG format on import, without trusting it as a safety signature."""
    with open(path, "rb") as stream:
        header = stream.read(12)
        if len(header) != 12 or header[:4] != b"\x0a\x0d\x0d\x0a" or header[8:] != b"\x4d\x3c\x2b\x1a":
            return False
        size = unpack_from("<I", header, 4)[0]
        if not 28 <= size <= 4096 or size % 4:
            return False
        tail = stream.read(size - 12)
    if len(tail) != size - 12 or unpack_from("<I", tail, len(tail) - 4)[0] != size:
        return False
    options = tail[12:-4]
    while len(options) >= 4:
        code, length = unpack_from("<HH", options)
        padded = (length + 3) & ~3
        if not code or len(options) < 4 + padded:
            return False
        if code == 4 and options[4:4 + length] == PROJECTION_MARKER:
            return True
        options = options[4 + padded:]
    return False
