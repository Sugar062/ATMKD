import re

def number(value):
    try:
        return int(value, 16 if str(value).startswith('0x') else 10)
    except (ValueError, TypeError):
        return None

def boolean(value):
    if str(value).strip().casefold() in ('1', 'true'): return True
    if str(value).strip().casefold() in ('0', 'false'): return False
    return None

def decode_ssid(value):
    if value is None:
        return {'status': 'unknown', 'value': None, 'hex': None}
    if value == '<MISSING>':
        # TShark JSON -e uses this sentinel for a present, zero-length FT_BYTES SSID.
        return {'status': 'hidden', 'value': None, 'hex': ''}
    try:
        raw = bytes.fromhex(value.replace(':', ''))
        if len(raw) > 32:
            raise ValueError('SSID longer than 32 octets')
        if not raw or not any(raw):
            return {'status': 'hidden', 'value': None, 'hex': raw.hex()}
        return {'status': 'known', 'value': raw.decode('utf-8', errors='strict'), 'hex': raw.hex()}
    except (ValueError, UnicodeDecodeError):
        return {'status': 'invalid', 'value': None, 'hex': value}

def band(freq):
    if freq is None: return None
    if 2400 <= freq < 2500: return '2.4 GHz'
    if 4900 <= freq < 5925: return '5 GHz'
    if 5925 <= freq <= 7125: return '6 GHz'
    return 'other'

def bssid(value):
    if not re.fullmatch(r'(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}', value or ''):
        raise ValueError('Invalid BSSID')
    return value.lower()
