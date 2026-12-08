"""Windows Credential Manager. Fallback retains a key only in session memory."""
from __future__ import annotations

import ctypes as C
import os
import json

_SESSION: dict[str, str] = {}
PREFIX = "SecureWaveAnalyzer/"


class Credential(C.Structure):
    _fields_ = [("Flags", C.c_uint32), ("Type", C.c_uint32), ("TargetName", C.c_wchar_p),
                ("Comment", C.c_wchar_p), ("LastWritten", C.c_uint64), ("CredentialBlobSize", C.c_uint32),
                ("CredentialBlob", C.POINTER(C.c_ubyte)), ("Persist", C.c_uint32),
                ("AttributeCount", C.c_uint32), ("Attributes", C.c_void_p),
                ("TargetAlias", C.c_wchar_p), ("UserName", C.c_wchar_p)]


def _api():
    dll = C.WinDLL("advapi32.dll", use_last_error=True)
    dll.CredWriteW.argtypes = [C.POINTER(Credential), C.c_uint32]
    dll.CredWriteW.restype = C.c_int
    dll.CredReadW.argtypes = [C.c_wchar_p, C.c_uint32, C.c_uint32, C.POINTER(C.POINTER(Credential))]
    dll.CredReadW.restype = C.c_int
    dll.CredDeleteW.argtypes = [C.c_wchar_p, C.c_uint32, C.c_uint32]
    dll.CredDeleteW.restype = C.c_int
    dll.CredFree.argtypes = [C.c_void_p]
    dll.CredFree.restype = None
    return dll


def store_key(provider_id: str, key: str, persist: bool = False) -> str:
    if not key or len(key) > 2000 or any(c in key for c in "\r\n"):
        raise ValueError("Invalid API key")
    if persist and os.name == "nt":
        try:
            data = key.encode("utf-16-le")
            blob = (C.c_ubyte * len(data)).from_buffer_copy(data)
            credential = Credential(Type=1, TargetName=PREFIX + provider_id,
                                    CredentialBlobSize=len(data), CredentialBlob=blob,
                                    Persist=2, UserName="API")
            if _api().CredWriteW(C.byref(credential), 0):
                _SESSION.pop(provider_id, None)
                return "Windows Credential Manager"
        except OSError:
            pass
    if os.name == "nt":
        # A new session-only key must not silently resurrect an older persisted
        # key after restart. Remove any previous saved credential for this slot.
        try:
            _api().CredDeleteW(PREFIX + provider_id, 1, 0)
        except OSError:
            pass
    _SESSION[provider_id] = key
    return "Session only"


def read_key(provider_id: str) -> str | None:
    if provider_id in _SESSION:
        return _SESSION[provider_id]
    if os.name != "nt":
        return None
    pointer = C.POINTER(Credential)()
    dll = _api()
    if not dll.CredReadW(PREFIX + provider_id, 1, 0, C.byref(pointer)):
        return None
    try:
        return C.string_at(pointer.contents.CredentialBlob, pointer.contents.CredentialBlobSize).decode("utf-16-le")
    finally:
        dll.CredFree(pointer)


def delete_key(provider_id: str) -> None:
    _SESSION.pop(provider_id, None)
    if os.name == "nt":
        _api().CredDeleteW(PREFIX + provider_id, 1, 0)


def store_headers(headers: dict, persist=False) -> str:
    from secure_wave.ai.provider import validate_headers
    headers = validate_headers(headers)
    if not headers:
        delete_key("configured-provider-headers")
        return "No custom headers"
    return store_key("configured-provider-headers", json.dumps(headers), persist)


def read_headers() -> dict:
    from secure_wave.ai.provider import validate_headers
    value = read_key("configured-provider-headers")
    return validate_headers(json.loads(value)) if value else {}
