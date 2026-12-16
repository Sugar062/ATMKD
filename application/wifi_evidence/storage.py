"""Local Assessment locations and safe, human-readable directory names."""
import json
import os
from datetime import datetime
from pathlib import Path
import re
import tempfile
import unicodedata
from uuid import uuid4

STAGING_DIR = ".assessment-staging"
FAILED_DIR = "Failed_Assessments"


def config_dir():
    return Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config") / "secure-wave"


def documents_dir():
    home = Path.home()
    try:
        config = (config_dir().parent / "user-dirs.dirs").read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        return home / "Documents"
    match = re.search(r'^XDG_DOCUMENTS_DIR="([^"\\]*)"\s*$', config, flags=re.MULTILINE)
    if match:
        value = match[1]
        if value.startswith("$HOME/"):
            value = str(home / value[6:])
        path = Path(value)
        if path.is_absolute() and path != home and "$" not in value:
            return path
    return home / "Documents"


def prepare_root(path):
    path = Path(path).expanduser()
    if not path.is_absolute():
        raise ValueError("Choose an absolute folder path.")
    path = path.resolve()
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    # Try a real exclusive write. Access bits alone do not describe mounts or ACLs.
    with tempfile.TemporaryFile(dir=path):
        pass
    return path


class AssessmentStorage:
    def __init__(self, config=None, *, default=None, legacy=None):
        self.config = Path(config) if config is not None else config_dir() / "assessment-storage.json"
        self.default = Path(default) if default is not None else documents_dir() / "Secure-Wave-Analyzer" / "Assessments"
        self.legacy = Path(legacy) if legacy is not None else Path.home() / ".local/share/secure-wave/assessments"

    def _read(self):
        try:
            data = json.loads(self.config.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return {}
        if not isinstance(data, dict):
            raise ValueError("Invalid Assessment storage configuration.")
        previous = data.get("previous", [])
        active = data.get("location", str(self.default))
        if (not isinstance(previous, list) or not all(
            isinstance(path, str) and Path(path).is_absolute() for path in [active, *previous]
        )):
            raise ValueError("Invalid Assessment storage location.")
        return data

    @property
    def location(self):
        return Path(self._read().get("location", self.default))

    def roots(self):
        data = self._read()
        return list(dict.fromkeys(Path(item).resolve() for item in
                     [data.get("location", self.default), self.default, self.legacy, *data.get("previous", [])]))

    def select(self, path):
        location = prepare_root(path)
        previous = [str(path) for path in self.roots() if path != location]
        self.config.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        temporary = None
        try:
            with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=self.config.parent,
                                             delete=False) as handle:
                temporary = Path(handle.name)
                json.dump({"location": str(location), "previous": previous}, handle, ensure_ascii=False)
            temporary.replace(self.config)
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)
        return location

    def restore_default(self):
        return self.select(self.default)


def safe_ssid(ssid, *, hidden=False):
    if not isinstance(ssid, str) or not ssid.strip() or hidden:
        return "Hidden_Network" if hidden else "Unknown_SSID"
    normalized = unicodedata.normalize("NFC", ssid)
    clean = "".join(char if char.isalnum() or unicodedata.category(char).startswith("M")
                    or (not char.isascii() and unicodedata.category(char).startswith("S"))
                    or char in "-_" else "_" for char in normalized)
    clean = re.sub(r"_+", "_", clean).strip("_-")
    clean = clean.encode("utf-8")[:96].decode("utf-8", errors="ignore").strip("_-")
    if not clean:
        return "Unknown_SSID"
    if re.fullmatch(r"(?i:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])", clean):
        clean = "WiFi_" + clean
    return clean


def create_assessment_folder(root, ssid, *, hidden=False, now=None, mode="Passive"):
    if mode not in {"Passive", "Connected"}:
        raise ValueError("Unknown Assessment mode")
    root = prepare_root(root)
    timestamp = (now or datetime.now()).astimezone().strftime("%Y-%m-%d_%H-%M-%S")
    prefix = f"{safe_ssid(ssid, hidden=hidden)}__{mode}__{timestamp}"
    for _ in range(32):
        folder = root / f"{prefix}__{uuid4().hex[:6]}"
        try:
            folder.mkdir(mode=0o700)
        except FileExistsError:
            continue
        return folder
    raise FileExistsError("Could not allocate a unique Assessment folder.")
