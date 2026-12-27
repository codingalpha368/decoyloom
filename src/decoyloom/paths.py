"""Owner workstation state. Never merge credentials from separate installations."""

from pathlib import Path


def workstation_home():
    base = Path.home() / ".local/share"
    current = base / "decoyloom/workstation"
    legacy = base / "north-quay"
    if legacy.is_dir() and not current.exists():
        return legacy
    return current
