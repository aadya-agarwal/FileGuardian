"""How FileGuardian writes a moment in time outside its own database: always UTC, always labelled."""
from datetime import datetime, timezone
from typing import Optional


def iso_utc(epoch) -> Optional[str]:
    """1767225600 -> '2026-01-01T00:00:00Z', or None if it is not a valid time."""
    try:
        return datetime.fromtimestamp(float(epoch), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (TypeError, ValueError, OverflowError, OSError):
        return None
