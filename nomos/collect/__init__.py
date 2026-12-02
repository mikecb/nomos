"""Collectors: deterministic readers of one source each (DESIGN 6.1)."""

from __future__ import annotations

import json


def lit(value) -> str:
    """How a collector writes a value: as a JSON scalar, so that `true`, `2`
    and `"2"` stay distinct all the way to a rule."""
    return json.dumps(value, sort_keys=True)
