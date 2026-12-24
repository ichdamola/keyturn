"""Connector registry, filled from the ``keyturn.connectors`` entry point group."""

from __future__ import annotations

from importlib.metadata import entry_points
from typing import Any

ENTRY_POINT_GROUP = "keyturn.connectors"


def load_entry_points() -> dict[str, Any]:
    """Load every connector that an installed package registers, keyed by name."""
    return {point.name: point.load() for point in entry_points(group=ENTRY_POINT_GROUP)}
