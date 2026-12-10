"""Read-through store for index counters.

Contract
--------
``Cache(index, capacity=64)``
    Store in front of the index it is bound to, keyed by the ``(family,
    value)`` pair the caller looked up.  ``capacity`` is clamped to at least
    one, so a zero or negative capacity still lodges a single entry.

``lookup(family, value, meter=None) -> {"n": int, "f": int} | None``
    Cached counters, or ``None`` when the pair is absent or stale.  One
    ``cache_hits`` / ``cache_misses`` unit per call.

``store(family, value, stat, meter=None) -> None``
    Keeps a copy of the counters handed in, evicting the oldest resident when
    the capacity is reached.

``peek(family, value) -> dict | None``
    Reads without touching counters or metrics.

``entries() -> [(family, value, n, f), ...]``
    Current fresh residents in the order they were stored.

``dump() -> bytes``
    Encoding of the residents in that same order.

Every entry is stamped with the index version it was stored under; once the
table changes the old entries stop answering, so a stale count is never
served and never listed.
"""

from __future__ import annotations

import json

from .ingest import bump

DEFAULT_CAPACITY = 64
HEADER = b"HPC1"


class Cache:
    """Front store of per-key counters."""

    def __init__(self, index, capacity=DEFAULT_CAPACITY):
        self._index = index
        self._capacity = max(1, int(capacity))
        self._items = {}
        self._fitted = None

    def _version(self):
        return getattr(self._index, "version", 0)

    def lookup(self, family, value, meter=None):
        key = (family, value)
        slot = self._items.get(key)
        if slot is not None and slot["version"] != self._version():
            del self._items[key]
            slot = None
        if slot is None:
            bump(meter, "cache_misses")
            return None
        bump(meter, "cache_hits")
        return slot["stat"]

    def store(self, family, value, stat, meter=None):
        key = (family, value)
        if key not in self._items:
            while len(self._items) >= self._capacity:
                self._items.pop(next(iter(self._items)))
        self._items[key] = {"family": family, "value": value,
                            "stat": {"n": int(stat["n"]), "f": int(stat["f"])},
                            "version": self._version()}

    def peek(self, family, value):
        slot = self._items.get((family, value))
        if slot is None or slot["version"] != self._version():
            return None
        return slot["stat"]

    def clear(self):
        self._items.clear()

    def entries(self):
        version = self._version()
        return [(slot["family"], slot["value"], slot["stat"]["n"], slot["stat"]["f"])
                for slot in self._items.values() if slot["version"] == version]

    def dump(self, meter=None):
        payload = [list(row) for row in self.entries()]
        return HEADER + json.dumps(payload, separators=(",", ":")).encode("utf-8")
