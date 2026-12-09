"""Read-through staging store for index counters.

Contract
--------
``Cache(index, capacity=64)``
    Bounded least-recently-used store bound to one :class:`~honeypipe.index.Index`.
    Entries are keyed by ``(family, value)`` so equal values in different
    families never alias.  The effective capacity is at least one: a requested
    ``0`` or ``1`` keeps exactly one resident, and storing beyond the capacity
    evicts the least recently used key.

``lookup(family, value, meter=None) -> {"n": int, "f": int} | None``
    Returns a private copy of the cached counters, or ``None`` when the key is
    absent or its slot was filled from an older index generation.  One
    ``query_ops`` unit is charged per call plus ``cache_hits`` /
    ``cache_misses``; a hit refreshes LRU recency.

``store(family, value, stat, meter=None) -> None``
    Stores private copies of the counters stamped with the current index
    generation and evicts LRU residents past capacity.

``peek(family, value) -> dict | None``
    Reads without touching counters or recency; stale generations read as
    absent so an old count can never be handed out after the table moved.

``clear() -> None``

``entries() -> [(family, value, n, f), ...]``
    Live residents in sorted ``(family, value)`` order (the listing order is
    therefore independent of access history).  A stale slot is transparently
    refreshed from the bound index without charging the query meter.

``dump() -> bytes``
    Deterministic JSON encoding of the sorted residents.
"""

from __future__ import annotations

import json
from collections import OrderedDict

from .ingest import bump

DEFAULT_CAPACITY = 64
HEADER = b"HPC1"


class Cache:
    """Front store of per-key counters."""

    def __init__(self, index, capacity=DEFAULT_CAPACITY):
        self._index = index
        # The contract treats 0 as the smallest live footprint: capacity 0
        # and capacity 1 both retain a single cell.
        self._capacity = max(1, int(capacity))
        self._items = OrderedDict()

    @property
    def capacity(self):
        return self._capacity

    def _generation(self):
        return getattr(self._index, "version", 0)

    def _is_current(self, slot):
        return slot is not None and slot.get("version") == self._generation()

    def lookup(self, family, value, meter=None):
        bump(meter, "query_ops")
        key = (family, value)
        slot = self._items.get(key)
        if not self._is_current(slot):
            if slot is not None:
                del self._items[key]
            bump(meter, "cache_misses")
            return None
        self._items.move_to_end(key)
        bump(meter, "cache_hits")
        stat = slot["stat"]
        return {"n": int(stat["n"]), "f": int(stat["f"])}

    def store(self, family, value, stat, meter=None):
        key = (family, value)
        self._items[key] = {
            "family": family,
            "stat": {"n": int(stat["n"]), "f": int(stat["f"])},
            "version": self._generation(),
        }
        self._items.move_to_end(key)
        while len(self._items) > self._capacity:
            self._items.popitem(last=False)

    def peek(self, family, value):
        slot = self._items.get((family, value))
        if not self._is_current(slot):
            return None
        stat = slot["stat"]
        return {"n": int(stat["n"]), "f": int(stat["f"])}

    def clear(self):
        self._items.clear()

    def entries(self):
        """Return ``(family, value, n, f)`` rows in sorted key order."""
        rows = []
        for key, slot in sorted(self._items.items()):
            family, value = key
            n, f = int(slot["stat"]["n"]), int(slot["stat"]["f"])
            if not self._is_current(slot) and hasattr(self._index, "examine"):
                live = self._index.examine(family, value)
                n, f = int(live["n"]), int(live["f"])
                slot["stat"] = {"n": n, "f": f}
                slot["version"] = self._generation()
            rows.append((family, value, n, f))
        return rows

    def dump(self, meter=None):
        payload = [list(row) for row in self.entries()]
        return HEADER + json.dumps(payload, separators=(",", ":")).encode("utf-8")
