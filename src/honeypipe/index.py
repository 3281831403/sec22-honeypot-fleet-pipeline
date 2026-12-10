"""Attribute counters over the accepted honeypot session rows.

Contract
--------
``FAMILIES``
    Ordered tuple of the five attribute families: ``(peer, sensor, grade, proto,
    "band")``.

``band_of(effort) -> str`` and ``key_of(family, record) -> str``
    Map a canonical observation to the value used for one family.

``Index.add(record, meter=None) -> None``
    Fold one canonical record into the counters.  A record that does not
    normalise is refused and leaves the counters untouched.

``Index.examine(family, value, meter=None) -> {"n": int, "f": int}``
    Sighting and positive counts for one key, ``{"n": 0, "f": 0}`` when the key
    was never seen.

``Index.prior() -> float``
    The positive rate the model starts from, smoothed over the rows seen.

``Index.entries() -> int`` and ``Index.keys() -> [(family, value), ...]``
    Current footprint of the counters.

``Index.version -> int``
    Bumped on every accepted row so a reader can tell the table changed.

``Index.dump() -> bytes`` / ``Index.load(data) -> Index``
    Encoding of the counters.  Cells are grouped by family and sorted, so the
    byte string does not depend on the order the rows arrived in, and a load
    reproduces every counter exactly.

Each added row is charged one unit per folded family.  The rows themselves are
kept in memory for calibration but are not part of the encoding.
"""

from __future__ import annotations

import json

from .ingest import Rejected, bump, normalize_record

FAMILIES = ('peer', 'sensor', 'grade', 'proto', 'band')
FIELD = {"peer": "peer", "sensor": "sensor", "grade": "grade", "proto": "proto"}
CONF_BANDS = (40, 70, 90)
HEADER = b"HPX1"


def band_of(value):
    """Bucket the effort reading into one of ``g0``..``g3``."""
    for position, edge in enumerate(CONF_BANDS):
        if value < edge:
            return "g" + str(position)
    return "g3"


def key_of(family, record):
    """Value of ``family`` for a canonical record."""
    if family == "band":
        return band_of(record["effort"])
    return record[FIELD[family]]


class Index:
    """Counters keyed by ``(family, value)`` plus the rows they came from."""

    def __init__(self):
        self._stats = {}
        self.records = []
        self._version = 0
        self._rows = 0
        self._positives = 0

    @property
    def version(self):
        return self._version

    def add(self, record, meter=None):
        try:
            row = normalize_record(record)
        except Rejected:
            return
        self.records.append(row)
        self._version += 1
        self._rows += 1
        self._positives += row["hostile"]
        for family in FAMILIES:
            bump(meter, "index_ops")
            value = key_of(family, row)
            cell = self._stats.get((family, value))
            if cell is None:
                cell = [0, 0]
                self._stats[(family, value)] = cell
            cell[0] += 1
            cell[1] += row["hostile"]

    def examine(self, family, value, meter=None):
        bump(meter, "index_probes")
        cell = self._stats.get((family, value))
        if cell is None:
            return {"n": 0, "f": 0}
        return {"n": int(cell[0]), "f": int(cell[1])}

    def prior(self):
        if self._rows == 0:
            return 0.15
        return (self._positives + 1.0) / (self._rows + 2.0)

    def totals(self):
        return {"n": self._rows, "f": self._positives}

    def entries(self):
        return len(self._stats)

    def keys(self):
        return list(self._stats)

    def dump(self, meter=None):
        grouped = {}
        for (family, value), cell in self._stats.items():
            grouped.setdefault(family, {})[value] = [int(cell[0]), int(cell[1])]
        payload = {"cells": grouped}
        return HEADER + json.dumps(payload, ensure_ascii=False, sort_keys=True,
                                   separators=(",", ":")).encode("utf-8")

    @classmethod
    def load(cls, data):
        if not data.startswith(HEADER):
            raise ValueError("bad index header")
        payload = json.loads(data[len(HEADER):].decode("utf-8"))
        instance = cls()
        cells = payload.get("cells", {})
        for family, values in cells.items():
            for value, (n, f) in values.items():
                instance._stats[(family, value)] = [int(n), int(f)]
                instance._rows += int(n)
                instance._positives += int(f)
        instance._rows //= len(FAMILIES) if FAMILIES else 1
        instance._positives //= len(FAMILIES) if FAMILIES else 1
        return instance
