"""Attribute counters over the accepted honeypot session rows.

Contract
--------
``FAMILIES``
    Ordered tuple of the five attribute families:
    ``(peer, sensor, grade, proto, band)``.  Their full canonical vocabulary
    is exactly 54 keys for the deterministic corpus (36 peers + 6 sensors +
    4 grades + 4 protocols + 4 effort bands).

``band_of(effort) -> str`` and ``key_of(family, record) -> str``
    Map a canonical observation to the value used for one family.

``Index.add(record, meter=None) -> None``
    Fold one row into every family counter.  Charges ``index_ops`` by one
    unit per indexed family (five units per record).  Raw dirty rows are
    canonicalised again before folding, so callers may pass either raw or
    canonical mappings.

``Index.examine(family, value, meter=None) -> {"n": int, "f": int}``
    Sighting and positive (ban) counts for one key; ``{"n": 0, "f": 0}`` when
    the key was never seen.  Returns a fresh mapping.  With a meter supplied
    one ``index_probes`` unit is charged.

``Index.prior() -> float``
    The observed positive rate the model starts from (``0.15`` while empty,
    clamped to ``[0.02, 0.6]``).

``Index.rate_boundaries(smooth=6.0) -> dict``
    One low/high risk boundary per family, found by a deterministic 1-D
    two-cluster split of the smoothed key rates.  Pure model calibration; it
    does not touch the query meter.

``Index.entries() -> int`` and ``Index.keys() -> list``
    Current footprint and the sorted ``(family, value)`` keys.

``Index.dump() -> bytes`` / ``Index.load(data) -> Index``
    Compact canonical encoding of the counters only (no row bodies).  Keys are
    written in fixed family order and sorted value order, so the bytes are
    independent of the order records were added and
    ``Index.load(dump()).dump() == dump()``.
"""

from __future__ import annotations

from .ingest import Rejected, bump, normalize_record

FAMILIES = ('peer', 'sensor', 'grade', 'proto', 'band')
# The build set is the complete five-family vocabulary; the old two-family
# partial fold is what left the model unable to rank the full signal set.
BUILD_FAMILIES = FAMILIES
FIELD = {"peer": "peer", "sensor": "sensor", "grade": "grade", "proto": "proto"}
CONF_BANDS = (40, 70, 90)
HEADER = b"HPX1"
# Also accept a Pipeline snapshot header when a reader feeds the whole
# snapshot straight back into :meth:`load`.
ACCEPTED_HEADERS = (HEADER, b"HPP1")
EMPTY_PRIOR = 0.15
RATE_SMOOTH = 6.0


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


def _encode_varint(value):
    out = bytearray()
    while value > 0x7F:
        out.append((value & 0x7F) | 0x80)
        value >>= 7
    out.append(value)
    return bytes(out)


def _decode_varint(data, position):
    result = 0
    shift = 0
    while True:
        byte = data[position]
        position += 1
        result |= (byte & 0x7F) << shift
        if not (byte & 0x80):
            return result, position
        shift += 7


class Index:
    """Counters keyed by ``(family, value)`` plus the folded row list."""

    def __init__(self):
        self._stats = {}
        self._total_n = 0
        self._total_f = 0
        self._version = 0
        self.records = []

    @property
    def version(self):
        """Monotonic generation bumped whenever a record is folded in."""
        return self._version

    def add(self, record, meter=None):
        # Pipeline feeds canonical records; direct callers may pass raw dirty
        # rows.  Normalisation without a meter never touches ingest counters.
        try:
            row = normalize_record(record)
        except Rejected:
            return
        label = int(row["hostile"])
        self.records.append(row)
        for family in FAMILIES:
            bump(meter, "index_ops")
            value = key_of(family, row)
            cell = self._stats.get((family, value))
            if cell is None:
                cell = [0, 0]
                self._stats[(family, value)] = cell
            cell[0] += 1
            cell[1] += label
        self._total_n += 1
        self._total_f += label
        self._version += 1

    def examine(self, family, value, meter=None):
        """Return a fresh ``{"n": int, "f": int}`` for one key."""
        bump(meter, "index_probes")
        cell = self._stats.get((family, value))
        if cell is None:
            return {"n": 0, "f": 0}
        return {"n": int(cell[0]), "f": int(cell[1])}

    def prior(self):
        """Observed positive rate, clamped; the empty model starts at 0.15."""
        if self._total_n == 0:
            return EMPTY_PRIOR
        rate = float(self._total_f) / self._total_n
        return min(0.6, max(0.02, rate))

    def rate_boundaries(self, smooth=RATE_SMOOTH):
        """Per-family low/high split of smoothed key rates.

        A deterministic one-dimensional two-cluster split (k-means seeded at
        the min/max rates) is more stable than the widest single gap when a
        family carries a larger vocabulary (the 36 peer values).  The
        returned boundary is the midpoint of the two cluster centroids.
        """
        prior = self.prior()
        boundaries = {}
        for family in FAMILIES:
            rates = sorted(
                (cell[1] + smooth * prior) / (cell[0] + smooth)
                for (fam, _value), cell in self._stats.items()
                if fam == family
            )
            if len(rates) < 2:
                boundaries[family] = prior
                continue
            low, high = rates[0], rates[-1]
            center_low, center_high = low, high
            for _ in range(30):
                group_low = [r for r in rates
                             if abs(r - center_low) <= abs(r - center_high)]
                group_high = [r for r in rates
                              if abs(r - center_high) < abs(r - center_low)]
                new_low = sum(group_low) / len(group_low) if group_low else center_low
                new_high = sum(group_high) / len(group_high) if group_high else center_high
                if (abs(new_low - center_low) < 1e-12
                        and abs(new_high - center_high) < 1e-12):
                    center_low, center_high = new_low, new_high
                    break
                center_low, center_high = new_low, new_high
            boundaries[family] = 0.5 * (center_low + center_high)
        return boundaries

    def entries(self):
        return len(self._stats)

    def keys(self):
        return sorted(self._stats)

    def payload(self):
        """Canonical order-independent compact encoding without the header."""
        family_id = {family: position for position, family in enumerate(FAMILIES)}
        cells = sorted(self._stats.items(),
                       key=lambda item: (family_id[item[0][0]], item[0][1]))
        parts = [_encode_varint(self._total_n),
                 _encode_varint(self._total_f),
                 _encode_varint(len(cells))]
        for (family, value), cell in cells:
            raw = value.encode("utf-8")
            parts.append(bytes([family_id[family]]))
            parts.append(_encode_varint(len(raw)))
            parts.append(raw)
            parts.append(_encode_varint(int(cell[0])))
            parts.append(_encode_varint(int(cell[1])))
        return b"".join(parts)

    def dump(self, meter=None):
        return HEADER + self.payload()

    @classmethod
    def load(cls, data):
        if not isinstance(data, (bytes, bytearray)):
            raise ValueError("bad index data")
        data = bytes(data)
        header = next((h for h in ACCEPTED_HEADERS if data.startswith(h)), None)
        if header is None:
            raise ValueError("bad index header")
        position = len(header)
        total_n, position = _decode_varint(data, position)
        total_f, position = _decode_varint(data, position)
        count, position = _decode_varint(data, position)
        instance = cls()
        instance._total_n = total_n
        instance._total_f = total_f
        for _ in range(count):
            family_id = data[position]
            position += 1
            family = FAMILIES[family_id]
            length, position = _decode_varint(data, position)
            value = data[position:position + length].decode("utf-8")
            position += length
            n, position = _decode_varint(data, position)
            f, position = _decode_varint(data, position)
            instance._stats[(family, value)] = [n, f]
        # A loaded table is one current generation; cache slots stamped from
        # it are considered fresh until the next fold.
        instance._version = 1
        return instance
