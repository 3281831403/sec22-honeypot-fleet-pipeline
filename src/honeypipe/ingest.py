"""Intake: turn raw honeypot session rows into canonical observations.

Contract
--------
``SCHEMA``
    The canonical key tuple, in order: ``sid`` (str), ``seen`` (int seconds),
    ``peer`` (str), ``sensor`` (str), ``grade`` (str), ``proto`` (str),
    ``effort`` (int 0..100), ``hostile`` (int 0/1).  ``SENSORS``, ``GRADES`` and
    ``PROTOCOLS`` are the accepted code sets.

``normalize_record(raw, meter=None) -> dict``
    Returns a fresh mapping with exactly the keys in :data:`SCHEMA`, with text
    fields trimmed and folded to their canonical case.  Raises
    :class:`Rejected` for a row that is not a mapping, that is missing a key,
    or that carries a value outside the accepted set or range.

``ingest_batch(rows, meter=None) -> {"accepted": [record, ...],
"rejected": [{"index": int, "reason": str}, ...]}``
    Normalises every row once and keeps the ones that pass every check.

Intake is strict: a row that cannot be canonicalised is refused whole and
never reaches the index.  Each accepted row is charged three units because
shape, type and value are looked at separately; a refused row is dropped
before it can cost anything.
"""

from __future__ import annotations

SCHEMA = ('sid', 'seen', 'peer', 'sensor', 'grade', 'proto', 'effort', 'hostile')
SENSORS = frozenset({"cowrie", "dionaea", "glastopf", "conpot", "honeyd", "tanner"})
GRADES = frozenset({"LOW", "MED", "HIGH", "ELITE"})
PROTOCOLS = frozenset({"ssh", "http", "smb", "sip"})
MAX_BAND = 100
MAX_SEEN = 4_102_444_800
MAX_TEXT = 64
ROW_COST = 3


class Rejected(ValueError):
    """Raised when a raw row cannot be turned into a canonical observation."""


def bump(meter, key, n=1):
    """Add ``n`` to ``meter[key]`` when a meter is supplied."""
    if meter is not None:
        meter[key] = meter.get(key, 0) + n


def _clean_text(value, name):
    if not isinstance(value, str):
        raise Rejected("bad:" + name)
    text = value.strip()
    if not text or len(text) > MAX_TEXT:
        raise Rejected("bad:" + name)
    return text


def _clean_int(value, name, low, high):
    if isinstance(value, bool) or not isinstance(value, int):
        raise Rejected("bad:" + name)
    if value < low or value > high:
        raise Rejected("bad:" + name)
    return value


def _clean_code(value, name, accepted, case):
    text = _clean_text(value, name)
    text = text.lower() if case == "lower" else text.upper()
    if text not in accepted:
        raise Rejected("bad:" + name)
    return text


def normalize_record(raw, meter=None):
    """Check one raw row and return its canonical copy."""
    if not isinstance(raw, dict):
        raise Rejected("not-a-mapping")
    out = {}
    for name in SCHEMA:
        if name not in raw:
            raise Rejected("missing:" + name)
        value = raw[name]
        if name == "sid":
            out[name] = _clean_text(value, name)
        elif name == "seen":
            out[name] = _clean_int(value, name, 1, MAX_SEEN)
        elif name == "peer":
            out[name] = _clean_text(value, name).lower()
        elif name == "sensor":
            out[name] = _clean_code(value, name, SENSORS, "lower")
        elif name == "grade":
            out[name] = _clean_code(value, name, GRADES, "upper")
        elif name == "proto":
            out[name] = _clean_code(value, name, PROTOCOLS, "lower")
        elif name == "effort":
            out[name] = _clean_int(value, name, 0, MAX_BAND)
        else:
            out[name] = _clean_int(value, name, 0, 1)
    bump(meter, "ingest_ops", ROW_COST)
    return out


def ingest_batch(rows, meter=None):
    """Normalise a batch of raw rows, keeping the ones that parse."""
    accepted = []
    rejected = []
    for position, raw in enumerate(rows):
        try:
            accepted.append(normalize_record(raw, meter))
        except Rejected as exc:
            rejected.append({"index": position, "reason": str(exc)})
    return {"accepted": accepted, "rejected": rejected}
