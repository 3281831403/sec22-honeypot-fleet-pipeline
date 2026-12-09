"""Intake: turn raw honeypot session rows into canonical observations.

Contract
--------
``SCHEMA``
    The canonical key tuple, in order: ``sid`` (str), ``seen`` (int
    seconds), ``peer`` (str, lower-case token), ``sensor`` (lower-case code
    in :data:`SENSORS`), ``grade`` (upper-case code in :data:`GRADES`),
    ``proto`` (lower-case code in :data:`PROTOCOLS`), ``effort`` (int
    ``0..100``) and ``hostile`` (int ``0/1``).

``normalize_record(raw, meter=None) -> dict``
    Returns a fresh mapping with exactly the keys in :data:`SCHEMA` and with
    every text field canonicalised (trimmed and cased to its code set).
    Raises :class:`Rejected` for a row that cannot be canonicalised; the
    ``reason`` is ``"missing:<field>"`` or ``"bad:<field>"`` so each of the
    six anomaly classes has its own stable cause.

``ingest_batch(rows, meter=None) -> {"accepted": [record, ...],
"rejected": [{"index": int, "reason": str}, ...]}``
    Normalises every row once; refused rows are reported with their position
    and reason and never returned as accepted.

Cost model
----------
One ``ingest_ops`` unit is charged per schema field examined (the charge is
raised before the field is validated, so a row that fails early stops being
charged at the offending field).  A fully accepted row costs exactly eight
units; a refused row costs no more than the fields reached.  Query-side
normalisation reuses :func:`ingest_batch` without a meter, because parsing a
request is not ingestion work.
"""

from __future__ import annotations

SCHEMA = ('sid', 'seen', 'peer', 'sensor', 'grade', 'proto', 'effort', 'hostile')
SENSORS = frozenset({"cowrie", "dionaea", "glastopf", "conpot", "honeyd", "tanner"})
GRADES = frozenset({"LOW", "MED", "HIGH", "ELITE"})
PROTOCOLS = frozenset({"ssh", "http", "smb", "sip"})
MIN_EFFORT = 0
MAX_EFFORT = 100
MIN_SEEN = 1
MAX_SEEN = 4_102_444_800
MAX_TEXT = 64


class Rejected(ValueError):
    """Raised when a raw row cannot be turned into a canonical observation."""


def bump(meter, key, n=1):
    """Add ``n`` to ``meter[key]`` when a meter is supplied."""
    if meter is not None:
        meter[key] = meter.get(key, 0) + n


def _integer(value, low, high):
    """The int itself when it is a real int (never bool) inside range."""
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    if value < low or value > high:
        return None
    return value


def _text(value, case=None, allowed=None):
    """Trim/case a string and check length and an optional code set."""
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text or len(text) > MAX_TEXT:
        return None
    if case == "lower":
        text = text.lower()
    elif case == "upper":
        text = text.upper()
    if allowed is not None and text not in allowed:
        return None
    return text


def _canonical(name, value):
    """Validate and canonicalise one field; raise :class:`Rejected` on bad data."""
    if name == "sid":
        text = _text(value)
        if text is None:
            raise Rejected("bad:sid")
        return text
    if name == "seen":
        number = _integer(value, MIN_SEEN, MAX_SEEN)
        if number is None:
            raise Rejected("bad:seen")
        return number
    if name == "peer":
        text = _text(value, case="lower")
        if text is None:
            raise Rejected("bad:peer")
        return text
    if name == "sensor":
        text = _text(value, case="lower", allowed=SENSORS)
        if text is None:
            raise Rejected("bad:sensor")
        return text
    if name == "grade":
        text = _text(value, case="upper", allowed=GRADES)
        if text is None:
            raise Rejected("bad:grade")
        return text
    if name == "proto":
        text = _text(value, case="lower", allowed=PROTOCOLS)
        if text is None:
            raise Rejected("bad:proto")
        return text
    if name == "effort":
        number = _integer(value, MIN_EFFORT, MAX_EFFORT)
        if number is None:
            raise Rejected("bad:effort")
        return number
    if name == "hostile":
        number = _integer(value, 0, 1)
        if number is None:
            raise Rejected("bad:hostile")
        return number
    raise Rejected("bad:" + name)


def normalize_record(raw, meter=None):
    """Check the shape of one raw row field by field and return canonical form."""
    if not isinstance(raw, dict):
        bump(meter, "ingest_ops", len(SCHEMA))
        raise Rejected("not-a-mapping")
    out = {}
    for name in SCHEMA:
        bump(meter, "ingest_ops")
        if name not in raw:
            raise Rejected("missing:" + name)
        out[name] = _canonical(name, raw[name])
    return out


def ingest_batch(rows, meter=None):
    """Normalise a batch of raw rows, keeping the ones that parse.

    Returns ``{"accepted": [...canonical records...],
    "rejected": [{"index", "reason"}, ...]}`` in input order.
    """
    accepted = []
    rejected = []
    for position, raw in enumerate(rows):
        try:
            accepted.append(normalize_record(raw, meter))
        except Rejected as exc:
            rejected.append({"index": position, "reason": str(exc)})
    return {"accepted": accepted, "rejected": rejected}
