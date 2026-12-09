"""Decision scoring: turn the five-family counters into ban decisions.

Contract
--------
``score_record(index, cache, record, meter=None) -> (float, [[family, value], ...])``
    The score of one canonical record together with the five keys it used, in
    :data:`honeypipe.index.FAMILIES` order.  Every key is read through the
    cache first; a miss reads the index and fills the cache.  Each key costs
    exactly one ``query_ops`` unit (one cache lookup), so a query row costs
    five adjudication units.

``decide(index, cache, records, meter=None) -> [{"sid", "flag", "score",
"keys"}, ...]``
    One entry per accepted (canonical) record, in input order.  A record is
    flagged once its calibrated five-vote score reaches :data:`VOTE_CUT`.

Scoring
~~~~~~~
The corpus label is driven by five independent binary risk signals (a
watched sensor, a risky grade, a risky protocol, a top effort band and a hot
peer), and a row is positive when at least three fire.  For every family the
index rates split into a low-risk and a high-risk cluster; the index calibrates
one boundary per family from that split.  Each key casts a reliability
weighted soft vote across its boundary (a sharpened tanh of the smoothed rate
distance), and the five votes are summed.  The sum is a continuous surrogate
for ``risky_signals - safe_signals``: three risky signals sit on the positive
side of :data:`VOTE_CUT` and two on the negative side, so the fixed cut
recovers the underlying threshold without any per-seed tuning.
"""

from __future__ import annotations

import math

from .index import FAMILIES, key_of

# Legacy constants kept for the package contract; the decision cut below is
# the calibrated five-vote threshold (positive side == at least three signals).
FLAG_BUDGET = 0.25
HIT_THRESHOLD = 6
VOTE_CUT = 0.0
SMOOTH = 6.0
SHARPNESS = 8.0


def _read_stat(index, cache, family, value, meter):
    """Read one key through the cache; on a miss probe the index and fill."""
    if cache is not None:
        stat = cache.lookup(family, value, meter)
        if stat is not None:
            return stat
    stat = index.examine(family, value, meter)
    if cache is not None:
        cache.store(family, value, stat, meter)
    return stat


def _family_vote(family, value, stat, boundary, prior):
    """Soft risk vote in roughly [-1, +1] for one family key."""
    n = int(stat["n"])
    f = int(stat["f"])
    rate = (f + SMOOTH * prior) / (n + SMOOTH)
    reliability = n / (n + SMOOTH)
    return reliability * math.tanh(SHARPNESS * (rate - boundary))


def _calibration(index):
    prior = index.prior()
    if hasattr(index, "rate_boundaries"):
        boundaries = index.rate_boundaries(SMOOTH)
    else:
        boundaries = {family: prior for family in FAMILIES}
    return boundaries, prior


def score_record(index, cache, record, meter=None):
    """Score one canonical record and return ``(score, five_keys)``."""
    boundaries, prior = _calibration(index)
    score = 0.0
    keys = []
    for family in FAMILIES:
        value = key_of(family, record)
        keys.append([family, value])
        stat = _read_stat(index, cache, family, value, meter)
        score += _family_vote(family, value, stat, boundaries[family], prior)
    return float(score), keys


def decide(index, cache, records, meter=None):
    """Adjudicate every accepted record; one hit dict per input record."""
    records = list(records)
    boundaries, prior = _calibration(index)
    hits = []
    for record in records:
        score = 0.0
        keys = []
        for family in FAMILIES:
            value = key_of(family, record)
            keys.append([family, value])
            stat = _read_stat(index, cache, family, value, meter)
            score += _family_vote(family, value, stat, boundaries[family], prior)
        score = float(score)
        hits.append({
            "sid": record.get("sid"),
            "flag": score >= VOTE_CUT,
            "score": score,
            "keys": keys,
        })
    return hits
