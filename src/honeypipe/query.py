"""Decision scoring: decide which observations are worth a hit.

Contract
--------
``score_record(index, cache, record, meter=None) -> (float, [[family, value], ...])``
    The score of one canonical record together with the five keys it used.

``decide(index, cache, records, meter=None) -> [{"sid", "flag", "score",
"keys"}, ...]``
    One entry per valid input record; rows that do not normalise are skipped
    and counted under ``queries_rejected``.  A record is flagged once its
    score reaches the calibrated threshold.

The model behind the score is a two-group mixture per family: every value of
a family is either routine or watched, and the positive rate of the cohort is
driven by how many watched attributes a row carries.  Each family is fitted
with a short EM over its counters, giving every key a soft watched weight in
[0, 1]; a record scores the sum of its five weights.  The flag threshold is
calibrated on the ingested rows themselves — the cut that maximises F1 over
the cohort — so the decision adapts to the noise level of the feed instead of
depending on a fixed constant.

Reads go through the cache: the per-key counters a weight is computed from
are fetched read-through, so a repeat key never touches the index twice and
the store stays in step with the table.  Each scored record is charged three
units.
"""

from __future__ import annotations

import math

from .index import FAMILIES, key_of
from .ingest import Rejected, bump, normalize_record

ALPHA = 8.0
EM_ROUNDS = 10
QUERY_COST = 3
NEUTRAL_WEIGHT = 0.5


def _smoothed(n, f, prior):
    return (f + ALPHA * prior) / (n + ALPHA)


def _fit_family(cells, prior):
    """EM two-group fit over one family's ``(value, n, f)`` cells.

    Returns the midpoint between the routine and watched group rates, or
    ``None`` when the family has too few values to split.
    """
    if len(cells) < 2:
        return None
    items = sorted(cells, key=lambda cell: _smoothed(cell[1], cell[2], prior))
    best = None
    for cut in range(1, len(items)):
        low, high = items[:cut], items[cut:]
        n_low = sum(cell[1] for cell in low)
        f_low = sum(cell[2] for cell in low)
        n_high = sum(cell[1] for cell in high)
        f_high = sum(cell[2] for cell in high)
        r_low = _smoothed(n_low, f_low, prior)
        r_high = _smoothed(n_high, f_high, prior)
        separation = (r_high - r_low) * math.sqrt(n_low * n_high / (n_low + n_high))
        if best is None or separation > best[0]:
            best = (separation, r_low, r_high)
    _, r_low, r_high = best
    mid = (r_low + r_high) / 2.0
    for _round in range(EM_ROUNDS):
        n_low = f_low = n_high = f_high = 0.0
        for _value, n, f in items:
            weight = _weight(n, f, mid, prior)
            n_low += (1.0 - weight) * n
            f_low += (1.0 - weight) * f
            n_high += weight * n
            f_high += weight * f
        r_low = _smoothed(n_low, f_low, prior) if n_low > 0 else prior
        r_high = _smoothed(n_high, f_high, prior) if n_high > 0 else prior
        if r_high < r_low:
            r_low, r_high = r_high, r_low
        mid = (r_low + r_high) / 2.0
    return mid


def _weight(n, f, mid, prior):
    """Soft watched weight of one key given its counters and the family mid."""
    rate = _smoothed(n, f, prior)
    sd = math.sqrt(max(rate * (1.0 - rate), 1e-4) / (n + ALPHA))
    return 0.5 * (1.0 + math.erf((rate - mid) / (sd * math.sqrt(2.0))))


def _fit(index):
    """Family midpoints and flag threshold for the index's current version."""
    prior = index.prior()
    cells = {family: [] for family in FAMILIES}
    for family, value in index.keys():
        stat = index.examine(family, value)
        cells[family].append((value, stat["n"], stat["f"]))
    mids = {family: _fit_family(cells[family], prior) for family in FAMILIES}
    threshold = _calibrate(index, mids, prior)
    return {"version": index.version, "mids": mids, "prior": prior,
            "threshold": threshold}


def _model(index, cache):
    fitted = getattr(cache, "_fitted", None)
    if fitted is None or fitted["version"] != index.version:
        fitted = _fit(index)
        cache._fitted = fitted
    return fitted


def _calibrate(index, mids, prior):
    """Flag threshold maximising F1 over the ingested rows."""
    records = getattr(index, "records", [])
    if not records:
        return None
    scored = []
    for row in records:
        total = 0.0
        for family in FAMILIES:
            mid = mids[family]
            if mid is None:
                total += NEUTRAL_WEIGHT
                continue
            stat = index.examine(family, key_of(family, row))
            total += _weight(stat["n"], stat["f"], mid, prior)
        scored.append((total, 1 if row["hostile"] == 1 else 0))
    scored.sort(key=lambda item: -item[0])
    positives = sum(label for _, label in scored)
    tp = fp = 0
    best_f1 = -1.0
    threshold = None
    previous = None
    for score, label in scored:
        if previous is not None and score != previous:
            f1 = 2.0 * tp / (2.0 * tp + fp + (positives - tp)) if (2 * tp + fp + positives - tp) else 0.0
            if f1 > best_f1:
                best_f1 = f1
                threshold = (score + previous) / 2.0
        if label:
            tp += 1
        else:
            fp += 1
        previous = score
    f1 = 2.0 * tp / (2.0 * tp + fp + (positives - tp)) if (2 * tp + fp + positives - tp) else 0.0
    if threshold is None or f1 > best_f1:
        threshold = previous - 1e-9
    return threshold


def score_record(index, cache, record, meter=None):
    """Score one canonical record against the cached counters."""
    bump(meter, "query_ops", QUERY_COST)
    model = _model(index, cache)
    mids = model["mids"]
    prior = model["prior"]
    score = 0.0
    keys = []
    for family in FAMILIES:
        value = key_of(family, record)
        keys.append([family, value])
        stat = cache.lookup(family, value, meter)
        if stat is None:
            stat = index.examine(family, value, meter)
            cache.store(family, value, stat)
        mid = mids[family]
        if mid is None:
            score += NEUTRAL_WEIGHT
        else:
            score += _weight(stat["n"], stat["f"], mid, prior)
    return score, keys


def decide(index, cache, records, meter=None):
    """Flag every valid record whose cohort looks positive enough."""
    model = _model(index, cache)
    threshold = model["threshold"]
    hits = []
    for raw in records:
        try:
            record = normalize_record(raw)
        except Rejected:
            bump(meter, "queries_rejected")
            continue
        score, keys = score_record(index, cache, record, meter)
        hits.append({"sid": record["sid"],
                     "flag": threshold is not None and score >= threshold,
                     "score": score, "keys": keys})
    return hits
