"""Reporting: fold decisions and counters into one summary mapping.

Contract
--------
``FIELDS``
    The complete 22-name result-sheet tuple.  :func:`build` always carries
    every name in :data:`FIELDS`; the pipeline additionally adds ``bytes``
    (the snapshot length).

``build(hits, truth=None, metrics=None) -> dict``
    ``truth`` maps ``sid`` to ``0``/``1``; ``metrics`` is the pipeline counter
    mapping.  The ``digest`` covers the decisions in ``sid`` order so two runs
    over the same rows agree regardless of the order the rows arrived in.

``consistent(summary) -> bool``
    Headline counts and ratios add up (used by the acceptance checks).

``render(summary) -> str``
    One line per field, stable given the same mapping.
"""

from __future__ import annotations

import hashlib

FIELDS = (
    "rows_seen", "accepted", "rejected",
    "queries_seen", "queries_answered", "queries_rejected",
    "flagged", "true_positives", "false_positives", "false_negatives",
    "true_negatives", "recall", "precision", "f1",
    "ingest_ops", "index_ops", "query_ops",
    "cache_hits", "cache_misses", "index_probes",
    "entries", "digest",
)


def _ratio(numerator, denominator):
    return float(numerator) / denominator if denominator else 0.0


def build(hits, truth=None, metrics=None):
    """Build the operational summary for ``hits``."""
    metrics = metrics or {}
    ordered = sorted(hits, key=lambda hit: str(hit.get("sid", "")))
    digest = hashlib.sha256(
        "|".join("%s:%d" % (hit.get("sid"), 1 if hit.get("flag") else 0)
                 for hit in ordered).encode("utf-8")
    ).hexdigest()

    flagged = tp = fp = fn = tn = 0
    for hit in ordered:
        got = bool(hit.get("flag"))
        if got:
            flagged += 1
        if truth is None:
            continue
        wanted = int(bool(truth.get(hit.get("sid"), 0)))
        if got and wanted:
            tp += 1
        elif got:
            fp += 1
        elif wanted:
            fn += 1
        else:
            tn += 1

    if truth is None:
        recall = precision = f1 = 0.0
    else:
        recall = _ratio(tp, tp + fn)
        precision = _ratio(tp, tp + fp)
        f1 = 0.0 if recall + precision == 0.0 else 2.0 * recall * precision / (recall + precision)

    def metric(name):
        return int(metrics.get(name, 0) or 0)

    return {
        "rows_seen": metric("rows_seen"),
        "accepted": metric("accepted"),
        "rejected": metric("rejected"),
        "queries_seen": metric("queries_seen"),
        "queries_answered": metric("queries_answered"),
        "queries_rejected": metric("queries_rejected"),
        "flagged": flagged,
        "true_positives": tp,
        "false_positives": fp,
        "false_negatives": fn,
        "true_negatives": tn,
        "recall": recall,
        "precision": precision,
        "f1": f1,
        "ingest_ops": metric("ingest_ops"),
        "index_ops": metric("index_ops"),
        "query_ops": metric("query_ops"),
        "cache_hits": metric("cache_hits"),
        "cache_misses": metric("cache_misses"),
        "index_probes": metric("index_probes"),
        "entries": metric("entries"),
        "digest": digest,
        "bytes": metric("bytes"),
    }


def consistent(summary):
    """Check the headline counts add up and the ratios match the confusion."""
    return all([
        int(summary.get("flagged", 0))
        == int(summary.get("true_positives", 0)) + int(summary.get("false_positives", 0)),
        int(summary.get("rows_seen", 0))
        == int(summary.get("accepted", 0)) + int(summary.get("rejected", 0)),
        int(summary.get("queries_seen", 0))
        == int(summary.get("queries_answered", 0)) + int(summary.get("queries_rejected", 0)),
        abs(float(summary.get("recall", 0.0))
            - _ratio(int(summary.get("true_positives", 0)),
                     int(summary.get("true_positives", 0))
                     + int(summary.get("false_negatives", 0)))) <= 1e-9,
        abs(float(summary.get("precision", 0.0))
            - _ratio(int(summary.get("true_positives", 0)),
                     int(summary.get("true_positives", 0))
                     + int(summary.get("false_positives", 0)))) <= 1e-9,
    ])


def render(summary):
    """Render a summary as stable one-line-per-field text."""
    return "\n".join("%s=%s" % (name, summary.get(name)) for name in sorted(summary))
