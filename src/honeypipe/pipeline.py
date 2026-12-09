"""Pipeline: the entry point that wires intake, index, cache, query, report.

Contract
--------
``Pipeline(cache_capacity=64)``
    Empty model.  The staging cache is bound to the index and may be sized
    explicitly (``0``/``1`` both retain a single resident).

``Pipeline.ingest(rows) -> {"accepted": int, "rejected": int}``
    Validates and canonicalises the batch once, folds only accepted records
    into the index and counts refusals.  Refused rows never touch the model,
    its key count or its snapshot.

``Pipeline.query(rows) -> [hit, ...]``
    Validates the request rows with the same strict intake rules, skips the
    malformed ones (counted as ``queries_rejected``) and answers one decision
    per accepted request in input order.

``Pipeline.snapshot() -> bytes``
    One deterministic byte string for the whole model state: the canonical
    sorted attribute counters only (the staging cache is transient).  Equal
    counter tables always yield equal bytes regardless of write order.

``Pipeline.metrics() -> dict``
    Counter mapping including the live ``entries`` count.

``Pipeline.report(truth=None) -> dict``
    :func:`honeypipe.report.build` over the last decisions, plus ``bytes``.

``run(rows, queries, truth=None) -> {"decisions", "report", "snapshot",
"bytes"}``
    One-shot helper used by the checks and by ``tools/bench.py``.
"""

from __future__ import annotations

from . import cache as cache_module
from . import index as index_module
from . import ingest
from . import query as query_module
from . import report as report_module

HEADER = b"HPP1"

_METER_KEYS = (
    "ingest_ops", "index_ops", "query_ops",
    "cache_hits", "cache_misses", "index_probes",
    "rows_seen", "accepted", "rejected",
    "queries_seen", "queries_answered", "queries_rejected",
)


class Pipeline:
    """Model state for one honeypot session corpus."""

    def __init__(self, cache_capacity=cache_module.DEFAULT_CAPACITY):
        self._index = index_module.Index()
        self._cache = cache_module.Cache(self._index, capacity=cache_capacity)
        self._meter = {key: 0 for key in _METER_KEYS}
        self._hits = []
        self._last_rejections = []

    @property
    def index(self):
        return self._index

    @property
    def cache(self):
        return self._cache

    def ingest(self, rows):
        rows = list(rows)
        ingest.bump(self._meter, "rows_seen", len(rows))
        batch = ingest.ingest_batch(rows, self._meter)
        for record in batch["accepted"]:
            self._index.add(record, self._meter)
        ingest.bump(self._meter, "accepted", len(batch["accepted"]))
        ingest.bump(self._meter, "rejected", len(batch["rejected"]))
        self._last_rejections = batch["rejected"]
        return {"accepted": len(batch["accepted"]),
                "rejected": len(batch["rejected"])}

    def query(self, rows):
        rows = list(rows)
        ingest.bump(self._meter, "queries_seen", len(rows))
        # Query validation reuses the strict schema but is not ingestion
        # work: no ingest meter is charged here.
        batch = ingest.ingest_batch(rows)
        ingest.bump(self._meter, "queries_rejected", len(batch["rejected"]))
        ingest.bump(self._meter, "queries_answered", len(batch["accepted"]))
        self._hits = query_module.decide(
            self._index, self._cache, batch["accepted"], self._meter)
        return self._hits

    def metrics(self):
        counters = dict(self._meter)
        counters["entries"] = self._index.entries()
        return counters

    def snapshot(self):
        # The snapshot is the canonical counter table; the header marks the
        # pipeline envelope and the payload is the index's order-independent
        # canonical encoding.
        return HEADER + self._index.payload()

    def report(self, truth=None):
        summary = report_module.build(self._hits, truth, self.metrics())
        summary["bytes"] = len(self.snapshot())
        return summary


def run(rows, queries, truth=None):
    """Ingest a honeypot session batch, answer the queries and summarise one run."""
    pipe = Pipeline()
    pipe.ingest(rows)
    hits = pipe.query(queries)
    snapshot = pipe.snapshot()
    summary = report_module.build(hits, truth, pipe.metrics())
    summary["bytes"] = len(snapshot)
    return {"decisions": hits, "report": summary,
            "snapshot": snapshot, "bytes": len(snapshot)}
