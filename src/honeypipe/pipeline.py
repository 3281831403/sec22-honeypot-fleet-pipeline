"""Pipeline: the entry point that wires intake, index, cache, query, report.

Contract
--------
``Pipeline()``
    Empty model.

``Pipeline.ingest(rows) -> {"accepted": int, "rejected": int}``
    Normalises a batch and folds the accepted observations into the index.
    Refused rows are counted and leave no state behind.

``Pipeline.query(rows) -> [hit, ...]``
    Answers one decision per valid query row; invalid rows are skipped.

``Pipeline.snapshot() -> bytes``
    One byte string for the whole model state, independent of row order.

``Pipeline.metrics() -> dict``
    Counter mapping.

``Pipeline.report(truth=None) -> dict``
    :func:`honeypipe.report.build` over the last decisions, plus the snapshot
    size under ``bytes``.

``run(rows, queries, truth=None) -> {"decisions", "report", "snapshot",
"bytes"}``
    One-shot helper used by the checks and by ``tools/bench.py``.

Intake is validated once up front so a bad batch is visible before anything is
stored, and only the accepted rows are folded into the index.  The snapshot
carries the sorted counter cells, so a reader can rebuild the whole model and
two runs over the same rows always agree byte for byte.
"""

from __future__ import annotations

from . import cache as cache_module
from . import index as index_module
from . import ingest
from . import query as query_module
from . import report as report_module

HEADER = b"HPP1"


class Pipeline:
    """Model state for one honeypot session corpus."""

    def __init__(self):
        self._index = index_module.Index()
        self._cache = cache_module.Cache(self._index)
        self._meter = {}
        self._hits = []

    @property
    def index(self):
        return self._index

    @property
    def cache(self):
        return self._cache

    def ingest(self, rows):
        rows = list(rows)
        batch = ingest.ingest_batch(rows, self._meter)
        for record in batch["accepted"]:
            self._index.add(record, self._meter)
        ingest.bump(self._meter, "rows_seen", len(rows))
        ingest.bump(self._meter, "accepted", len(batch["accepted"]))
        ingest.bump(self._meter, "rejected", len(batch["rejected"]))
        return {"accepted": len(batch["accepted"]), "rejected": len(batch["rejected"])}

    def query(self, rows):
        rows = list(rows)
        self._hits = query_module.decide(self._index, self._cache, rows, self._meter)
        ingest.bump(self._meter, "queries_seen", len(rows))
        ingest.bump(self._meter, "queries_answered", len(self._hits))
        return self._hits

    def metrics(self):
        return dict(self._meter)

    def snapshot(self):
        return self._index.dump()

    def report(self, truth=None):
        meter = dict(self._meter)
        meter["entries"] = self._index.entries()
        summary = report_module.build(self._hits, truth, meter)
        summary["bytes"] = len(self.snapshot())
        return summary


def run(rows, queries, truth=None):
    """Ingest a honeypot session batch, answer the queries and summarise one run."""
    pipe = Pipeline()
    pipe.ingest(rows)
    hits = pipe.query(queries)
    snapshot = pipe.snapshot()
    summary = pipe.report(truth)
    return {"decisions": hits, "report": summary, "snapshot": snapshot, "bytes": len(snapshot)}
