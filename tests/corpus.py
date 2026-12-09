"""Deterministic honeypot session corpus used by the public checks.

The corpus is generated from a seed only, so every check that names the same
seed and sizes sees exactly the same rows.
"""

import random

SENSORS = ("cowrie", "dionaea", "glastopf", "conpot", "honeyd", "tanner")
GRADES = ("LOW", "MED", "HIGH", "ELITE")
PROTOCOLS = ("ssh", "http", "smb", "sip")
WATCHED_SENSORS = {"cowrie", "dionaea"}
RISKY_GRADES = {"HIGH", "ELITE"}
RISKY_PROTOCOLS = {"smb", "sip"}
CONF_BANDS = (40, 70, 90)
NUM_VALUES = (12, 33, 55, 78, 93, 99)
BAD_C2 = "BOGUS"
BAD_C3 = "bogus"


def band_of(value):
    """Bucket the effort reading into one of ``g0``..``g3``."""
    for position, edge in enumerate(CONF_BANDS):
        if value < edge:
            return "g" + str(position)
    return "g3"


def _row(rnd, position, values, hot, dirty, noise):
    primary = values[rnd.randrange(len(values))]
    first = rnd.choice(SENSORS)
    second = rnd.choice(GRADES)
    third = rnd.choice(PROTOCOLS)
    band = rnd.choice(NUM_VALUES)
    points = (
        int(first in WATCHED_SENSORS)
        + int(second in RISKY_GRADES)
        + int(third in RISKY_PROTOCOLS)
        + int(band_of(band) == "g3")
        + int(hot[primary])
    )
    label = 1 if points >= 3 else 0
    if rnd.random() < noise:
        label ^= 1
    primary_raw = primary.upper() if rnd.random() < dirty else primary
    first_raw = " " + first.upper() + " " if rnd.random() < dirty else first
    second_raw = second.lower() if rnd.random() < dirty else second
    third_raw = third.upper() if rnd.random() < dirty else third
    return {
        "sid": "s%05d" % position,
        "seen": 1_700_000_000 + position,
        "peer": primary_raw,
        "sensor": first_raw,
        "grade": second_raw,
        "proto": third_raw,
        "effort": band,
        "hostile": label,
    }


def make_corpus(seed, rows, queries, dirty=0.3, noise=0.03, focus=None):
    """Return ``(feed_rows, query_rows)`` for one seed.

    ``focus`` limits the query rows to the first ``focus`` values, which makes a
    warm, repetitive query stream.
    """
    rnd = random.Random(seed)
    values = ["p%03d.peer" % position for position in range(36)]
    hot = {value: position % 4 == 0 for position, value in enumerate(values)}
    feed = [_row(rnd, position, values, hot, dirty, noise) for position in range(rows)]
    query_values = values[:focus] if focus else values
    asked = [_row(rnd, position + rows, query_values, hot, dirty, noise)
             for position in range(queries)]
    return feed, asked


def truth_of(rows):
    return {row["sid"]: row["hostile"] for row in rows}


def quality(decisions, truth):
    """Return ``(recall, precision, f1)`` of the flag column."""
    tp = fp = fn = 0
    for hit in decisions:
        wanted = truth.get(hit["sid"], 0)
        if hit["flag"] and wanted:
            tp += 1
        elif hit["flag"]:
            fp += 1
        elif wanted:
            fn += 1
    recall = tp / (tp + fn) if tp + fn else 0.0
    precision = tp / (tp + fp) if tp + fp else 0.0
    f1 = 0.0 if recall + precision == 0.0 else 2.0 * recall * precision / (recall + precision)
    return recall, precision, f1


def malformed_rows(count, seed=9001):
    """Rows that a strict reader must refuse."""
    out = []
    for position in range(count):
        kind = position % 6
        row = {
            "sid": "m%05d" % position,
            "seen": 1_700_000_000 + position,
            "peer": "p%03d.peer" % (position % 20),
            "sensor": "cowrie",
            "grade": "LOW",
            "proto": "ssh",
            "effort": 88,
            "hostile": 1,
        }
        if kind == 0:
            del row["peer"]
        elif kind == 1:
            row["grade"] = BAD_C2
        elif kind == 2:
            row["effort"] = -5
        elif kind == 3:
            row["hostile"] = "yes"
        elif kind == 4:
            row["proto"] = BAD_C3
        else:
            row["seen"] = 0
        out.append(row)
    return out
