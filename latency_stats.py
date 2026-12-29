#!/usr/bin/env python3
"""Summarize nonnegative finite duration_ms values in a JSON Lines stream."""
import argparse
import json
import math
from pathlib import Path
import sys


def nearest_rank(values, percentile):
    """Percentile = sorted value at rank ceil(p*n), indexed from one."""
    return values[math.ceil(percentile * len(values) / 100) - 1]


def summarize(stream):
    values = []
    invalid, blank = 0, 0
    for line in stream:
        if not line.strip():
            blank += 1
            continue
        try:
            record = json.loads(line)
            duration = record["duration_ms"]
            if (isinstance(duration, bool) or not isinstance(duration, (int, float))
                    or not math.isfinite(duration) or duration < 0):
                raise ValueError("invalid duration_ms")
            values.append(duration)
        except (ValueError, KeyError, TypeError, OverflowError):
            invalid += 1
    values.sort()
    result = {"valid": len(values), "invalid": invalid, "blank": blank,
              "min_ms": None, "max_ms": None, "p50_ms": None, "p95_ms": None}
    if values:
        result.update(min_ms=values[0], max_ms=values[-1],
                      p50_ms=nearest_rank(values, 50),
                      p95_ms=nearest_rank(values, 95))
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", help="JSONL file or '-' for standard input")
    args = parser.parse_args()
    try:
        if args.input == "-":
            result = summarize(sys.stdin)
        else:
            with Path(args.input).open(encoding="utf-8") as f:
                result = summarize(f)
        print(json.dumps(result, indent=2, allow_nan=False))
        return int(not result["valid"] or bool(result["invalid"]))
    except (OSError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
