"""Brute-force oracle for the contracts in SEMANTICS.md."""

import math
from collections import Counter
from decimal import Decimal, localcontext
from fractions import Fraction
from itertools import zip_longest
from typing import NamedTuple


class Window(NamedTuple):
    offset: int
    chunk_size: int
    entropy: float
    has_partial: bool
    partial: bool | None


def scales(length, chunk, auto):
    requested = (32, 64, 128, 256) if auto else (chunk,)
    return sorted({min(size, length, 10 * 1024 * 1024) for size in requested}) if length else []


def cutoff(threshold, size, auto):
    return threshold / 8 * math.log2(min(size, 256)) if auto else threshold


def entropy_from_frequencies(frequencies, size):
    probabilities = [count / size for count in frequencies.values()]
    return math.fsum(-p * math.log2(p) for p in probabilities)


def entropy(data):
    return entropy_from_frequencies(Counter(data), len(data))


def exact_tie(frequencies, size, threshold, auto):
    base = min(size, 256) if auto else 2
    exponent = Fraction(float(threshold)) * size / (8 if auto else 1)
    degree = exponent.denominator
    if degree >= base.bit_length():
        return False
    root = next((value for value in range(2, base + 1) if value ** degree == base), None)
    if root is None:
        return False
    return size ** size == root ** exponent.numerator * math.prod(
        count ** count for count in frequencies.values()
    )


def matches(frequencies, size, entropy, threshold, auto):
    if not threshold:
        return True
    if len(frequencies) == 1:
        return False
    limit = cutoff(threshold, size, auto)
    if abs(entropy - limit) > 32 * max(math.ulp(entropy), math.ulp(limit)):
        return entropy >= limit
    if exact_tie(frequencies, size, threshold, auto):
        return True
    with localcontext() as ctx:
        ctx.prec = 85
        ln_two = Decimal(2).ln()
        probabilities = (Decimal(count) / size for count in frequencies.values())
        value = -sum(p * p.ln() for p in probabilities) / ln_two
        exact_limit = Decimal.from_float(float(threshold))
        if auto:
            exact_limit *= Decimal(min(size, 256)).ln() / (8 * ln_two)
        return value >= exact_limit


def scan(data, chunk, step, threshold, auto=False, *, raw_float=False):
    streams = []
    owned = set()
    for scale in scales(len(data), chunk, auto):
        hits = []
        for offset in range(0, len(data), min(step, scale)):
            sample = data[offset:offset + scale]
            key = (offset, len(sample))
            if key in owned:
                continue
            owned.add(key)
            frequencies = Counter(sample)
            value = entropy_from_frequencies(frequencies, len(sample))
            if raw_float:
                accepted = value >= cutoff(threshold, len(sample), auto)
            else:
                accepted = matches(frequencies, len(sample), value, threshold, auto)
            if accepted:
                partial = len(sample) < scale
                hits.append(Window(offset, len(sample), value, partial, True if partial else None))
        streams.append(hits)
    return [hit for group in zip_longest(*streams) for hit in group if hit is not None]


def merged_ranges(intervals):
    events = Counter()
    for start, stop in intervals:
        events[start] += 1
        events[stop] -= 1
    result = []
    open_count = 0
    for position, change in sorted(events.items()):
        after = open_count + change
        if not open_count and after:
            start = position
        if open_count and not after:
            result.append((start, position))
        open_count = after
    return result
