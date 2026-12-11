"""Run with python -B -m tests.test_differential; see SEMANTICS.md."""

import argparse
import contextlib
import gzip
import io
import json
import math
import random
import subprocess
import sys
import tempfile
import unittest
from collections import Counter
from dataclasses import asdict, dataclass, replace
from decimal import Decimal, localcontext
from functools import partial
from itertools import zip_longest
from pathlib import Path
from unittest.mock import patch

import paranoia
from tests import reference_scanner as reference
from tests.reference_scanner import Window

SEED = 0x504152414E4F4941
CASE_COUNT = 10_000
BUFFER = 1024 * 1024
WINDOW_SIZES = (1, 2, 8, 16, 32, 64, 128, 256, 512)
ENTROPY_TOLERANCE = 1e-9


@dataclass(frozen=True)
class Case:
    label: str
    seed: int
    chunk: int
    step: int
    threshold: float
    auto: bool = False


def make_data(rng, length, pattern):
    if pattern == "random":
        return rng.randbytes(length)
    if pattern == "zeros":
        return bytes(length)
    if pattern == "repeated":
        unit = rng.randbytes(rng.randint(1, 17))
        return (unit * ((length + len(unit) - 1) // len(unit)))[:length]
    if pattern == "alternating":
        low, high = rng.sample(range(256), 2)
        return (bytes((low, high)) * ((length + 1) // 2))[:length]
    ramp = bytes(range(256)) * ((length + 255) // 256)
    start, end = sorted(rng.sample(range(length + 1), 2))
    return ramp[:start] + bytes(end - start) + ramp[end:length]


def generated_cases(seed=SEED, count=CASE_COUNT):
    seeds = random.Random(seed)
    for index in range(count):
        case_seed = seeds.getrandbits(64)
        rng = random.Random(case_seed)
        length = (1, 4096)[index] if index < 2 else rng.randint(1, 4096)
        chunk = rng.choice(WINDOW_SIZES)
        step_style = rng.randrange(12)
        if step_style == 0:
            step = 1
        elif step_style <= 4:
            step = chunk
        elif step_style <= 7:
            step = chunk + rng.randint(1, 512)
        else:
            step = rng.randint(1, chunk)
        threshold = rng.choice(range(9)) if rng.randrange(3) == 0 else rng.uniform(0, 8)
        pattern = rng.choice(("random", "zeros", "repeated", "alternating", "structured"))
        yield Case(f"random-{index:05d}-{pattern}", case_seed, chunk, step, threshold,
                   rng.randrange(8) == 0), make_data(rng, length, pattern)


def actual_pair(path, case, data):
    path.write_bytes(data)
    native_mmap = paranoia.mmap.mmap
    results = []
    for fallback in (False, True):
        captured = []
        invoked = False

        def open_mmap(*args, **kwargs):
            nonlocal invoked
            invoked = True
            if fallback:
                raise OSError("forced streaming fallback")
            return native_mmap(*args, **kwargs)

        def capture(args, out, hits):
            captured.extend(Window(h["offset"], h["chunk_size"], h["entropy"],
                                   "partial" in h, h.get("partial")) for h in hits)

        args = argparse.Namespace(path=str(path), chunk=case.chunk, step=case.step,
                                  threshold=case.threshold, auto=case.auto, smart=False,
                                  quiet=True, json=True, output=None, max_hits=0)
        with contextlib.ExitStack() as stack:
            stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
            err = stack.enter_context(contextlib.redirect_stderr(io.StringIO()))
            stack.enter_context(patch.object(paranoia, "write_json_report", new=capture))
            stack.enter_context(patch.object(paranoia.mmap, "mmap", new=open_mmap))
            code = paranoia.scan_file(args)
        if code:
            results.append({"returncode": code, "stderr": err.getvalue()})
        elif not invoked:
            results.append({"error": "the mmap entry point was never exercised"})
        else:
            results.append(captured)
    return results


def identity(window):
    return window.offset, window.chunk_size, window.has_partial, window.partial


def same_window(expected, actual):
    return (expected is not None and actual is not None and identity(expected) == identity(actual)
            and expected.partial is actual.partial
            and math.isclose(expected.entropy, actual.entropy, rel_tol=0, abs_tol=ENTROPY_TOLERANCE))


def first_difference(expected, actual):
    if isinstance(actual, dict):
        return {"actual_error": actual}
    for index, (left, right) in enumerate(zip_longest(expected, actual)):
        if not same_window(left, right):
            return {"index": index, "expected": left, "actual": right}
    return None


def precise_entropy_cutoff(sample, threshold, auto):
    with localcontext() as ctx:
        ctx.prec = 70
        log_two = Decimal(2).ln()
        probs = (Decimal(count) / len(sample) for count in Counter(sample).values())
        precise = sum((-p * p.ln() / log_two for p in probs), Decimal(0))
        cut = Decimal.from_float(float(threshold))
        if auto:
            cut *= Decimal(min(len(sample), 256)).ln() / (8 * log_two)
    return precise, cut


def compare(path, case, data, *, raw_float=False):
    expected = reference.scan(data, case.chunk, case.step, case.threshold, case.auto, raw_float=raw_float)
    mapped, streamed = actual_pair(path, case, data)
    mmap_difference = first_difference(expected, mapped)
    stream_difference = first_difference(expected, streamed)
    if not (mmap_difference or stream_difference):
        return None

    detail = {"expected": expected, "mmap": mapped, "streaming": streamed,
              "first_mmap_difference": mmap_difference, "first_streaming_difference": stream_difference}
    if not raw_float or isinstance(mapped, dict) or isinstance(streamed, dict) or first_difference(mapped, streamed):
        return "implementation", detail

    oracle_by_key = {identity(hit): hit for hit in expected}
    actual_by_key = {identity(hit): hit for hit in mapped}
    if len(oracle_by_key) != len(expected) or len(actual_by_key) != len(mapped):
        return "implementation", detail
    disputed = oracle_by_key.keys() ^ actual_by_key.keys()
    if not disputed or [identity(h) for h in expected if identity(h) in actual_by_key] != [
        identity(h) for h in mapped if identity(h) in oracle_by_key
    ]:
        return "implementation", detail
    if any(not same_window(hit, actual_by_key[key]) for key, hit in oracle_by_key.items()
           if key in actual_by_key):
        return "implementation", detail

    for key in disputed:
        hit = oracle_by_key.get(key) or actual_by_key[key]
        sample = data[hit.offset:hit.offset + hit.chunk_size]
        value = reference.entropy(sample)
        cut = reference.cutoff(case.threshold, len(sample), case.auto)
        if abs(value - cut) > 8 * max(math.ulp(value), math.ulp(cut)):
            return "implementation", detail

    neutral = replace(case, threshold=0)
    neutral_mmap, neutral_stream = actual_pair(path, neutral, data)
    if (isinstance(neutral_mmap, dict) or isinstance(neutral_stream, dict)
            or first_difference(neutral_mmap, neutral_stream)):
        return "implementation", detail
    all_expected = {identity(h): h for h in reference.scan(data, case.chunk, case.step, 0, case.auto)}
    all_actual = {identity(h): h for h in neutral_mmap}
    for key in disputed:
        if key not in all_expected or key not in all_actual or not same_window(all_expected[key], all_actual[key]):
            return "implementation", detail
    key = min(disputed)
    hit = all_expected[key]
    sample = data[hit.offset:hit.offset + hit.chunk_size]
    precise, cut = precise_entropy_cutoff(sample, case.threshold, case.auto)
    detail["numeric_boundary"] = {
        "window": key, "precise_entropy": str(precise), "precise_threshold": str(cut),
        "mmap_before_threshold": all_actual[key], "reference_before_threshold": all_expected[key],
    }
    return "floating_point", detail


def compare_precise_boundary(path, case, data):
    value, cut = precise_entropy_cutoff(data, case.threshold, case.auto)
    expected = reference.scan(data, case.chunk, case.step, 0, case.auto) if value >= cut else []
    mapped, streamed = actual_pair(path, case, data)
    left = first_difference(expected, mapped)
    right = first_difference(expected, streamed)
    if left or right:
        return "numeric_decision", {
            "expected": expected, "mmap": mapped, "streaming": streamed,
            "first_mmap_difference": left, "first_streaming_difference": right,
            "precise_entropy": str(value), "precise_threshold": str(cut),
        }
    return None


def minimize(data, reproduces, budget=48):
    """Try contiguous deletions, then simplify the leading byte values."""
    divisions = 2
    while len(data) > 1 and budget and divisions <= len(data):
        width = (len(data) + divisions - 1) // divisions
        for start in range(0, len(data), width):
            candidate = data[:start] + data[start + width:]
            if not candidate:
                continue
            budget -= 1
            if reproduces(candidate):
                data = candidate
                divisions = max(2, divisions - 1)
                break
            if not budget:
                return data
        else:
            divisions *= 2
    for index, byte in enumerate(data[:min(len(data), budget)]):
        if byte:
            candidate = data[:index] + b"\0" + data[index + 1:]
            if reproduces(candidate):
                data = candidate
    return data


class DifferentialTests(unittest.TestCase):
    seed = SEED
    count = CASE_COUNT
    only_index = None
    fixture = None
    findings = None

    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="paranoia-differential-")
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "input.bin"

    def save_failure(self, case, data, category, detail, comparator):
        if DifferentialTests.findings is None:
            DifferentialTests.findings = Path(tempfile.mkdtemp(prefix="paranoia-findings-"))
        findings = DifferentialTests.findings
        findings.mkdir(parents=True, exist_ok=True)
        fixture = findings / f"{case.label}.bin"
        fixture.write_bytes(data)
        retried = minimize(data, lambda value: (comparator(self.path, case, value) or (None,))[0] == category)
        small = findings / f"{case.label}.min.bin"
        small.write_bytes(retried)
        reduced = comparator(self.path, case, retried)
        meta = findings / f"{case.label}.json"
        meta.write_text(json.dumps({
            "seed": self.seed, "case": asdict(case), "category": category,
            "fixture": fixture.name, "minimized_fixture": small.name,
            "input_hex": data.hex() if len(data) <= 128 else None,
            "minimized_hex": retried.hex() if len(retried) <= 128 else None,
            "original": detail, "minimized": reduced[1] if reduced else None,
        }, indent=2), encoding="utf-8")
        print(json.dumps({
            "category": category, "seed": self.seed, "case": asdict(case), "fixture": str(fixture),
            "minimized": str(small), "details": str(meta),
            "first_mmap_difference": detail["first_mmap_difference"],
            "first_streaming_difference": detail["first_streaming_difference"],
        }), flush=True)
        return meta

    def execute_cases(self, cases, group, comparator=compare):
        stats = Counter()
        for case, data in cases:
            with self.subTest(case=case.label, seed=case.seed):
                stats["executed"] += 1
                difference = comparator(self.path, case, data)
                if difference:
                    category, detail = difference
                    stats[category] += 1
                    meta = self.save_failure(case, data, category, detail, comparator)
                    if category != "floating_point":
                        self.fail(f"Reproduce with python -B -m tests.test_differential --fixture \"{meta}\"")
                if stats["executed"] % 1000 == 0:
                    print(f"{group}: {stats['executed']} cases checked", flush=True)
        print(f"{group}: {stats['executed']} cases; {stats['implementation']} implementation; "
              f"{stats['floating_point']} floating-point; {stats['numeric_decision']} numeric decisions",
              flush=True)

    def test_random_corpus(self):
        if self.fixture:
            metadata = json.loads(self.fixture.read_text(encoding="utf-8"))
            data = (self.fixture.parent / metadata["minimized_fixture"]).read_bytes()
            self.seed = metadata["seed"]
            comparator = compare
            if metadata["category"] == "numeric_decision":
                comparator = compare_precise_boundary
            elif metadata["category"] == "floating_point":
                comparator = partial(compare, raw_float=True)
            self.execute_cases([(Case(**metadata["case"]), data)], "replay", comparator)
            return
        selected = ((case, data) for index, (case, data) in enumerate(generated_cases(self.seed, self.count))
                    if self.only_index is None or self.only_index == index)
        self.execute_cases(selected, "random")

    def test_read_boundaries(self):
        cases = []
        for index, length in enumerate((BUFFER - 1, BUFFER, BUFFER + 1, BUFFER + 63, BUFFER + 257)):
            rng = random.Random(self.seed + index)
            data = bytearray(length)
            start = min(length - 257, BUFFER - 137)
            data[start:start + 257] = rng.randbytes(257)
            cases.append((Case(f"boundary-{index}", self.seed + index, 256, (63, 64, 93, 128, 511)[index],
                               (0, 6, 3, 0, 6)[index], index == 2), bytes(data)))
        self.execute_cases(cases, "boundary")

    def test_threshold_near_binary64_boundary(self):
        cases = []
        for index, data in enumerate((b"AAB", b"AAABB", b"AAAAABBC", b"AAAABBBCCDE")):
            value = reference.entropy(data)
            for variation, threshold in enumerate((math.nextafter(value, -math.inf), value,
                                                    math.nextafter(value, math.inf))):
                cases.append((Case(f"threshold-{index}-{variation}", self.seed, len(data), len(data), threshold),
                              data))
        self.execute_cases(cases, "threshold", partial(compare, raw_float=True))

    def test_threshold_decision_against_high_precision(self):
        cases = []
        for index, data in enumerate((b"AAB", b"AAABB", b"AAAAABBC", b"AAAABBBCCDE")):
            for auto in (False, True):
                center = reference.entropy(data)
                if auto:
                    center *= 8 / math.log2(len(data))
                for variation, threshold in enumerate((math.nextafter(center, -math.inf), center,
                                                        math.nextafter(center, math.inf))):
                    case = Case(f"precise-{index}-{int(auto)}-{variation}", self.seed,
                                len(data), len(data), threshold, auto)
                    cases.append((case, data))
        self.execute_cases(cases, "high-precision", compare_precise_boundary)

    def test_interval_merging(self):
        rng = random.Random(self.seed)
        trial_sets = [[], [(0, 8), (8, 16)], [(0, 20), (1, 2), (19, 21), (25, 26)]]
        for _ in range(100):
            starts = sorted(rng.randrange(0, 400) for _ in range(rng.randrange(1, 50)))
            trial_sets.append([(start, start + rng.randrange(1, 32)) for start in starts])
        for trial in trial_sets:
            with self.subTest(intervals=trial):
                hits = ({"offset": start, "chunk_size": stop - start, "entropy": 1.0}
                        for start, stop in trial)
                actual = [(start, stop) for start, stop, _ in paranoia.merge_intervals_streaming(hits)]
                self.assertEqual(actual, reference.merged_ranges(trial))
        print(f"intervals: {len(trial_sets)} cases", flush=True)

    def test_json_and_gzip_serialization(self):
        data = bytes(range(256)) * 2
        self.path.write_bytes(data)
        expected = reference.scan(data, 256, 64, 6, True)
        for cap in (0, 7, len(expected), len(expected) - 1):
            for compressed in (False, True):
                with self.subTest(cap=cap, gzip=compressed):
                    output = self.path.with_suffix(".json.gz" if compressed else ".json")
                    command = [sys.executable, paranoia.__file__, str(self.path), "--auto",
                               "--max-hits", str(cap), "-o", str(output)]
                    if not compressed:
                        command.append("--json")
                    run = subprocess.run(command, capture_output=True, check=True, timeout=10)
                    opener = gzip.open if compressed else open
                    with opener(output, "rt", encoding="utf-8") as f:
                        report = json.load(f)
                    selected = expected[:cap] if cap else expected
                    actual = [Window(h["offset"], h["chunk_size"], h["entropy"],
                                     "partial" in h, h.get("partial")) for h in report["results"]]
                    rounded = [h._replace(entropy=round(h.entropy, 4)) for h in selected]
                    self.assertIsNone(first_difference(rounded, actual))
                    self.assertEqual(report["total_hits"], len(selected))
                    self.assertEqual(sum(report["window_hits"].values()), len(selected))
                    self.assertEqual(report["truncated"], cap > 0 and len(expected) > cap)
                    self.assertEqual(run.stderr.count(b"truncating"), int(report["truncated"]))
                    for hit in report["results"]:
                        raw = data[hit["offset"]:hit["offset"] + min(hit["chunk_size"], 32)]
                        self.assertEqual(hit["context"], "".join(chr(b) if 32 <= b <= 126 else "." for b in raw))
        print("serialization: 8 cases", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", type=lambda value: int(value, 0), default=SEED)
    parser.add_argument("--cases", type=int, default=CASE_COUNT)
    parser.add_argument("--case", type=int, help="Replay one zero-based random case")
    parser.add_argument("--fixture", type=Path, help="Replay a saved diagnostic JSON fixture")
    parser.add_argument("--findings", type=Path, help="Directory for diagnostics and minimized inputs")
    args = parser.parse_args()
    if args.cases <= 0 or (args.case is not None and not 0 <= args.case < args.cases):
        parser.error("--cases must be positive and --case must be in range")
    DifferentialTests.seed = args.seed
    DifferentialTests.count = args.cases
    DifferentialTests.only_index = args.case
    DifferentialTests.fixture = args.fixture
    DifferentialTests.findings = args.findings
    argv = [sys.argv[0]]
    if args.case is not None or args.fixture:
        argv.append("DifferentialTests.test_random_corpus")
    unittest.main(argv=argv, verbosity=2)


if __name__ == "__main__":
    main()
