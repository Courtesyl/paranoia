import contextlib
import io
import json
import math
import sys
import tempfile
import unittest
from collections import Counter
from decimal import Decimal, localcontext
from pathlib import Path
from unittest.mock import patch

import paranoia

FIXTURES = Path(__file__).with_name("fixtures")
THRESHOLD_FIXTURES = (
    "precise-0-1-0", "precise-1-0-2", "precise-1-1-2", "precise-2-1-2",
    "precise-3-0-1", "threshold-0-1", "threshold-3-1",
)


class FinalAuditTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.source = Path(temporary.name) / "input.bin"

    def scan(self, data, *options):
        self.source.write_bytes(data)
        argv = ["paranoia.py", str(self.source), "--json", "--max-hits", "0", *map(str, options)]
        reports = []
        for streaming in (False, True):
            with contextlib.ExitStack() as stack:
                if streaming:
                    stack.enter_context(patch.object(paranoia.mmap, "mmap", side_effect=OSError))
                stack.enter_context(patch.object(sys, "argv", argv))
                out = stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
                err = stack.enter_context(contextlib.redirect_stderr(io.StringIO()))
                self.assertEqual(paranoia.main(), 0, err.getvalue())
                reports.append(json.loads(out.getvalue()))
        self.assertEqual(*reports)
        return reports[0]["results"]

    def parsed_threshold(self, literal):
        with (patch.object(sys, "argv", ["paranoia.py", "input.bin", "-t", literal]),
              patch.object(paranoia, "scan_file") as scan):
            paranoia.main()
        return Decimal.from_float(scan.call_args.args[0].threshold)

    def test_saved_threshold_cases_using_argparse(self):
        for name in THRESHOLD_FIXTURES:
            with self.subTest(fixture=name):
                fixture = json.loads((FIXTURES / (name + ".json")).read_text())
                case = fixture["case"]
                data = bytes.fromhex(fixture["input_hex"])
                literal = repr(case["threshold"])
                parsed = self.parsed_threshold(literal)
                with localcontext() as ctx:
                    ctx.prec = 85
                    ln2 = Decimal(2).ln()
                    probabilities = [Decimal(count) / len(data) for count in Counter(data).values()]
                    h = -sum(p * p.ln() for p in probabilities) / ln2
                    cut = parsed * Decimal(len(data)).ln() / (8 * ln2) if case["auto"] else parsed
                self.assertLess(h, cut)
                flags = ["--auto"] if case["auto"] else []
                self.assertEqual(self.scan(data, "-c", case["chunk"], "-s", case["step"],
                                           "-t", literal, *flags), [])

    def test_decimal_literal_and_binary_threshold_are_distinct(self):
        literal = "0.91829583405448951"
        with localcontext() as ctx:
            ctx.prec = 85
            h = Decimal(3).ln() / Decimal(2).ln() - Decimal(2) / 3
        self.assertLess(Decimal(literal), h)
        self.assertGreater(self.parsed_threshold(literal), h)
        self.assertEqual(self.scan(b"AAB", "-c", 3, "-s", 3, "-t", literal), [])

    def test_uniform_entropy_does_not_round_up_to_pass_threshold(self):
        data = bytes(range(7))
        center = math.log2(7)
        with localcontext() as ctx:
            ctx.prec = 85
            exact = Decimal(7).ln() / Decimal(2).ln()
        self.assertGreater(self.parsed_threshold(repr(center)), exact)
        self.assertEqual(self.scan(data, "-c", 7, "-s", 7, "-t", repr(center)), [])
        self.assertEqual(len(self.scan(data, "-c", 7, "-s", 7, "-t",
                                       repr(math.nextafter(center, -math.inf)))), 1)

    def test_exact_ties_and_next_float_in_both_modes(self):
        for flags, tie in (([], 1.5), (["--auto"], 6.0)):
            with self.subTest(auto=bool(flags)):
                self.assertEqual(len(self.scan(b"AABC", "-c", 4, "-s", 4, "-t", tie, *flags)), 1)
                self.assertEqual(self.scan(b"AABC", "-c", 4, "-s", 4, "-t",
                                           math.nextafter(tie, math.inf), *flags), [])
        # This tie needs cancellation of a prime other than two: H = log2(9)/2.
        self.assertEqual(len(self.scan(b"AAABBBCCC", "--auto", "-s", 9, "-t", 4)), 1)
        self.assertEqual(self.scan(b"AAABBBCCC", "--auto", "-s", 9, "-t",
                                   math.nextafter(4, math.inf)), [])

    def test_refinement_resolves_sign_beyond_initial_precision(self):
        denominator = 10 ** 70
        with localcontext() as ctx:
            ctx.prec = 105
            value = Decimal(3).ln() / Decimal(2).ln() - Decimal(2) / 3
            below = int(value * denominator)
        self.assertTrue(paranoia.resolve_threshold((1, 2), below, denominator, 2))
        self.assertFalse(paranoia.resolve_threshold((1, 2), below + 1, denominator, 2))

    def test_zero_single_byte_and_subnormal_positive_threshold(self):
        data = bytes(257)
        for positive in ("6", "1e-323"):
            with self.subTest(positive=positive):
                self.assertGreater(self.parsed_threshold(positive), 0)
                self.assertEqual(self.scan(data, "--auto", "-s", 64, "-t", positive), [])
        zero_hits = self.scan(data, "--auto", "-s", 64, "-t", 0)
        self.assertEqual([(h["chunk_size"], h.get("partial")) for h in zero_hits
                          if h["offset"] == 256], [(1, True)])
        self.assertEqual(self.scan(b"A", "--auto", "-t", 6), [])
        self.assertEqual(len(self.scan(b"A", "--auto", "-t", 0)), 1)
        self.assertEqual(len(self.scan(b"AB", "--auto", "-t", 8)), 1)

    def test_auto_short_tail_lengths(self):
        for length in (1, 2, 3, 7, 15, 31, 32):
            with self.subTest(length=length):
                data = bytes(256) + bytes(range(1, length + 1))
                expected = [] if length == 1 else [(length, True if length < 32 else None)]
                for threshold in (6, 8):
                    hits = self.scan(data, "--auto", "--smart", "-s", 64, "-t", threshold)
                    end = [h for h in hits if h["offset"] == 256]
                    self.assertEqual([(h["chunk_size"], h.get("partial")) for h in end], expected)
                self.assertEqual(self.scan(bytes(len(data)), "--auto", "-s", 64, "-t", 6), [])
                self.assertEqual([(h["chunk_size"], h.get("partial")) for h in
                                  self.scan(data, "--auto", "-s", 64, "-t", 0)
                                  if h["offset"] == 256], [(length, True if length < 32 else None)])
