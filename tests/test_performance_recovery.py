import math
import random
import unittest
from collections import Counter
from fractions import Fraction
from unittest.mock import patch

import paranoia


class PerformanceRecoveryTests(unittest.TestCase):
    def test_cutoffs_are_rounded_outwards(self):
        for value in (Fraction(1, 10), Fraction(-1, 10), Fraction(1, 2**1075)):
            with self.subTest(value=value):
                self.assertLessEqual(Fraction(paranoia.outward_float(value, False)), value)
                self.assertGreaterEqual(Fraction(paranoia.outward_float(value, True)), value)

    def test_platform_without_supported_arithmetic_keeps_integer_path(self):
        paranoia.fast_threshold.cache_clear()
        self.addCleanup(paranoia.fast_threshold.cache_clear)
        with patch.object(paranoia, "FLOAT_FAST_PATH", False):
            self.assertIsNone(paranoia.fast_threshold(32, 6, True))

    @unittest.skipUnless(paranoia.FLOAT_FAST_PATH, "certified floating path is unavailable")
    def test_clear_decisions_avoid_integer_comparison(self):
        frequencies = [2, 1, 1]
        with patch.object(paranoia, "integer_threshold_match", side_effect=AssertionError):
            for cutoff, expected in ((1.0, 1.5), (2.0, None)):
                enclosure = paranoia.threshold_enclosure(4, cutoff, False)
                fast = paranoia.fast_threshold(4, cutoff, False)
                self.assertEqual(paranoia.matched_entropy(frequencies, 4, paranoia.entropy_terms(4),
                                                         enclosure, fast), expected)

    @unittest.skipUnless(paranoia.FLOAT_FAST_PATH, "certified floating path is unavailable")
    def test_boundary_goes_to_exact_comparison_without_epsilon(self):
        with patch.object(paranoia, "resolve_threshold", wraps=paranoia.resolve_threshold) as resolve:
            for cutoff, expected in ((1.5, 1.5), (math.nextafter(1.5, math.inf), None)):
                enclosure = paranoia.threshold_enclosure(4, cutoff, False)
                fast = paranoia.fast_threshold(4, cutoff, False)
                self.assertEqual(paranoia.matched_entropy([2, 1, 1], 4, paranoia.entropy_terms(4),
                                                         enclosure, fast), expected)
            # The exact tie reaches refinement. The next float may be rejected by
            # the integer enclosure before it needs log refinement.
            self.assertGreaterEqual(resolve.call_count, 1)

    @unittest.skipUnless(paranoia.FLOAT_FAST_PATH, "certified floating path is unavailable")
    def test_certified_decisions_agree_with_refinement(self):
        rng = random.Random(0xF457)
        for size in (2, 3, 7, 15, 31, 32, 64, 128, 256, 512, 4096):
            terms = paranoia.entropy_terms(size)
            for _ in range(24):
                alphabet = rng.randint(2, 256)
                table = bytes(i % alphabet for i in range(256))
                sample = rng.randbytes(size).translate(table)
                counts = list(Counter(sample).values())
                if len(counts) == 1:
                    continue
                entropy = paranoia.entropy_from_frequencies(counts, size, terms)
                for auto in (False, True):
                    center = entropy * 8 / math.log2(min(size, 256)) if auto else entropy
                    for cutoff in (rng.uniform(0, 8), math.nextafter(center, -math.inf),
                                   center, math.nextafter(center, math.inf)):
                        if not 0 < cutoff <= 8:
                            continue
                        enclosure = paranoia.threshold_enclosure(size, cutoff, auto)
                        fast = paranoia.fast_threshold(size, cutoff, auto)
                        self.assertIsNotNone(fast)
                        exact = paranoia.resolve_threshold(tuple(sorted(counts)), *enclosure[4:])
                        result = paranoia.matched_entropy(counts, size, terms, enclosure, fast)
                        self.assertEqual(result, entropy if exact else None,
                                         (size, counts, cutoff, auto, fast, entropy))
