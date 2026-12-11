"""Black-box coverage for the release CLI and a check of exact fallback dispatch."""

import gzip
import json
import math
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import paranoia


SCRIPT = Path(paranoia.__file__).resolve()


class ReleaseCLITests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory(prefix="paranoia-cli-")
        self.addCleanup(folder.cleanup)
        self.directory = Path(folder.name) / "samples отчёт Δ"
        self.directory.mkdir()
        self.data = bytes(range(256)) * 4 + bytes(range(128))
        self.source = self.directory / "вход ü.bin"
        self.source.write_bytes(self.data)

    def run_cli(self, *arguments, data=None):
        return subprocess.run(
            [sys.executable, "-B", str(SCRIPT), *map(str, arguments)],
            input=data, capture_output=True, timeout=20,
        )

    def read_json_stdout(self, *arguments, data=None):
        run = self.run_cli(*arguments, data=data)
        self.assertEqual(run.returncode, 0, run.stderr)
        return json.loads(run.stdout)

    def test_help_and_release_version(self):
        help_run = self.run_cli("--help")
        self.assertEqual(help_run.returncode, 0, help_run.stderr)
        self.assertIn(b"Paranoia Entropy Scanner 1.0.0", help_run.stdout)
        for option in (b"--auto", b"--smart", b"--json", b"--max-hits", b"--output", b"--threshold"):
            self.assertIn(option, help_run.stdout)
        version = self.run_cli("--version")
        self.assertEqual(version.returncode, 0, version.stderr)
        self.assertEqual(version.stdout.strip(), b"'Paranoia' v1.0.0 (MIT)")

    def test_invalid_arguments_explain_failure(self):
        for args, message in (
            ((), b"arguments are required: path"),
            ((self.source, "-t", "nan"), b"Threshold must be between 0 and 8"),
            ((self.source, "-t", "9"), b"Threshold must be between 0 and 8"),
            ((self.source, "-c", "0"), b"Chunk and step must be > 0"),
            ((self.source, "-s", "0"), b"Chunk and step must be > 0"),
            ((self.source, "--max-hits", "-1"), b"--max-hits must be a non-negative integer"),
            (("-", "--auto"), b"--auto requires a seekable input file"),
        ):
            with self.subTest(args=args):
                run = self.run_cli(*args, data=b"")
                self.assertNotEqual(run.returncode, 0)
                self.assertIn(message, run.stderr)
                self.assertNotIn(b"Traceback", run.stderr)

    def test_empty_input_file_and_stdin(self):
        self.source.write_bytes(b"")
        for args in ((self.source,), ("-",)):
            with self.subTest(args=args):
                run = self.run_cli(*args, data=b"")
                self.assertNotEqual(run.returncode, 0)
                self.assertIn(b"Input is empty", run.stderr)

    def test_utf8_text_report_and_unicode_paths(self):
        output = self.directory / "выход ü.txt"
        run = self.run_cli(self.source, "--quiet", "--output", output)
        self.assertEqual(run.returncode, 0, run.stderr)
        report = output.read_text(encoding="utf-8")
        self.assertIn(f"File: {self.source}", report)
        self.assertIn("0x00000000 - 0x00000480", report)
        self.assertIn("Done. Found suspicious regions: 1", report)

    def test_auto_smart_json_and_gzip_have_same_results(self):
        options = ("--auto", "--smart", "--max-hits", "0")
        plain = self.read_json_stdout(self.source, *options, "--json")
        output = self.directory / "выход ü.json.gz"
        run = self.run_cli(self.source, *options, "--output", output)
        self.assertEqual(run.returncode, 0, run.stderr)
        with gzip.open(output, "rt", encoding="utf-8") as stream:
            compressed = json.load(stream)
        for field in ("results", "total_hits", "window_hits", "truncated"):
            self.assertEqual(plain[field], compressed[field])
        self.assertEqual(set(plain["window_hits"]), {"32", "64", "128", "256"})
        self.assertTrue(all(plain["window_hits"].values()))
        self.assertFalse(plain["truncated"])
        self.assertTrue(any(hit.get("partial") for hit in plain["results"]))

    def test_json_cap_keeps_hits_from_each_scale(self):
        capped = self.read_json_stdout(self.source, "--auto", "--json", "--max-hits", "8")
        self.assertEqual(capped["total_hits"], 8)
        self.assertEqual(capped["window_hits"], {str(scale): 2 for scale in (32, 64, 128, 256)})
        self.assertTrue(capped["truncated"])

    def test_mmap_and_stdin_produce_the_same_windows(self):
        options = ("--json", "-c", "256", "-s", "64", "-t", "6")
        mapped = self.read_json_stdout(self.source, *options)
        streamed = self.read_json_stdout("-", *options, data=self.data)
        self.assertEqual(mapped["results"], streamed["results"])
        self.assertTrue(any(hit.get("partial") for hit in streamed["results"]))

    def test_exact_fallback_preserves_threshold_boundary(self):
        if sys.platform == "linux":
            self.assertFalse(paranoia.FLOAT_FAST_PATH)
        cases = ((math.nextafter(1.5, -math.inf), 1), (1.5, 1), (math.nextafter(1.5, math.inf), 0))
        paranoia.fast_threshold.cache_clear()
        self.addCleanup(paranoia.fast_threshold.cache_clear)
        with patch.object(paranoia, "FLOAT_FAST_PATH", False), patch.object(
            paranoia, "integer_threshold_match", wraps=paranoia.integer_threshold_match,
        ) as exact:
            for threshold, expected in cases:
                with self.subTest(threshold=threshold):
                    hits = list(paranoia.scan_block_rolling_generator(b"\x00\x00\x01\x02", 0, 4, 4, threshold, False))
                    self.assertEqual(len(hits), expected)
                    self.assertIsNone(paranoia.fast_threshold(4, threshold, False))
            self.assertEqual(exact.call_count, len(cases))


if __name__ == "__main__":
    unittest.main()
