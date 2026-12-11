import argparse
import contextlib
import gzip
import importlib.util
import io
import json
import math
import os
from pathlib import Path
import random
import subprocess
import sys
import tempfile
import unittest
from collections import Counter
from unittest.mock import patch
from tests import reference_scanner

sys.dont_write_bytecode = True
PROJECT_ROOT = Path(__file__).resolve().parents[1]
module_path = Path(os.environ.get("PARANOIA_TEST_FILE", PROJECT_ROOT / "paranoia.py"))
spec = importlib.util.spec_from_file_location("paranoia", module_path)
paranoia = importlib.util.module_from_spec(spec)
spec.loader.exec_module(paranoia)

def reference_entropy(data):
    probabilities = (count / len(data) for count in Counter(data).values())
    return math.fsum(-p * math.log2(p) for p in probabilities)


def reference_hits(data, chunk, step, threshold, *, auto=False, smart=False):
    hits = []
    for offset in range(0, len(data), min(step, chunk)):
        window = data[offset:offset + chunk]
        entropy = reference_entropy(window)
        cutoff = threshold * math.log2(min(len(window), 256)) / 8 if auto else threshold
        if not reference_scanner.matches(Counter(window), len(window), entropy, threshold, auto):
            continue
        context = window[:32]
        if smart and entropy >= cutoff + 0.2 and len(window) > 32:
            best = reference_entropy(context)
            for start in range(1, len(window) - 31):
                candidate = window[start:start + 32]
                candidate_entropy = reference_entropy(candidate)
                if candidate_entropy > best + 1e-12:
                    context, best = candidate, candidate_entropy
        hit = {
            "offset": offset, "chunk_size": len(window), "entropy": round(entropy, 4),
            "context": "".join(chr(byte) if 32 <= byte <= 126 else "." for byte in context),
        }
        if len(window) < chunk:
            hit["partial"] = True
        hits.append(hit)
    return hits


class ShortReads(io.BytesIO):
    def read(self, size):
        return super().read(min(size, 23))


class ParanoiaChecks(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="paranoia-check-", dir=PROJECT_ROOT)
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "input.bin"
        self.output = Path(temp.name) / "output.txt"
        self.data = bytes(range(256)) * 2
        self.path.write_bytes(self.data)

    def cli(self, path, *opts, data=None, env=None):
        return subprocess.run(
            [sys.executable, paranoia.__file__, str(path), *map(str, opts)],
            input=data, env=env, capture_output=True, check=False,
        )

    def compare_backends(self, data, chunk, step, threshold, *, auto=False, smart=False):
        self.path.write_bytes(data)
        args = argparse.Namespace(json=True, auto=auto, smart=smart, is_stdin=False, quiet=True,
                                  chunk_sizes=[chunk], threshold=threshold, step=step, max_hits=0)
        expected = reference_hits(data, chunk, step, threshold, auto=auto, smart=smart)
        outputs = []
        with self.path.open("rb") as from_disk, ShortReads(data) as from_stream:
            for scan, source in ((paranoia.scan_file_mmap, from_disk),
                                 (paranoia.scan_file_stream, from_stream)):
                out = io.StringIO()
                scan(source, len(data), args, out)
                outputs.append(json.loads(out.getvalue()))
        self.assertEqual(outputs[0], outputs[1])
        self.assertEqual(outputs[0]["results"], expected)
        return expected

    def test_eof_recovers_high_entropy_suffix_at_aligned_offset(self):
        data = bytes(256) + bytes(range(128))
        hits = self.compare_backends(data, 256, 64, 6)
        self.assertEqual([(h["offset"], h["chunk_size"], h["entropy"]) for h in hits],
                         [(256, 128, 7), (320, 64, 6)])
        self.assertTrue(all(h["partial"] for h in hits))

    def test_differential_matches_reference_on_short_reads_and_eof(self):
        rng = random.Random(6147)
        for length in (1, 17, 32, 63, 64, 65, 127, 128, 181):
            data = rng.randbytes(length)
            for chunk, step, threshold, auto, smart in (
                (32, 32, 0, False, False), (32, 7, 3, False, False),
                (64, 11, 6, True, True), (128, 31, 6, False, True),
                (47, 91, 0, False, False),
            ):
                with self.subTest(length=length, chunk=chunk, step=step, auto=auto):
                    self.compare_backends(data, chunk, step, threshold, auto=auto, smart=smart)

    def test_auto_eof_reports_each_physical_window_once(self):
        expected = {}
        for scale in (32, 64, 128, 256):
            for hit in reference_hits(self.data, scale, 64, 6, auto=True, smart=True):
                expected.setdefault((hit["offset"], hit["chunk_size"]), hit)
        argv = [paranoia.__file__, str(self.path), "--auto", "--smart", "--json", "--max-hits", "0"]
        for force_stream in (False, True):
            with self.subTest(force_stream=force_stream), contextlib.ExitStack() as stack:
                if force_stream:
                    stack.enter_context(patch.object(paranoia.mmap, "mmap", side_effect=OSError))
                stack.enter_context(patch.object(sys, "argv", argv))
                out = stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
                self.assertEqual(paranoia.main(), 0)
                report = json.loads(out.getvalue())
                self.assertEqual(len(report["results"]), len(expected))
                self.assertEqual({(h["offset"], h["chunk_size"]): h for h in report["results"]}, expected)
                self.assertEqual(report["window_hits"], {"32": 16, "64": 8, "128": 7, "256": 6})

    def test_stdin_reads_incrementally_and_stops_after_cap(self):
        class Pipe:
            def __init__(self):
                self.read_sizes = []

            def read(self, size):
                self.read_sizes.append(size)
                if size > 1024 * 1024 or len(self.read_sizes) > 2:
                    raise AssertionError("Reading beyond the bounded prefix and first block")
                return bytes(range(32))

        pipe = Pipe()
        stdout, stderr = io.StringIO(), io.StringIO()
        argv = [paranoia.__file__, "-", "--json", "-c", "32", "-s", "32", "-t", "0", "--max-hits", "1"]
        with (patch.object(sys, "stdin", argparse.Namespace(buffer=pipe)),
              patch.object(sys, "argv", argv), contextlib.redirect_stdout(stdout),
              contextlib.redirect_stderr(stderr)):
            self.assertEqual(paranoia.main(), 0, stderr.getvalue())
        self.assertEqual(len(pipe.read_sizes), 2)
        self.assertTrue(json.loads(stdout.getvalue())["truncated"])

    def test_live_stdin_can_finish_at_cap_before_eof(self):
        command = [sys.executable, paranoia.__file__, "-", "--json",
                   "-c", "32", "-s", "32", "-t", "0", "--max-hits", "1"]
        with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE) as process:
            process.stdin.write(bytes(128))
            process.stdin.flush()
            try:
                code = process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
                self.fail("Scanner waited for stdin EOF after finding enough matches")
            self.assertEqual(code, 0, process.stderr.read())
            self.assertEqual(json.load(process.stdout)["total_hits"], 1)

    def test_stdin_auto_rejects_before_reading(self):
        argv = [paranoia.__file__, "-", "--auto"]
        with (patch.object(sys, "stdin", argparse.Namespace(buffer=None)),
              patch.object(sys, "argv", argv), contextlib.redirect_stderr(io.StringIO()) as err):
            self.assertEqual(paranoia.main(), 1)
        self.assertIn("--auto", err.getvalue())
        self.assertIn("stdin", err.getvalue())

    def test_stdin_matches_regular_file_for_short_and_eof_windows(self):
        for data in (bytes(range(17)), bytes(256) + bytes(range(128))):
            with self.subTest(length=len(data)):
                self.path.write_bytes(data)
                options = ("--json", "--smart", "-c", 256, "-s", 64, "-t", 0)
                regular = self.cli(self.path, *options)
                streamed = self.cli("-", *options, data=data)
                self.assertEqual(regular.returncode, 0, regular.stderr)
                self.assertEqual(streamed.returncode, 0, streamed.stderr)
                self.assertEqual(json.loads(streamed.stdout)["results"],
                                 reference_hits(data, min(256, len(data)), 64, 0, smart=True))
                self.assertEqual(json.loads(streamed.stdout)["results"], json.loads(regular.stdout)["results"])

    def test_stdin_larger_than_old_limit_can_stop_after_first_hit(self):
        with self.path.open("r+b") as f:
            f.truncate(100 * 1024 * 1024 + 1)
            f.seek(0)
            result = subprocess.run(
                [sys.executable, paranoia.__file__, "-", "--json", "--max-hits", "1", "-t", "0"],
                stdin=f, capture_output=True, check=False, timeout=10,
            )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["total_hits"], 1)

    def test_failed_or_interrupted_write_preserves_report_and_cleans_temp(self):
        for suffix in (".json", ".json.gz"):
            output = self.output.with_suffix(suffix)
            content = b'{"previous": true}\n'
            prior = gzip.compress(content) if suffix.endswith(".gz") else content
            for failure in (OSError("disk full"), KeyboardInterrupt()):
                with self.subTest(suffix=suffix, failure=type(failure)):
                    output.write_bytes(prior)
                    expected_entries = set(output.parent.iterdir())
                    argv = [paranoia.__file__, str(self.path), "--json", "--output", str(output)]

                    def fail_scan(f, file_size, args, report):
                        report.write('{"unfinished":')
                        raise failure

                    with (patch.object(sys, "argv", argv),
                          patch.object(paranoia, "scan_file_mmap", side_effect=fail_scan),
                          contextlib.redirect_stderr(io.StringIO())):
                        self.assertEqual(paranoia.main(), 1)
                    self.assertEqual(output.read_bytes(), prior)
                    self.assertEqual(set(output.parent.iterdir()), expected_entries)

    def test_failed_replace_preserves_prior_report_and_cleans_temp(self):
        self.output.write_bytes(b'{"previous": true}')
        expected_entries = set(self.output.parent.iterdir())
        argv = [paranoia.__file__, str(self.path), "--json", "--output", str(self.output)]
        with (patch.object(sys, "argv", argv), contextlib.redirect_stderr(io.StringIO()),
              patch.object(paranoia.os, "replace", side_effect=PermissionError("destination locked")) as replace):
            self.assertEqual(paranoia.main(), 1)
        replace.assert_called_once()
        self.assertEqual(self.output.read_bytes(), b'{"previous": true}')
        self.assertEqual(set(self.output.parent.iterdir()), expected_entries)

    def test_close_failure_does_not_replace_existing_report(self):
        class FailsOnClose(io.TextIOWrapper):
            def __exit__(self, *exc):
                super().__exit__(*exc)
                raise OSError("write failed on close")

        self.output.write_bytes(b'{"previous": true}')
        expected_entries = set(self.output.parent.iterdir())
        argv = [paranoia.__file__, str(self.path), "--json", "--output", str(self.output)]
        with (patch.object(sys, "argv", argv), contextlib.redirect_stderr(io.StringIO()),
              patch.object(paranoia.io, "TextIOWrapper", FailsOnClose)):
            self.assertEqual(paranoia.main(), 1)
        self.assertEqual(self.output.read_bytes(), b'{"previous": true}')
        self.assertEqual(set(self.output.parent.iterdir()), expected_entries)

    def test_same_path_preserves_input_in_both_formats(self):
        for flags in ([], ["--json"]):
            with self.subTest(flags=flags):
                result = self.cli(self.path, "--output", self.path, *flags)
                self.assertEqual(result.returncode, 1)
                self.assertIn(b"same file", result.stderr)
                self.assertEqual(self.path.read_bytes(), self.data)

    def test_hardlink_preserves_input(self):
        for output in (self.output, self.output.with_suffix(".json.gz")):
            with self.subTest(output=output):
                try:
                    os.link(self.path, output)
                except PermissionError:
                    self.skipTest("This environment disallows creating hard links")
                result = self.cli(self.path, "--output", output, "--json")
                self.assertEqual(result.returncode, 1)
                self.assertIn(b"same file", result.stderr)
                self.assertEqual(self.path.read_bytes(), self.data)
                self.assertEqual(output.read_bytes(), self.data)

    def test_alternate_path_preserves_input(self):
        path = self.path.parent / "ignored"
        path.mkdir()
        result = self.cli(self.path, "--output", path / ".." / self.path.name, "--json")
        self.assertEqual(result.returncode, 1)
        self.assertIn(b"same file", result.stderr)
        self.assertEqual(self.path.read_bytes(), self.data)

    def test_stdin_redirected_from_output_file_preserves_input(self):
        with self.path.open("rb") as stdin:
            result = subprocess.run(
                [sys.executable, paranoia.__file__, "-", "--json", "--output", str(self.path)],
                stdin=stdin, capture_output=True, check=False,
            )
        self.assertEqual(result.returncode, 1)
        self.assertIn(b"same file", result.stderr)
        self.assertEqual(self.path.read_bytes(), self.data)

    def test_distinct_output_is_replaced(self):
        self.output.write_bytes(b"old content\n" * 1000)
        result = self.cli(self.path, "--output", self.output, "--json")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, b"")
        report = json.loads(self.output.read_bytes())
        self.assertEqual(report["results"], reference_hits(self.data, 256, 64, 6))
        self.assertEqual(self.path.read_bytes(), self.data)

    def test_gzip_suffix_enables_json_and_replaces_existing_output(self):
        output = self.output.with_suffix(".json.gz")
        output.write_bytes(b"old content\n" * 1000)
        opts = ("--auto", "--smart", "--max-hits", 0)
        plain = self.cli(self.path, *opts, "--json")
        compressed = self.cli(self.path, *opts, "--output", output)
        self.assertEqual(plain.returncode, 0, plain.stderr)
        self.assertEqual(compressed.returncode, 0, compressed.stderr)
        self.assertEqual(compressed.stdout, b"")
        expected = json.loads(plain.stdout)
        expected["params"]["output"] = str(output)
        with gzip.open(output, "rt", encoding="utf-8") as f:
            report = json.load(f)
        self.assertEqual(report, expected)
        self.assertEqual(report["total_hits"], 37)
        self.assertEqual(self.path.read_bytes(), self.data)

    def test_gzip_suffix_respects_json_cap(self):
        output = self.output.with_suffix(".JSON.GZ")
        result = self.cli(self.path, "--auto", "--smart", "--json", "--max-hits", 7, "--output", output)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(b"JSON hit limit reached (7), truncating.", result.stderr)
        with gzip.open(output, "rt", encoding="utf-8") as f:
            report = json.load(f)
        self.assertTrue(report["truncated"])
        self.assertEqual(report["total_hits"], 7)
        self.assertEqual(report["window_hits"], {"32": 2, "64": 2, "128": 2, "256": 1})

    def test_gzip_output_rejects_input_path_before_writing_header(self):
        path = self.path.rename(self.path.with_suffix(".json.gz"))
        result = self.cli(path, "--output", path)
        self.assertEqual(result.returncode, 1)
        self.assertIn(b"same file", result.stderr)
        self.assertEqual(path.read_bytes(), self.data)

    def test_stream_offsets_match_mmap_across_two_boundaries(self):
        data = bytearray(2 * 1024 * 1024 + 9)
        for start in (1024 * 1024 - 8, 2 * 1024 * 1024 - 8):
            data[start:start + 16] = bytes(range(1, 17))
        self.path.write_bytes(data)
        opts = ("--json", "-c", 4, "-s", 3, "-t", 2)
        mmap_result = self.cli(self.path, *opts)
        stream_result = self.cli("-", *opts, data=data)
        for result in (mmap_result, stream_result):
            self.assertEqual(result.returncode, 0, result.stderr)
        mmap_hits = json.loads(mmap_result.stdout)["results"]
        stream_hits = json.loads(stream_result.stdout)["results"]
        self.assertTrue(mmap_hits)
        self.assertEqual(stream_hits, mmap_hits)
        self.assertTrue(all(hit["offset"] % 3 == 0 for hit in stream_hits))

    def test_stream_windows_larger_than_read_buffer(self):
        size = 1024 * 1024 * 2 + 131
        csize = 1024 * 1024 + 13
        data = bytes(size)
        args = argparse.Namespace(json=True, quiet=True, auto=False, chunk_sizes=[csize],
                                  threshold=0, step=524299, smart=False, is_stdin=True)
        output = io.StringIO()
        paranoia.scan_file_stream(io.BytesIO(data), size, args, output)
        actual = json.loads(output.getvalue())
        expected = reference_hits(data, csize, args.step, 0)
        self.assertEqual(actual["total_hits"], 5)
        self.assertEqual(actual["results"], expected)

    def test_stdin_partial_hit_is_aligned_and_stays_inside_input(self):
        result = self.cli("-", "--json", "-c", 4, "-s", 3, "-t", 0, data=b"abcd")
        self.assertEqual(result.returncode, 0, result.stderr)
        hits = json.loads(result.stdout)["results"]
        self.assertEqual(hits, reference_hits(b"abcd", 4, 3, 0))
        self.assertEqual([(hit["offset"], hit["chunk_size"]) for hit in hits], [(0, 4), (3, 1)])
        result = self.cli("-", "--quiet", "-c", 4, "-s", 3, "-t", 0, data=b"abcd")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(b"0x00000000 - 0x00000004", result.stdout)

    def test_partial_hit_uses_its_actual_length(self):
        args = argparse.Namespace(json=False, quiet=True, auto=False, chunk_sizes=[4],
                                  threshold=0, step=3, smart=False, is_stdin=True)
        out = io.StringIO()
        self.assertEqual(paranoia.scan_file_stream(io.BytesIO(b"abc"), 3, args, out), 1)
        self.assertIn("0x00000000 - 0x00000003", out.getvalue())

    def test_auto_threshold_includes_all_scales(self):
        result = self.cli(self.path, "--auto", "--json", "-t", 7.2)
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["params"]["max_hits"], "1000000")
        self.assertEqual({hit["chunk_size"] for hit in report["results"] if not hit.get("partial")},
                         {32, 64, 128, 256})
        for size, threshold in report["params"]["window_thresholds"].items():
            self.assertAlmostEqual(threshold, 7.2 * paranoia.math.log2(int(size)) / 8)
        single_scale = self.cli(self.path, "--json", "-t", 7.2, "-c", 32)
        self.assertEqual(single_scale.returncode, 0, single_scale.stderr)
        self.assertEqual(json.loads(single_scale.stdout)["total_hits"], 0)

    def test_smart_context_is_visible_in_text_and_json(self):
        self.path.write_bytes(b"A" * 64 + bytes(range(32, 64)) + b"A" * 32)
        opts = ("--quiet", "-c", 128, "-s", 128, "-t", 0)
        report = self.cli(self.path, *opts)
        smart_report = self.cli(self.path, "--smart", *opts)
        smart_json = self.cli(self.path, "--smart", "--json", *opts)
        for result in (report, smart_report, smart_json):
            self.assertEqual(result.returncode, 0, result.stderr)
        context = json.loads(smart_json.stdout)["results"][0]["context"]
        self.assertEqual(context, "A" + "".join(map(chr, range(32, 63))))
        self.assertIn(json.dumps(context).encode(), smart_report.stdout)
        self.assertNotIn(b"context at", report.stdout)

    def test_mmap_failure_falls_back_with_same_results(self):
        opts = ["--quiet", "--json", "-t", "0", "-c", "34", "-s", "7"]
        baseline = self.cli(self.path, *opts)
        self.assertEqual(baseline.returncode, 0, baseline.stderr)
        output = io.StringIO()
        with (
            patch.object(sys, "argv", [paranoia.__file__, str(self.path), *opts]),
            patch.object(paranoia.mmap, "mmap", side_effect=OSError("forced mmap failure")),
            contextlib.redirect_stdout(output),
        ):
            self.assertEqual(paranoia.main(), 0)
        self.assertEqual(json.loads(output.getvalue()), json.loads(baseline.stdout))

    def test_cli_errors_return_nonzero(self):
        empty = self.path.parent / "empty"
        empty.touch()
        for path, opts in (
            (self.path.parent / "missing", ()),
            (self.path.parent, ()),
            (empty, ()),
            (self.path, ("--chunk", 0)),
            (self.path, ("--output", self.path / "invalid")),
            ("-", ("--auto",)),
        ):
            with self.subTest(path=path, opts=opts):
                result = self.cli(path, *opts, data=b"")
                self.assertEqual(result.returncode, 1)
                self.assertTrue(result.stderr)

    def test_path_with_apostrophe(self):
        quoted = self.path.rename(self.path.with_name("input'"))
        result = self.cli(quoted, "--json")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["results"], reference_hits(self.data, 256, 64, 6))

    def test_help_works_with_windows_code_page(self):
        result = subprocess.run(
            [sys.executable, paranoia.__file__, "--help"],
            env=os.environ | {"PYTHONIOENCODING": "cp1251"},
            capture_output=True, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(b"fraction of each window's", result.stdout.replace(b"\r", b""))

    def test_rolling_entropy_matches_direct_recalculation(self):
        data = random.Random(309).randbytes(1024)
        for chunk in (1, 4, 32, 64, 256):
            for step in (1, 3, 64, 511):
                with self.subTest(chunk=chunk, step=step):
                    actual = [(hit["offset"], round(hit["entropy"], 4)) for hit in
                              paranoia.scan_block_rolling_generator(data, 0, chunk, step, 0, False)]
                    expected = [(hit["offset"], hit["entropy"])
                                for hit in reference_hits(data, chunk, step, 0)]
                    self.assertEqual(actual, expected)

    def test_exact_maximum_entropy_includes_perfectly_uniform_data(self):
        data = bytes(range(15))
        self.path.write_bytes(data)
        below = math.nextafter(math.log2(15), -math.inf)
        for opts in (("--auto", "--threshold", 8), ("--chunk", 15, "--threshold", below)):
            with self.subTest(opts=opts):
                result = self.cli(self.path, "--json", *opts)
                self.assertEqual(result.returncode, 0, result.stderr)
                report = json.loads(result.stdout)
                self.assertEqual(report["total_hits"], 1)
                self.assertEqual(report["results"][0]["entropy"], round(math.log2(15), 4))
        self.assertEqual(paranoia.calculate_entropy(bytes(range(256)) * 11), 8)

    def test_auto_step_is_independent_of_single_scale_chunk_option(self):
        opts = ("--json", "--auto", "--step", 64)
        short_chunk = self.cli(self.path, *opts, "--chunk", 32)
        long_chunk = self.cli(self.path, *opts, "--chunk", 256)
        for proc in (short_chunk, long_chunk):
            self.assertEqual(proc.returncode, 0, proc.stderr)
        first, second = (json.loads(proc.stdout) for proc in (short_chunk, long_chunk))
        self.assertEqual(first["results"], second["results"])
        self.assertEqual(first["params"]["window_steps"], {"32": 32, "64": 64, "128": 64, "256": 64})

    def test_reported_step_matches_window_for_short_input(self):
        self.path.write_bytes(bytes(range(32)))
        proc = self.cli(self.path, "--json", "--threshold", 5)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        report = json.loads(proc.stdout)
        self.assertEqual(report["params"]["step"], "32")
        self.assertEqual(report["total_hits"], 1)

    def test_invalid_threshold_fails_without_touching_existing_report(self):
        self.output.write_bytes(b"previous report")
        for threshold in ("nan", "inf", "-0.1", "8.1"):
            with self.subTest(threshold=threshold):
                result = self.cli(self.path, "--json", "--threshold=" + threshold, "--output", self.output)
                self.assertEqual(result.returncode, 1)
                self.assertIn(b"between 0 and 8", result.stderr)
                self.assertEqual(result.stdout, b"")
                self.assertEqual(self.output.read_bytes(), b"previous report")

    def test_empty_file_and_stdin_are_rejected_consistently(self):
        self.path.write_bytes(b"")
        for source in (self.path, "-"):
            result = self.cli(source, "--json", data=b"")
            self.assertEqual(result.returncode, 1)
            self.assertIn(b"Input is empty", result.stderr)
            self.assertEqual(result.stdout, b"")

    def test_quiet_report_keeps_final_count(self):
        result = self.cli(self.path, "--quiet")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, b"")
        self.assertIn(b"Found suspicious regions: 1", result.stdout)

    def test_unicode_path_in_text_report_under_cp1251(self):
        path = self.path.rename(self.path.with_name("\u4e2d.bin"))
        result = self.cli(path, "--quiet", env=os.environ | {"PYTHONIOENCODING": "cp1251"})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(br"\u4e2d.bin", result.stdout)
        self.assertIn(b"Found suspicious regions: 1", result.stdout)

    def test_custom_context_size_is_respected(self):
        data = b"A" * 52 + bytes(range(32, 86))
        for size in (0, 1, 32, 50, 106, 107):
            self.assertEqual(len(paranoia.best_context_sliding(data, size)), min(size, len(data)))

    def test_smart_context_matches_direct_search_including_ties(self):
        generator = random.Random(9929)
        ranges = (b"A" * 40 + bytes(range(32, 90)), generator.randbytes(128),
                  bytes(generator.randrange(32, 48) for _ in range(128)))
        for data in ranges:
            for size in (8, 32, 50):
                candidates = (data[start:start + size] for start in range(len(data) - size + 1))
                expected = max(candidates, key=reference_entropy)
                self.assertEqual(paranoia.best_context_sliding(data, size), paranoia.printable(expected, size))

    def test_text_smart_context_uses_full_entropy_precision(self):
        scan = paranoia.scan_block_rolling_generator(
            b"A" * 251 + b"B" * 250, 0, 500, 1, 0, True
        )
        hits = list(scan)
        self.assertLess(hits[0]["entropy"], hits[1]["entropy"])
        self.assertEqual(round(hits[0]["entropy"], 4), round(hits[1]["entropy"], 4))
        out = io.StringIO()
        self.assertEqual(paranoia.collect_hits_from_generator(iter(hits), out, 500, smart=True), 1)
        self.assertIn("0x00000001 (window start)", out.getvalue())

    def test_text_smart_computes_context_once_for_merged_region(self):
        data = random.Random(123).randbytes(1024)
        self.path.write_bytes(data)
        opts = ["--quiet", "--smart", "-c", "128", "-s", "32", "-t", "0"]
        expected = max(
            paranoia.scan_block_rolling_generator(data, 0, 128, 32, 0, True),
            key=lambda hit: hit["entropy"],
        )
        for force_streaming in (False, True):
            with self.subTest(force_streaming=force_streaming), contextlib.ExitStack() as stack:
                if force_streaming:
                    stack.enter_context(patch.object(paranoia.mmap, "mmap", side_effect=OSError))
                stack.enter_context(patch.object(sys, "argv", [paranoia.__file__, str(self.path), *opts]))
                context = stack.enter_context(patch.object(
                    paranoia, "best_context_sliding", wraps=paranoia.best_context_sliding
                ))
                out = stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
                self.assertEqual(paranoia.main(), 0)
                self.assertEqual(context.call_count, 1)
                self.assertIn(f'0x{expected["offset"]:08x} (window start): {json.dumps(expected["context"])}',
                              out.getvalue())

    def test_json_cap_includes_all_scales_and_warns_once(self):
        argv = [paranoia.__file__, str(self.path), "--json", "--auto", "-t", "0", "--max-hits", "7"]
        for force_streaming in (False, True):
            with self.subTest(force_streaming=force_streaming), contextlib.ExitStack() as stack:
                if force_streaming:
                    stack.enter_context(patch.object(paranoia.mmap, "mmap", side_effect=OSError))
                stack.enter_context(patch.object(sys, "argv", argv))
                scan = stack.enter_context(patch.object(
                    paranoia, "scan_block_rolling_generator", wraps=paranoia.scan_block_rolling_generator
                ))
                out = stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
                err = stack.enter_context(contextlib.redirect_stderr(io.StringIO()))
                self.assertEqual(paranoia.main(), 0)
                self.assertEqual(scan.call_count, 4)
                report = json.loads(out.getvalue())
                self.assertEqual(report["total_hits"], 7)
                self.assertEqual(report["params"]["max_hits"], "7")
                self.assertEqual(report["window_hits"], {"32": 2, "64": 2, "128": 2, "256": 1})
                self.assertEqual([hit["chunk_size"] for hit in report["results"]],
                                 [32, 64, 128, 256, 32, 64, 128])
                self.assertTrue(report["truncated"])
                self.assertEqual(err.getvalue().count("JSON hit limit reached (7), truncating."), 1)

    def test_json_redistributes_unused_slots_and_detects_exact_total(self):
        counts = {32: 1, 64: 0, 128: 7, 256: 2}
        args = argparse.Namespace(json=True, auto=True, chunk_sizes=list(counts),
                                  threshold=0, step=64, smart=False)

        def scan_window(size):
            for index in range(counts[size]):
                yield {"offset": index * min(size, 64), "entropy": 4, "chunk_size": size}

        for limit, expected, truncated in (
            (8, {"32": 1, "64": 0, "128": 5, "256": 2}, True),
            (10, {"32": 1, "64": 0, "128": 7, "256": 2}, False),
            (12, {"32": 1, "64": 0, "128": 7, "256": 2}, False),
        ):
            with self.subTest(limit=limit):
                args.max_hits = limit
                out, err = io.StringIO(), io.StringIO()
                with contextlib.redirect_stderr(err):
                    paranoia.collect_scan_results(args, out, scan_window)
                report = json.loads(out.getvalue())
                self.assertEqual(report["window_hits"], expected)
                self.assertEqual(report["total_hits"], sum(expected.values()))
                self.assertIs(report["truncated"], truncated)
                self.assertEqual(err.getvalue().count("truncating"), int(truncated))

    def test_json_interleaved_stream_resumes_each_scale_across_reads(self):
        class ShortReads(io.BytesIO):
            def read(self, size):
                return super().read(min(size, 137))

        data = random.Random(931).randbytes(1536)
        self.path.write_bytes(data)
        args = argparse.Namespace(json=True, auto=True, quiet=True, is_stdin=False,
                                  chunk_sizes=[32, 64, 128, 256], threshold=0, step=37,
                                  smart=True, max_hits=80)
        mapped, streamed = io.StringIO(), io.StringIO()
        with self.path.open("rb") as f, ShortReads(data) as stream:
            with contextlib.redirect_stderr(io.StringIO()):
                paranoia.scan_file_mmap(f, len(data), args, mapped)
                paranoia.scan_file_stream(stream, len(data), args, streamed)
        expected = json.loads(mapped.getvalue())
        self.assertEqual(expected["window_hits"], {"32": 20, "64": 20, "128": 20, "256": 20})
        self.assertGreater(expected["results"][-1]["offset"], 137 * 4)
        self.assertEqual(json.loads(streamed.getvalue()), expected)

    def test_exact_json_cap_is_not_truncated(self):
        argv = [paranoia.__file__, str(self.path), "--json", "-c", "256", "-s", "256",
                "--max-hits", "2"]
        out, err = io.StringIO(), io.StringIO()
        with (
            patch.object(sys, "argv", argv),
            contextlib.redirect_stdout(out),
            contextlib.redirect_stderr(err),
        ):
            self.assertEqual(paranoia.main(), 0)
        report = json.loads(out.getvalue())
        self.assertEqual(report["total_hits"], 2)
        self.assertFalse(report["truncated"])
        self.assertEqual(err.getvalue(), "")

    def test_json_writes_each_hit_before_reading_the_next(self):
        output = io.StringIO()
        args = argparse.Namespace(auto=False, max_hits=2)

        def hits():
            for index in range(3):
                if index:
                    self.assertIn(f'"offset": {index - 1}', output.getvalue())
                yield {"offset": index, "entropy": 4.123456}

        with contextlib.redirect_stderr(io.StringIO()):
            paranoia.write_json_report(args, output, hits())
        report = json.loads(output.getvalue())
        self.assertEqual(report["total_hits"], 2)
        self.assertTrue(report["truncated"])
        self.assertEqual(report["results"], [
            {"offset": 0, "entropy": 4.1235},
            {"offset": 1, "entropy": 4.1235},
        ])

    def test_invalid_max_hits_is_rejected_before_opening_output(self):
        self.output.write_bytes(b"previous report")
        for value in (-1, "1.5", "abc"):
            with self.subTest(value=value):
                result = self.cli(self.path, "--json", "--max-hits", value, "--output", self.output)
                self.assertEqual(result.returncode, 2)
                self.assertIn(b"--max-hits", result.stderr)
                self.assertEqual(self.output.read_bytes(), b"previous report")

    def test_zero_max_hits_preserves_all_auto_json_results(self):
        opts = ("--json", "--auto", "--smart")
        default = self.cli(self.path, *opts)
        unlimited = self.cli(self.path, *opts, "--max-hits", 0)
        self.assertEqual(default.returncode, 0, default.stderr)
        self.assertEqual(unlimited.returncode, 0, unlimited.stderr)
        self.assertEqual(unlimited.stderr, b"")
        report = json.loads(unlimited.stdout)
        self.assertEqual(report["params"]["max_hits"], "0")
        self.assertIs(report["truncated"], False)
        self.assertEqual(report["window_hits"], {"32": 16, "64": 8, "128": 7, "256": 6})
        self.assertEqual(report["total_hits"], 37)
        self.assertEqual(report["results"], json.loads(default.stdout)["results"])

    def test_max_hits_changes_only_json_output(self):
        opts = ("--quiet", "--auto", "--smart")
        baseline = self.cli(self.path, *opts)
        limited = self.cli(self.path, *opts, "--max-hits", 1)
        self.assertEqual(baseline.returncode, 0, baseline.stderr)
        self.assertEqual(limited.returncode, 0, limited.stderr)
        self.assertIn(b"Found suspicious regions: 4", baseline.stdout)
        self.assertEqual(limited.stdout, baseline.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)
