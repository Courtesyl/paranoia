# Paranoia Entropy Scanner 1.0.0

Paranoia scans binary files for windows with high byte-wise Shannon entropy. It reports file offsets and window sizes so you can inspect regions of interest in executables, firmware, and other binary data. It accepts PE, ELF, and arbitrary byte streams. Offsets are relative to the file.

Paranoia uses a rolling histogram for overlapping windows, memory maps regular files when possible, and can scan stdin incrementally. It provides merged text regions, per-window JSON, gzip-compressed JSON, and optional printable context.

## Requirements and installation

Use CPython 3.14 on x64 Windows or Linux. These are the targets of the test matrix. Paranoia is a single Python file and uses only the standard library. Keep `paranoia.py` in the project directory or copy it to a directory of your choice. No package installation is required.

```console
python paranoia.py --version
'Paranoia' v1.0.0 (MIT)
```

Use `python3` in the examples if that is your Python 3.14 command. The certified floating-point fast path is limited to supported Windows x64 CPython 3.14 builds. Linux uses the exact threshold comparison.

## Usage

```bash
python paranoia.py example.exe -c 256 -s 64 -t 6
python paranoia.py example.elf --auto -s 64 -t 7 --json
python paranoia.py firmware.bin --auto --smart --max-hits 0 -o report.json.gz
python paranoia.py "folder with spaces/firmware.bin" --json -o report.json
```

| Option | Behavior |
| --- | --- |
| `-c`, `--chunk` | Window size in bytes. Default `256` for a single-scale scan. |
| `-s`, `--step` | Distance between window starts. Default `64`. The effective step is at most the window size. Smaller steps check more positions. |
| `-t`, `--threshold` | Entropy threshold from `0` to `8`. Default `6`. See [Thresholds](#thresholds). |
| `--auto` | Scan nominal window sizes `32`, `64`, `128`, and `256` on a seekable file. |
| `--smart` | Select a high-entropy printable context snippet on strong hits. In text mode it shows context from the highest-entropy window in each merged region. |
| `--json` | Write per-window JSON. Without this option, reports are text unless the output path ends in `.json.gz`. |
| `-o`, `--output` | Write the report to a file. A `.json.gz` suffix selects gzip JSON automatically. Otherwise reports go to stdout if no output path is given. |
| `--max-hits` | Maximum exported JSON hits across all scales, default `1000000`. Use `0` to scan and export without that cap. Text scanning runs to EOF. |
| `--quiet` | Suppress progress messages. |

Use `-` as the input path for a binary stream. stdin supports one scale. `--auto` requires a seekable file.

```bash
python paranoia.py - -c 256 -s 64 -t 6 --json < firmware.bin
```

In PowerShell, use `cmd.exe` to pass the binary input without text conversion.

```powershell
cmd.exe /d /c 'python paranoia.py - -c 256 -s 64 -t 6 --json < firmware.bin'
```

### Thresholds

In a single-scale scan, `-t 6` is an absolute cutoff of 6 bits per byte. A window qualifies when its Shannon entropy is at least the cutoff. In `--auto`, `-t 6` means 6/8 of the theoretical maximum for each window. For a window containing `n` bytes the maximum is `log2(min(n, 256))`, so the cutoff is 3.75 bits per byte at 32 bytes and 6 bits per byte at 256 bytes. A positive threshold excludes one-byte windows, which have no variation. `-t 0` disables entropy filtering.

The CLI interprets thresholds as Python binary64 values and uses that value for selection. The entropy displayed in JSON is rounded to four decimals independently of the decision. See [scanner semantics](tests/SEMANTICS.md) for precise threshold and end-of-file behavior.

### Recommended profiles

**Baseline scan**

```bash
python paranoia.py firmware.bin -c 256 -s 64 -t 6
```

Start here for a broad scan of executables and longer regions. This profile found all nine labeled insertions of at least 256 bytes, and 13 of 23 insertions overall, in the [validation corpus](REAL_WORLD_VALIDATION.md).

**Short high-entropy regions**

```bash
python paranoia.py firmware.bin --auto -s 64 -t 7
```

On the same corpus this found 22 of 23 insertions, with 0.116% of labeled background bytes marked. The median absolute boundary errors were 9 bytes at the start and 7 at the end among detected insertions. The multiple scales increase work and may yield more reports on real executables.

**More sensitive scan**

```bash
python paranoia.py firmware.bin --auto -s 16 -t 6
```

This found all 23 insertions, marked 1.426% of labeled background, and had median start and end errors of 57 and 56 bytes. Denser sampling and overlap increase coverage, output volume, and the amount of neighboring material included in merged regions. Treat the profiles as starting points and tune them to the input and the region sizes of interest.

The validation report includes the summary tables. The generated corpus and raw validation JSON are local test artifacts.

## Reading the output

For a 512-byte file made from two repetitions of `bytes(range(256))`, a text scan at `-c 256 -s 256 -t 6` reports this merged, end-exclusive region.

```text
0x00000000 - 0x00000200 (window 256)
```

JSON reports individual windows. For the same file with `--json --max-hits 1`, the result fields are as follows. The full report also includes `params`.

```json
{
  "results": [
    {"offset": 0, "entropy": 8.0, "context": "................................", "chunk_size": 256}
  ],
  "total_hits": 1,
  "truncated": true
}
```

`offset` and `chunk_size` are byte counts. `partial: true` marks a trailing window shorter than its nominal size. Multi-scale JSON includes `window_hits` for hits per scale. When a JSON cap is reached and further hits exist, `truncated` is true and scanning stops early. With `--max-hits 0`, every matching window is emitted. Reports written to regular files use UTF-8 and replace the destination after a successful write.

## Limitations

- High entropy is an observation about the byte distribution in a window. Compression, encryption, and even a deterministic repeating cycle can produce it. Entropy alone cannot establish that data is encrypted, packed, or malicious.
- Region boundaries are estimates. Window size, step, and neighboring bytes affect both detection and localization. Short or mixed regions may be missed.
- Very small steps and multiple scales increase CPU time. Memory-mapped scans can make much of the input resident. Single-scale stdin and merged text reports are useful for large inputs with a constrained memory or output budget.

## Tests

Run from the project directory. Tests use the standard library and generate their own inputs.

```bash
python -B -m unittest -v test_paranoia tests.test_final_audit tests.test_performance_recovery
python -B -m unittest -v tests.test_cli_release
python -B -m tests.test_differential --seed 0x504152414E4F4941 --cases 10000
```

The differential harness compares memory mapping and forced streaming with an independent reference. The regression and CLI suites cover threshold boundaries, the exact fallback, Unicode paths, JSON/gzip, and capped and uncapped output. GitHub Actions is configured for Windows and Linux x64 with Python 3.14.

## License

Paranoia is distributed under the [MIT License](LICENSE). See the [changelog](CHANGELOG.md) for release changes.
