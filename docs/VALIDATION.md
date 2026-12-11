# Validation and performance

This page consolidates the validation and measurements preserved at [`v1.0.0`](https://github.com/Courtesyl/paranoia/tree/v1.0.0). The benchmark tables describe the original runs. The repository cleanup did not rerun the benchmarks or change the scanner.

## Differential testing

The [independent reference](../tests/reference_scanner.py) recalculates each byte histogram with `Counter` and uses `math.log2` for Shannon entropy. It handles borderline decisions by checking exact equality or using 85-digit `Decimal` arithmetic. The [differential harness](../tests/test_differential.py) compares the ordered offsets, actual window sizes, partial flags, and entropy values for both `mmap` and forced streaming. The absolute tolerance of `1e-9` applies to reported entropy values. Hit selection uses the exact comparison described below.

Seed `0x504152414E4F4941` generates 10,000 inputs of 1–4,096 bytes from five patterns: random bytes, zeros, repeats, alternating bytes, and structured data. The harness varies windows from 1 to 512 bytes, threshold from 0 to 8, and stride from one byte to steps above the nominal window size. It also exercises normalized thresholds. Dedicated cases cover five boundaries near the 1 MiB read buffer, 24 high-precision comparisons, 103 interval merges, eight JSON and gzip cases, and 12 diagnostic comparisons with a float-only reference.

The final audit and performance recovery runs found zero implementation or threshold-decision differences against the high-precision reference. Two diagnostics (`threshold-0-1` and `threshold-3-1`) reproduce rounding differences against the float-only reference. Exact comparison excludes both windows. Windows ran all 61 regression tests at the release. Linux ran 58 and skipped the three Windows-specific fast-path tests. Both platforms also ran eight CLI smoke tests and all 10,000 generated differential cases. [Release CI run](https://github.com/Courtesyl/paranoia/actions/runs/48740646578)

Run from the repository root. The harness accepts `--case` to replay one generated input and `--findings` to save original and minimized discrepancies.

```bash
python -B -m unittest -v tests.test_paranoia tests.test_final_audit tests.test_performance_recovery tests.test_cli_release
python -B -m tests.test_differential --seed 0x504152414E4F4941 --cases 10000
python -B -m tests.test_differential --fixture tests/fixtures/precise-1-0-2.json
```

The minimized inputs and metadata live in [`tests/fixtures`](../tests/fixtures). See [scanner semantics](../tests/SEMANTICS.md) for details of window alignment, deduplication, trailing windows, and serialization.

## Exact threshold comparison

The threshold `t` is the exact rational value of the binary64 produced by `argparse`. The audit used `Decimal.from_float()` to inspect it. For `AAB`, the input text `0.91829583405448951` is below the entropy `0.918295834054489514787…`, while its parsed value `0.918295834054489557019…` is above it. The CLI correctly excludes that window.

For a window of length `n` with byte counts `c`, the exact path bounds `n ln(n) − Σ c ln(c)` with integer intervals from directed bounds on `Decimal.ln()`. It compares this against `n t ln(2)` for an absolute threshold or `n t ln(min(n, 256)) / 8` with `--auto`. If the intervals overlap, prime factorization detects exact equality, and adaptive precision resolves the remaining cases. There is no acceptance epsilon. With `-t 0` filtering is disabled. Positive thresholds exclude a one-byte window, and windows of at least two bytes use the same formula at EOF.

The certified fast path on standard Windows x64 CPython 3.14 reuses the floating-point entropy estimate for full windows up to 4,096 bytes. It encloses log-table error and rounding error from `math.fsum` and division. If the estimate `Ĥ` has error bound `d` and the threshold lies in `[L, U]`, the scanner accepts at `Ĥ ≥ U + d` and rejects at `Ĥ < L − d`, with outward rounding. Uncertain cases, partial windows, larger windows, and unsupported platforms use the exact path.

The audit’s threshold fixtures all expect zero hits. The entropy margin below includes `--auto` normalization where applicable.

| Fixture | Input (hex) | `-t` | Mode | Parsed threshold minus decimal literal | Entropy minus effective threshold |
| --- | --- | --- | --- | ---: | ---: |
| `precise-0-1-0` | `414142` | `4.63504131428556` | auto | `+4.3204e-16` | `−1.9133e-17` |
| `precise-1-0-2` | `4141414242` | `0.9709505944546687` | single | `−8.2538e-18` | `−5.2748e-17` |
| `precise-1-1-2` | `4141414242` | `3.345325280632413` | auto | `+1.8961e-16` | `−1.0692e-16` |
| `precise-2-1-2` | `4141414141424243` | `3.4634531751877295` | auto | `+4.9123e-17` | `−4.8339e-17` |
| `precise-3-0-1` | `4141414142424243434445` | `2.1180782093497093` | single | `−4.8914e-17` | `−4.4374e-17` |
| `threshold-0-1` | `414142` | `0.9182958340544896` | single | `−4.2981e-17` | `−4.2232e-17` |
| `threshold-3-1` | `4141414142424243434445` | `2.1180782093497093` | single | `−4.8914e-17` | `−4.4374e-17` |

The audit also resolved a rounded `log₂(7)` that admitted a uniform seven-byte window at `-t 2.807354922057604`. Its exact entropy is about `2.80735492205760410744`, and the parsed threshold is about `2.80735492205760417406`. The next smaller float passes. On 257 zeros, `--auto -s 64 -t 6 --json` used to count a one-byte tail. With `-t 1e-323` it used to count four zero-entropy windows because normalization underflowed. Both cases now give zero hits. Regression tests cover trailing lengths of 1, 2, 3, 7, 15, 31, and 32 bytes, exact ties at thresholds 6 and 8, and a sign resolved at differences on the order of `1e-70`.

## Validation corpus

The corpus was scanned at `c8f8896` on Windows x64 with CPython 3.14.3 and zlib 1.3.2. It contains ten small synthetic files and six real PE files. There were 116 small-corpus runs and four full load runs. Each small run used JSON with `--max-hits 0` and finished with `truncated: false`. Timing includes process startup, scanning, and report writing. Corpus preparation and result parsing are separate. Peak memory is the child process `PeakWorkingSetSize` from Windows PSAPI. There was one measurement per input and profile.

### Labeled synthetic inputs

Overlapping and adjacent hits were merged across scales. An insertion is detected if at least one byte intersects the merged ranges. Byte recall measures the share of known insertion bytes that were covered. Background coverage measures the share of labeled background bytes that were covered. Boundary errors are median absolute offsets for detected insertions, using the merged interval of greatest overlap and the closest boundaries to break ties.

The three mixed files contain 23 insertions on zero, repeated, and structured backgrounds, with one insertion extending to EOF in each file.

| Profile | Insertions detected | At least 90% covered | Byte recall | Background covered | Start error (B) | End error (B) | Three runs (s) | Peak (MiB) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `-c 256 -s 64 -t 6` | 13/23 | 13 | 96.27% | 0.809% | 69.0 | 49.0 | 0.88 | 20.90 |
| `-c 256 -s 64 -t 7` | 11/23 | 10 | 80.26% | 0.061% | 15.0 | 15.0 | 0.92 | 20.80 |
| `-c 256 -s 256 -t 6` | 11/23 | 7 | 86.13% | 0.128% | 69.0 | 62.0 | 0.88 | 20.93 |
| `-c 64 -s 16 -t 5` | 19/23 | 19 | 98.99% | 0.230% | 11.0 | 12.0 | 0.91 | 20.89 |
| `-c 64 -s 8 -t 5` | 20/23 | 20 | 99.32% | 0.310% | 14.0 | 13.0 | 0.93 | 20.97 |
| `--auto -s 64 -t 6` | 22/23 | 19 | 99.66% | 0.932% | 23.5 | 39.0 | 0.94 | 20.98 |
| `--auto -s 16 -t 6` | 23/23 | 23 | 100.00% | 1.426% | 57.0 | 56.0 | 1.24 | 20.90 |
| `--auto -s 64 -t 7` | 22/23 | 16 | 98.34% | 0.116% | 9.0 | 7.0 | 0.97 | 20.88 |

| Profile | Up to 64 B | 65–255 B | At least 256 B |
| --- | ---: | ---: | ---: |
| `-c 256 -s 64 -t 6` | 0/7 | 4/7 | 9/9 |
| `-c 256 -s 64 -t 7` | 0/7 | 3/7 | 8/9 |
| `-c 256 -s 256 -t 6` | 0/7 | 2/7 | 9/9 |
| `-c 64 -s 16 -t 5` | 3/7 | 7/7 | 9/9 |
| `-c 64 -s 8 -t 5` | 4/7 | 7/7 | 9/9 |
| `--auto -s 64 -t 6` | 6/7 | 7/7 | 9/9 |
| `--auto -s 16 -t 6` | 7/7 | 7/7 | 9/9 |
| `--auto -s 64 -t 7` | 6/7 | 7/7 | 9/9 |

Coverage as a percentage of the control file.

| Control | Bytes | `-c 256 -s 64 -t 6` | `-c 256 -s 64 -t 7` | `-c 64 -s 16 -t 5` | `--auto -s 64 -t 6` | `--auto -s 64 -t 7` |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Zeros | 65,536 | 0.00% | 0.00% | 0.00% | 0.00% | 0.00% |
| Repeated `ABCD` | 65,536 | 0.00% | 0.00% | 0.00% | 0.00% | 0.00% |
| Repeated byte cycle | 65,536 | 100.00% | 100.00% | 100.00% | 100.00% | 100.00% |
| Structured records | 65,536 | 0.00% | 0.00% | 0.00% | 0.00% | 0.00% |
| Random bytes | 65,536 | 100.00% | 100.00% | 100.00% | 100.00% | 100.00% |
| zlib of records | 14,159 | 100.00% | 0.00% | 99.77% | 100.00% | 99.10% |
| gzip of random bytes | 65,574 | 100.00% | 100.00% | 100.00% | 100.00% | 100.00% |

#### Input generation

The uncompressed controls use 65,536 bytes. Construct the zeros, `ABCD`, and 0–255 cycle by repetition. The random control uses `random.Random(0x50415241).randbytes(65536)`. Compress the record control with `zlib.compress(..., level=6)`. The gzip control uses random bytes from seed `0x50415242`, compression level `6`, and `mtime=0`.

For structured data, concatenate records for `i = 0, 1, …` and truncate to the required length. The 12-byte field is padded by `struct.pack`.

```python
labels = (b"ACTIVE", b"STANDBY", b"RETRY", b"COMPLETE")
record = struct.pack("<4sIHHQ12s", b"REC1", i, i % 17, i * 3 % 192,
                     1_700_000_000 + i * 7, labels[i % 4])
```

Each mixed input is 65,593 bytes. Overwrite each offset in order with the listed payload. Use one `Random` object per file, with seed `0x50415241 + 10`, `+ 11`, or `+ 12` respectively. All random draws are `randbytes(n)` and reuse that object in the order shown. Use the same compression settings as for the controls.

| Background | Offsets and payloads in order |
| --- | --- |
| Zeros | Random payloads of lengths `31, 63, 127, 255, 513, 1025, 4096, 97` at `1031, 8221, 16403, 24441, 33153, 41743, 49231, 65496` |
| Repeated `ABCD` | Gzip of 32 random bytes at `1043`, 44 random at `6911`, zlib of 4,096 record bytes at `13207`, gzip of 224 random at `19771`, 1,023 random at `28699`, zlib of 2,449 random at `41413`, 63 random at `65530` |
| Structured records | 15 random at `1217`, 33 random at `6967`, 127 random at `13527`, 255 random at `21573`, zlib of 8,192 record bytes at `29833`, gzip of 511 random at `39387`, 3,501 random at `47249`, 130 random at `65463` |

The labeled range runs from the overwrite offset to that offset plus the encoded payload length. Run each profile with `python paranoia.py INPUT PROFILE_OPTIONS --json --max-hits 0` and use the union of reported windows to calculate the coverage metrics.

### Real PE files

The Windows system executables and DLLs came from `System32`. The sixth executable was the CPython used for the benchmark. Copies were scanned and SHA-256 was checked against the originals before and after the runs. Section coverage uses the raw file offsets and sizes from the PE section table. The percentages represent entropy-selected file coverage. There was no malware or content classification ground truth for these files. In `--auto -t 6` the effective threshold is 3.75 bits per byte at 32 bytes and 4.5 at 64 bytes.

| File | Bytes | Baseline hits | `-c 256 -s 64 -t 6` | `-c 256 -s 64 -t 7` | `-c 256 -s 256 -t 6` | `-c 64 -s 16 -t 5` | `--auto -s 64 -t 6` | `--auto -s 64 -t 7` |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `cmd.exe` | 339,968 | 87 | 1.9% | 1.2% | 1.6% | 17.1% | 66.5% | 16.1% |
| `notepad.exe` | 360,448 | 1,276 | 23.4% | 21.7% | 22.7% | 29.6% | 68.1% | 30.1% |
| `kernel32.dll` | 862,048 | 543 | 5.3% | 2.7% | 3.8% | 18.3% | 71.2% | 16.9% |
| `bcrypt.dll` | 195,144 | 283 | 11.5% | 6.2% | 9.2% | 20.7% | 65.5% | 19.6% |
| `ntdll.dll` | 2,575,072 | 1,688 | 5.5% | 2.6% | 4.2% | 21.7% | 61.0% | 17.9% |
| `python.exe` | 102,226 | 434 | 27.7% | 25.4% | 27.0% | 29.8% | 42.9% | 28.8% |

| Profile | Six runs (s) | Maximum working set (MiB) |
| --- | ---: | ---: |
| `-c 256 -s 64 -t 6` | 3.98 | 23.34 |
| `-c 256 -s 64 -t 7` | 4.08 | 23.42 |
| `-c 256 -s 256 -t 6` | 2.42 | 23.00 |
| `-c 64 -s 16 -t 5` | 5.99 | 23.36 |
| `--auto -s 64 -t 6` | 9.54 | 23.34 |
| `--auto -s 64 -t 7` | 7.83 | 22.98 |

The baseline covered 74,112 of 126,976 bytes in `notepad.exe` `.rsrc`, and 40,832 bytes in `.text` and 36,864 bytes in `.rdata` in `ntdll.dll`. Most selected bytes in `bcrypt.dll` were outside the PE section ranges.

These SHA-256 values identify the measured builds. System updates can change the files.

```text
ccd79a7568ea9240ccd6fe124807b9d3e4dbc3a4cf92954299ac3029f4a91d02  cmd.exe
2d0b3948c1edc5c6a1d1f3e3658613252cfbbfa1b98b46cb7cc8e5bf2efb158f  notepad.exe
4851a2b1b4feda8c7ed37d2fae1452bc16cfee8b302268898793f162bb39466f  kernel32.dll
638ec208fb1d03a22c4e9c7eab077354ddee9322b8cf8b92a3b4eb40da974949  bcrypt.dll
7506e16aad8457c41b51983d98eb7fedf58b3f9a0cf006bc4702d83637adf0e6  ntdll.dll
d6ce22aed0f646654db30776e48cf31c25dce03b1ae82b1f61de08eba2e14d55  python.exe
```

## Full 64 and 256 MiB scans

The load inputs consist of materialized 4 MiB blocks. Each contains 1 MiB of zeros, 1 MiB of repeated `ABCD`, and 2 MiB of random data. For each file size in MiB, seed `random.Random(741085 + size)` once and call `randbytes(1024**2)` twice per block. The four runs used `-c 256 -s 256 -t 6 --max-hits 0` and merged text output. stdin was provided by redirecting the binary file descriptor. The JSON hit cap does not apply to text, so all scans reached EOF.

| Input | Backend | Processed bytes | Windows checked | Hits | Ranges | Time (s) | MiB/s | Peak working set (MiB) | Peak commit (MiB) | Report (B) |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 64 MiB | `mmap` | 67,108,864 | 262,144 | 131,072 | 16 | 6.47 | 9.89 | 84.79 | 15.05 | 1,007 |
| 64 MiB | stdin | 67,108,864 | 262,144 | 131,072 | 16 | 6.34 | 10.09 | 22.77 | 16.72 | 917 |
| 256 MiB | `mmap` | 268,435,456 | 1,048,576 | 524,288 | 64 | 26.89 | 9.52 | 276.77 | 15.36 | 2,833 |
| 256 MiB | stdin | 268,435,456 | 1,048,576 | 524,288 | 64 | 27.88 | 9.18 | 22.77 | 16.74 | 2,741 |

Both backends recovered every labeled range exactly on these aligned inputs. Checked windows equal the input length divided by 256. Hits equal the covered bytes divided by 256. The `mmap` working set includes resident pages from the mapped input, while the commit column shows the separately recorded committed memory.

## Historical JSON performance

Both historical series ran on Windows x64 with CPython 3.14.3. Each input size used fresh `random.Random(71429)` and successive `randbytes(1024**2)` blocks. Measurements include process startup, scanning, and output, with peak working set as the memory metric. All runs used `--auto --smart -s 64 -t 6`, plain `--json` or an output path ending in `.json.gz`.

### Final audit, 1,000,000-hit cap

Each cell is one measurement. The 1 MiB scans exported 81,917 matches and reached EOF. The 16 and 64 MiB scans stopped at one million matches, 250,000 per scale. The output row SHA-256 matched in every before/after pair.

| Input | Format | Before (s) | After (s) | Change | Peak before (MiB) | Peak after (MiB) |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| 1 MiB | JSON | 3.252 | 4.133 | +27.1% | 21.01 | 21.50 |
| 1 MiB | gzip | 3.258 | 4.056 | +24.5% | 22.05 | 22.68 |
| 16 MiB | JSON | 44.657 | 55.251 | +23.7% | 34.82 | 35.71 |
| 16 MiB | gzip | 42.331 | 55.181 | +30.4% | 36.18 | 36.33 |
| 64 MiB | JSON | 41.685 | 55.630 | +33.5% | 35.25 | 35.32 |
| 64 MiB | gzip | 42.125 | 55.373 | +31.4% | 35.79 | 36.83 |

### Fast-path recovery, 100,000-hit cap

These are medians from three runs per size, format, and revision. The series tested three revisions: a pre-audit snapshot (source SHA-256 `970FAB35852B094D1875985661842DABE9F2EF6B2B97DE894CD38B22ED8465F3`), audited `v0.9`, and optimized `c8f8896`. The output row hash and window counters matched across revisions and formats. The 1 MiB input reached EOF after 81,920 windows and 81,917 hits, covering 1,048,576 input bytes and 8,388,160 bytes across all windows. For both larger inputs, the cap stopped the scan at 100,000 hits after 100,001 windows, covering a 1,600,192-byte prefix and 12,000,032 window bytes. Timings for those inputs characterize only the scanned prefix.

| Input | Format | Pre-audit (s) | `v0.9` (s) | Optimized (s) | Time saved vs `v0.9` | Pre-audit peak (MiB) | `v0.9` peak (MiB) | Optimized peak (MiB) |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 MiB | JSON | 3.367 | 4.378 | 3.421 | 21.9% | 20.95 | 21.35 | 21.70 |
| 1 MiB | gzip | 3.228 | 3.992 | 3.493 | 12.5% | 22.14 | 22.07 | 22.99 |
| 16 MiB | JSON | 4.914 | 5.976 | 4.404 | 26.3% | 21.13 | 21.89 | 22.43 |
| 16 MiB | gzip | 5.063 | 6.039 | 4.122 | 31.7% | 22.36 | 22.63 | 23.58 |
| 64 MiB | JSON | 4.139 | 5.509 | 3.990 | 27.6% | 21.51 | 21.64 | 22.40 |
| 64 MiB | gzip | 4.453 | 5.712 | 4.314 | 24.5% | 22.24 | 22.63 | 23.29 |

On 1 MiB plain JSON, `cProfile` attributed 4.875 CPU seconds to window selection and entropy in `v0.9` and 2.781 seconds after optimization, with 0.125 seconds separately attributed to setting up bounds. The optimized scanner sent four trailing windows through integer comparison and zero windows through the higher-precision refinement. It needed neither on the capped inputs. A separate exact-tie control used 256 identical windows of `bytes(range(256))` at the `H = 8` threshold. All revisions produced 256 identical rows, and the optimized version sent all 256 ties to refinement with one cache miss.

## Limits

- Shannon entropy measures local byte distribution. A deterministic cycle can score highly, and even data in the same compression format can have different scores. Identifying encrypted, packed, or malicious content requires other evidence.
- Window size, stride, alignment, and neighbors affect detection and boundary accuracy. PE percentages apply to six particular file builds. The labeled synthetic sample measures recovery on those inputs.
- The certified fast path assumes the usual IEEE 754 rounding on supported Windows x64 CPython 3.14 builds. Other supported builds use the exact path. Inputs with many near-threshold windows can require frequent refinement.
- `--auto` needs seekable input. Small strides, multiple scales, and unrestricted JSON increase work or output volume. The complete 64 and 256 MiB measurements apply to merged single-scale text. The capped JSON measurements, including gzip, apply to their recorded prefixes.

## Archived reports and raw measurements

The full reports and all 54 individual JSON/gzip recovery runs remain available at the release tag.

- [Final correctness audit](https://github.com/Courtesyl/paranoia/blob/v1.0.0/FINAL_AUDIT.md)
- [Performance recovery report](https://github.com/Courtesyl/paranoia/blob/v1.0.0/PERFORMANCE_RECOVERY.md) and [raw measurements](https://github.com/Courtesyl/paranoia/blob/v1.0.0/PERFORMANCE_RECOVERY_BENCHMARK.json)
- [Synthetic and real-world validation report](https://github.com/Courtesyl/paranoia/blob/v1.0.0/REAL_WORLD_VALIDATION.md)
