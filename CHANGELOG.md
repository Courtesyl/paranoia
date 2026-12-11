# Changelog

## 1.0.0

- Added an English usage guide with validated scan profiles, output examples, and method limitations.
- Added a Windows and Linux x64 Python 3.14 test workflow and CLI smoke tests for UTF-8, gzip, stdin, and the exact fallback.
- Set the CLI version to `1.0.0` and added the MIT license file.
- Included the results of real-world validation and documented the file-size and output limits of those measurements.
- Carried forward the certified Windows fast path from `make_faster`. Near-threshold windows and unsupported builds use the exact comparison from the final audit.

## 0.9

- Hardened exact Shannon entropy comparisons, including binary64 thresholds, ties, and partial windows at EOF.
- Added the independent differential harness and threshold regression fixtures.
- Added streaming stdin and atomic regular-file report writes.
- Preserved multi-scale JSON with a shared configurable hit cap, unlimited output, and gzip support.
