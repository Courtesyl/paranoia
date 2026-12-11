#!/usr/bin/env python3

import math
import mmap
import os
import stat
import sys
import sysconfig
import argparse
import gzip
import json
import io
import tempfile
from collections import Counter, deque
from contextlib import ExitStack, contextmanager
from decimal import Decimal, localcontext
from fractions import Fraction
from functools import lru_cache, partial

VERSION = "1.0.0"
MAX_CHUNK_SIZE = 10 * 1024 * 1024
DEFAULT_SCALES = [32, 64, 128, 256]
STREAM_BLOCK_SIZE = 1024 * 1024
DEFAULT_MAX_HITS = 1_000_000
SMART_MARGIN = 0.2
CONTEXT_SIZE = 32
CONTEXT_COUNT_PRODUCTS = (1,) + tuple(count ** count for count in range(1, CONTEXT_SIZE + 1))
ENTROPY_TABLE_MAX_SIZE = 4096
PRINTABLE_BYTES = bytes(byte if 32 <= byte <= 126 else ord(".") for byte in range(256))
LOG_PLACES = 18
FLOAT_FAST_PATH = (
    sys.implementation.name == "cpython"
    and sys.version_info[:2] == (3, 14)
    and sys.platform == "win32"
    and sysconfig.get_platform() in {"win-amd64", "mingw_x86_64_ucrt_gnu"}
    and sys.maxsize > 2**32
    and (sys.float_info.radix, sys.float_info.mant_dig, sys.float_info.max_exp, sys.float_info.rounds)
    == (2, 53, 1024, 1)
)

def calculate_entropy(data):
    if not data:
        return -1.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    return entropy_from_counts(counts, len(data))

@lru_cache(maxsize=8)
def entropy_terms(size):
    if size <= ENTROPY_TABLE_MAX_SIZE:
        return (0.0,) + tuple(count * math.log2(size / count) for count in range(1, size + 1))
    return None

def entropy_from_counts(counts, size, terms=None):
    return entropy_from_frequencies([count for count in counts if count], size, terms)

def entropy_from_frequencies(frequencies, size, terms=None):
    if min(frequencies) == max(frequencies):
        return math.log2(len(frequencies))
    if terms is not None:
        return math.fsum(map(terms.__getitem__, frequencies)) / size
    return math.fsum(count * math.log2(size / count) for count in frequencies) / size

@lru_cache(maxsize=8192)
def log_bounds(value, places):
    """Return integer bounds on ln(value) scaled by 10**places."""
    if value == 1:
        return 0, 0
    with localcontext() as ctx:
        ctx.prec = places + 24
        rounded = Decimal(value).ln()
        # Decimal.ln is correctly rounded. The neighboring values enclose it.
        lower = int(rounded.next_minus().scaleb(places))
        upper = int(rounded.next_plus().scaleb(places)) + 1
    assert upper - lower <= 2
    return lower, upper

def log2_bounds(value):
    lo, hi = log_bounds(value, LOG_PLACES)
    lo2, hi2 = log_bounds(2, LOG_PLACES)
    return Fraction(lo, hi2), Fraction(hi, lo2)

@lru_cache(maxsize=1)
def uniform_entropy_error():
    error = Fraction(0)
    for symbols in range(2, 257):
        lo, hi = log2_bounds(symbols)
        observed = Fraction(math.log2(symbols))
        error = max(error, observed - lo, hi - observed)
    return error

@lru_cache(maxsize=16)
def entropy_error(size):
    size_lo, size_hi = log_bounds(size, LOG_PLACES)
    ln2_lo, ln2_hi = log_bounds(2, LOG_PLACES)
    error = Fraction(0)
    for count, term in enumerate(entropy_terms(size)[1:], 1):
        count_lo, count_hi = log_bounds(count, LOG_PLACES)
        lo = Fraction(max(0, size_lo - count_hi), ln2_hi)
        hi = Fraction(size_hi - count_lo, ln2_lo)
        observed = Fraction(term) / count
        error = max(error, observed - lo, hi - observed)
    if error > 1:
        return None
    # Weighted term errors sum to at most n*error. The nonnegative terms
    # sum to at most 9*n. Bound fsum and the final division by full ulps.
    rounding = Fraction(math.ulp(16.0 * size)) / size + Fraction(math.ulp(16.0))
    return max(error + rounding, uniform_entropy_error())

def outward_float(value, upper):
    rounded = float(value)
    if upper:
        while Fraction(rounded) < value:
            rounded = math.nextafter(rounded, math.inf)
    else:
        while Fraction(rounded) > value:
            rounded = math.nextafter(rounded, -math.inf)
    return rounded

@lru_cache(maxsize=512)
def fast_threshold(size, threshold, normalized):
    if not FLOAT_FAST_PATH or not 1 < size <= ENTROPY_TABLE_MAX_SIZE:
        return None
    error = entropy_error(size)
    if error is None:
        return None
    value = Fraction(float(threshold))
    lower = upper = value
    if normalized:
        lo, hi = log2_bounds(min(size, 256))
        lower, upper = value * lo / 8, value * hi / 8
    return outward_float(lower - error, False), outward_float(upper + error, True)

def weighted_log(count):
    return count * log_bounds(count, LOG_PLACES)[0]

@lru_cache(maxsize=16)
def weighted_log_table(size):
    return (0,) + tuple(weighted_log(count) for count in range(1, size + 1))

@lru_cache(maxsize=512)
def threshold_enclosure(size, threshold, normalized):
    numerator, denominator = float(threshold).as_integer_ratio()
    base = min(size, 256) if normalized else 2
    if normalized:
        denominator *= 8
    lower, upper = log_bounds(base, LOG_PLACES)
    limit_lower = size * numerator * lower // denominator
    limit_upper = -(-size * numerator * upper // denominator)
    return size * log_bounds(size, LOG_PLACES)[0], 2 * size, limit_lower, limit_upper, numerator, denominator, base

@lru_cache(maxsize=1024)
def prime_factors(value):
    factors = []
    divisor = 2
    while divisor * divisor <= value:
        while value % divisor == 0:
            factors.append(divisor)
            value //= divisor
        divisor += 1 if divisor == 2 else 2
    if value > 1:
        factors.append(value)
    return tuple(factors)

@lru_cache(maxsize=128)
def resolve_threshold(frequencies, numerator, denominator, base):
    size = sum(frequencies)
    # Clear the binary denominator in n*ln(n) - sum(c*ln(c)) - n*t*ln(base).
    powers = Counter()
    for value, coefficient in ((size, size * denominator), (base, -size * numerator)):
        for prime in prime_factors(value):
            powers[prime] += coefficient
    for count, multiplicity in Counter(frequencies).items():
        for prime in prime_factors(count):
            powers[prime] -= count * multiplicity * denominator
    remaining = [(prime, exponent) for prime, exponent in powers.items() if exponent]
    if not remaining:
        return True  # Exact equality by unique prime factorization.

    places = LOG_PLACES
    while True:
        lower = upper = 0
        for prime, exponent in remaining:
            lo, hi = log_bounds(prime, places)
            if exponent < 0:
                lo, hi = hi, lo
            lower += exponent * lo
            upper += exponent * hi
        if lower >= 0:
            return True
        if upper < 0:
            return False
        places *= 2

def integer_threshold_match(frequencies, size, enclosure, use_table):
    start, error, limit_lower, limit_upper, numerator, denominator, base = enclosure
    lookup = weighted_log_table(size).__getitem__ if use_table else weighted_log
    center = start - sum(map(lookup, frequencies))
    # Both n*ln(n) and sum(c*ln(c)) have width at most 2*n.
    if center - error >= limit_upper:
        return True
    if center + error < limit_lower:
        return False
    return resolve_threshold(tuple(sorted(frequencies)), numerator, denominator, base)

def matched_entropy(counts, size, terms, enclosure, fast=None):
    frequencies = [count for count in counts if count]
    if enclosure is not None:
        # Positive thresholds require variation, including when a one-byte Hmax is zero.
        if len(frequencies) == 1:
            return None
        if fast is not None:
            entropy = entropy_from_frequencies(frequencies, size, terms)
            if entropy >= fast[1]:
                return entropy
            if entropy < fast[0]:
                return None
            return entropy if integer_threshold_match(frequencies, size, enclosure, True) else None
        if not integer_threshold_match(frequencies, size, enclosure, terms is not None):
            return None
    return entropy_from_frequencies(frequencies, size, terms)

def printable(data, max_len=CONTEXT_SIZE):
    return bytes(data[:max_len]).translate(PRINTABLE_BYTES).decode("ascii")

def best_short_context_start(chunk, size):
    # At fixed length, maximum entropy minimizes the product of count**count.
    factors = CONTEXT_COUNT_PRODUCTS
    counts = [0] * 256
    score = 1
    for byte in chunk[:size]:
        count = counts[byte]
        if count:
            score = score // factors[count] * factors[count + 1]
        counts[byte] += 1

    best_score = score
    best_start = 0
    for start in range(1, len(chunk) - size + 1):
        if best_score == 1:
            break
        old = chunk[start - 1]
        new = chunk[start + size - 1]
        if old == new:
            continue
        old_count, new_count = counts[old], counts[new]
        counts[old] = old_count - 1
        counts[new] = new_count + 1
        score //= factors[old_count] * factors[new_count]
        score *= factors[old_count - 1] * factors[new_count + 1]
        if score < best_score:
            best_score = score
            best_start = start
    return best_start

def best_context_sliding(chunk, ctx_size=CONTEXT_SIZE):
    if ctx_size <= 0:
        return ""
    if len(chunk) <= ctx_size:
        return printable(chunk, ctx_size)
    if ctx_size <= CONTEXT_SIZE:
        start = best_short_context_start(chunk, ctx_size)
        return printable(chunk[start:start + ctx_size], ctx_size)

    counts = Counter(chunk[:ctx_size])
    terms = entropy_terms(ctx_size)
    max_ent = entropy_from_counts(counts.values(), ctx_size, terms)
    entropy_limit = math.log2(min(ctx_size, 256))
    best_start = 0
    for i in range(1, len(chunk) - ctx_size + 1):
        if max_ent == entropy_limit:
            break
        old = chunk[i - 1]
        new = chunk[i + ctx_size - 1]
        if old == new:
            continue
        counts[old] -= 1
        if not counts[old]:
            del counts[old]
        counts[new] += 1
        ent = entropy_from_counts(counts.values(), ctx_size, terms)
        if ent > max_ent:
            max_ent = ent
            best_start = i
    return printable(chunk[best_start:best_start + ctx_size], ctx_size)

def window_threshold(args, csize):
    if args.auto:
        return args.threshold * math.log2(min(csize, 256)) / 8
    return args.threshold

def window_context(block, offset, size, smart):
    if smart and size > CONTEXT_SIZE:
        return best_context_sliding(block[offset:offset + size])
    return printable(block[offset:offset + min(CONTEXT_SIZE, size)])

def scan_block_rolling_generator(
    block, base_offset, chunk_size, step, threshold, smart, *, include_context=True,
    defer_context=False, at_eof=True, auto_threshold=None
):
    def make_hit(offset, size, entropy, cutoff=threshold):
        hit = {"offset": base_offset + offset, "entropy": entropy}
        if include_context:
            use_smart = smart and entropy >= cutoff + SMART_MARGIN
            if defer_context:
                hit["context"] = partial(window_context, block, offset, size, use_smart)
            else:
                hit["context"] = window_context(block, offset, size, use_smart)
        hit["chunk_size"] = size
        return hit

    actual_step = min(step, chunk_size)
    if actual_step <= 0:
        return

    max_start = len(block) - chunk_size
    raw_threshold = threshold if auto_threshold is None else auto_threshold
    full_enclosure = None
    fast = None
    if max_start >= 0 and raw_threshold:
        full_enclosure = threshold_enclosure(chunk_size, raw_threshold, auto_threshold is not None)
        fast = fast_threshold(chunk_size, raw_threshold, auto_threshold is not None)

    if max_start >= 0 and actual_step == chunk_size:
        terms = entropy_terms(chunk_size)
        for offset in range(0, max_start + 1, actual_step):
            counts = Counter(block[offset:offset + chunk_size])
            entropy = matched_entropy(counts.values(), chunk_size, terms, full_enclosure, fast)
            if entropy is not None:
                yield make_hit(offset, chunk_size, entropy)
    elif max_start >= 0:
        terms = entropy_terms(chunk_size)
        counts = [0] * 256
        for b in block[:chunk_size]:
            counts[b] += 1
        entropy = matched_entropy(counts, chunk_size, terms, full_enclosure, fast)
        if entropy is not None:
            yield make_hit(0, chunk_size, entropy)

        for offset in range(actual_step, max_start + 1, actual_step):
            for i in range(offset - actual_step, offset):
                old_byte = block[i]
                counts[old_byte] -= 1
            for i in range(offset + chunk_size - actual_step, offset + chunk_size):
                new_byte = block[i]
                counts[new_byte] += 1
            entropy = matched_entropy(counts, chunk_size, terms, full_enclosure, fast)
            if entropy is not None:
                yield make_hit(offset, chunk_size, entropy)

    if not at_eof:
        return

    # Visit only grid positions after the last full window.
    tail_start = max(0, (max_start // actual_step + 1) * actual_step)
    if tail_start >= len(block):
        return
    counts = Counter(block[tail_start:])
    for offset in range(tail_start, len(block), actual_step):
        size = len(block) - offset
        cutoff = threshold
        enclosure = None
        if raw_threshold:
            enclosure = threshold_enclosure(size, raw_threshold, auto_threshold is not None)
        if auto_threshold is not None:
            cutoff = auto_threshold * math.log2(min(size, 256)) / 8
        entropy = matched_entropy(counts.values(), size, None, enclosure)
        if entropy is not None:
            hit = make_hit(offset, size, entropy, cutoff)
            hit["partial"] = True
            yield hit
        counts.subtract(block[offset:offset + actual_step])

def merge_intervals_streaming(hits_gen):
    current = None
    for hit in hits_gen:
        start = hit["offset"]
        end = start + hit["chunk_size"]
        if current is None:
            current = (start, end, hit)
        else:
            cur_start, cur_end, cur_hit = current
            if start <= cur_end:
                best_hit = hit if hit["entropy"] > cur_hit["entropy"] else cur_hit
                current = (cur_start, max(cur_end, end), best_hit)
            else:
                yield current
                current = (start, end, hit)
    if current is not None:
        yield current

def collect_hits_from_generator(hits_gen, out_f, csize, smart=False):
    count = 0
    for start, end, hit in merge_intervals_streaming(hits_gen):
        line = f"0x{start:08x} - 0x{end:08x} (window {csize})"
        if smart:
            context = hit["context"]
            if callable(context):
                context = context()
            context = json.dumps(context)
            line += f" context at 0x{hit['offset']:08x} (window start): {context}"
        print(line, file=out_f)
        count += 1
    return count

def report_window_size(args, hit):
    size = hit["chunk_size"]
    if not hit.get("partial"):
        return size
    # The smallest aligned scale owns a tail, including a full window of this size.
    return min(csize for csize in args.chunk_sizes
               if csize >= size and hit["offset"] % min(args.step, csize) == 0)

def collect_scan_results(args, out_f, scan_window):
    def scan_scale(csize):
        hits = scan_window(csize)
        if args.auto and len(args.chunk_sizes) > 1:
            return (hit for hit in hits
                    if not hit.get("partial") or report_window_size(args, hit) == csize)
        return hits

    if not args.json:
        return sum(
            collect_hits_from_generator(scan_scale(csize), out_f, csize, args.smart)
            for csize in args.chunk_sizes
        )

    scans = (scan_scale(csize) for csize in args.chunk_sizes)
    hits = interleave_hits(scans) if len(args.chunk_sizes) > 1 else next(scans)
    write_json_report(args, out_f, hits)

def interleave_hits(scans):
    pending = deque(scans)
    while pending:
        scan = pending.popleft()
        hit = next(scan, None)
        if hit is not None:
            pending.append(scan)
            yield hit

def write_json_report(args, out_f, hits):
    max_hits = getattr(args, "max_hits", DEFAULT_MAX_HITS)
    params = {k: str(v) for k, v in vars(args).items() if not callable(v)}
    params["max_hits"] = str(max_hits)
    if args.auto:
        params["window_thresholds"] = {
            size: window_threshold(args, size) for size in args.chunk_sizes
        }
        params["window_steps"] = {size: min(args.step, size) for size in args.chunk_sizes}

    out_f.write('{"params": ')
    json.dump(params, out_f)
    out_f.write(',\n "results": [')

    total_hits = 0
    window_hits = Counter(dict.fromkeys(args.chunk_sizes, 0)) if args.auto else None
    separator = "\n  "
    truncated = False
    for hit in hits:
        if max_hits and total_hits == max_hits:
            truncated = True
            break
        hit["entropy"] = round(hit["entropy"], 4)
        out_f.write(separator + json.dumps(hit))
        separator = ",\n  "
        total_hits += 1
        if window_hits is not None:
            window_hits[report_window_size(args, hit)] += 1

    if truncated:
        sys.stderr.write(f"JSON hit limit reached ({max_hits}), truncating.\n")
    out_f.write(f'\n ],\n "total_hits": {total_hits},\n "truncated": {json.dumps(truncated)}')
    if window_hits is not None:
        out_f.write(',\n "window_hits": ')
        json.dump(window_hits, out_f)
    out_f.write("\n}\n")

def scan_file_mmap(f, file_size, args, out_f):
    try:
        mapping = mmap.mmap(f.fileno(), length=0, access=mmap.ACCESS_READ)
    except (OSError, ValueError, OverflowError, MemoryError) as e:
        if not args.quiet and not args.json:
            sys.stderr.write(f"Cannot map file, using streaming: {e}\n")
        return scan_file_stream(f, file_size, args, out_f)

    with mapping as mm:
        def scan_window(csize):
            if not args.quiet and not args.json:
                sys.stderr.write(f"Mmap scanning with window {csize}...\n")

            threshold = window_threshold(args, csize)
            return scan_block_rolling_generator(
                mm, 0, csize, args.step, threshold, args.smart,
                include_context=args.json or args.smart, defer_context=not args.json,
                auto_threshold=args.threshold if args.auto else None,
            )

        return collect_scan_results(args, out_f, scan_window)

def scan_file_stream(f, file_size, args, out_f, prefix=b""):
    if args.auto and len(args.chunk_sizes) > 1 and not args.quiet and not args.json:
        sys.stderr.write("WARNING: --auto will read the file multiple times.\n")

    interleaved = args.json and len(args.chunk_sizes) > 1

    def scan_window(csize):
        if not args.quiet and not args.json:
            sys.stderr.write(f"Stream scanning with window {csize}...\n")

        if not args.is_stdin and not interleaved:
            f.seek(0)

        step = min(args.step, csize)
        threshold = window_threshold(args, csize)
        include_context = args.json or args.smart
        read_block = getattr(f, "read1", f.read) if args.is_stdin else f.read

        leftover = b''
        global_offset = 0
        read_offset = 0
        raw = prefix
        while True:
            if not raw:
                # Each interleaved window size resumes from its own read position.
                if interleaved:
                    f.seek(read_offset)
                raw = read_block(STREAM_BLOCK_SIZE)
                if not raw:
                    yield from scan_block_rolling_generator(
                        leftover, global_offset, csize, step, threshold, args.smart,
                        include_context=include_context, defer_context=not args.json,
                        auto_threshold=args.threshold if args.auto else None,
                    )
                    break
            read_offset += len(raw)
            block = leftover + raw
            raw = b""
            if len(block) >= csize:
                yield from scan_block_rolling_generator(
                    block, global_offset, csize, step, threshold, args.smart,
                    include_context=include_context, defer_context=not args.json, at_eof=False,
                    auto_threshold=args.threshold if args.auto else None,
                )
                # Retain the bytes starting at the next aligned window.
                advance = ((len(block) - csize) // step + 1) * step
                leftover = block[advance:]
                global_offset += advance
            else:
                leftover = block
            if not args.quiet and not args.json and file_size:
                progress = min(100.0, (global_offset / file_size) * 100)
                sys.stderr.write(f"\r[Progress ({csize}b): {progress:>5.1f}%]")
                sys.stderr.flush()

    return collect_scan_results(args, out_f, scan_window)

def read_prefix(f, size):
    prefix = bytearray()
    while len(prefix) < size:
        block = f.read(size - len(prefix))
        if not block:
            break
        prefix.extend(block)
    return bytes(prefix)

def checked_output_stat(path, input_stat):
    try:
        output_stat = os.stat(path)
    except FileNotFoundError:
        return None
    if input_stat is not None and os.path.samestat(input_stat, output_stat):
        raise ValueError("Input and output refer to the same file.")
    return output_stat

@contextmanager
def open_report(path, input_stat, gzip_output, json_output):
    destination = os.path.realpath(path)
    existing = checked_output_stat(destination, input_stat)
    temporary = None
    try:
        with ExitStack() as writers:
            if existing is not None and not stat.S_ISREG(existing.st_mode):
                raw = writers.enter_context(open(destination, "wb"))
            else:
                raw = writers.enter_context(tempfile.NamedTemporaryFile(
                    mode="wb", dir=os.path.dirname(destination), prefix=".paranoia-",
                    suffix=".tmp", delete=False,
                ))
                temporary = raw.name
            if gzip_output:
                raw = writers.enter_context(gzip.GzipFile(
                    filename="", mode="wb", fileobj=raw, compresslevel=3, mtime=0
                ))
            report = writers.enter_context(io.TextIOWrapper(
                raw, encoding="utf-8", line_buffering=not json_output,
            ))
            yield report
        if temporary is not None:
            current = checked_output_stat(destination, input_stat)
            if current is not None and not stat.S_ISREG(current.st_mode):
                raise ValueError("Output destination changed to a non-regular file.")
            if current is not None and os.name != "nt":
                os.chmod(temporary, stat.S_IMODE(current.st_mode))
            os.replace(temporary, destination)
            temporary = None
    finally:
        if temporary is not None:
            try:
                os.unlink(temporary)
            except FileNotFoundError:
                pass

def scan_file(args):
    is_stdin = args.path == '-'
    gzip_output = args.output and str(args.output).lower().endswith(".json.gz")
    if gzip_output:
        args.json = True
    args.is_stdin = is_stdin
    if is_stdin and args.auto:
        sys.stderr.write("--auto requires a seekable input file. stdin supports single-scale scans.\n")
        return 1
    if not (0.0 <= args.threshold <= 8.0):
        sys.stderr.write("Threshold must be between 0 and 8.\n")
        return 1
    if args.chunk <= 0 or args.step <= 0:
        sys.stderr.write("Chunk and step must be > 0.\n")
        return 1
    try:
        # Close input handles before committing a staged output file.
        with ExitStack() as output_files, ExitStack() as input_files:
            input_stat = None
            prefix = b""
            if is_stdin:
                f = sys.stdin.buffer
                prefix_size = min(args.chunk, MAX_CHUNK_SIZE)
                prefix = read_prefix(f, prefix_size)
                file_size = len(prefix) if len(prefix) < prefix_size else None
                if args.output:
                    try:
                        input_stat = os.fstat(f.fileno())
                    except OSError:
                        pass
            else:
                f = input_files.enter_context(open(args.path, "rb"))
                input_stat = os.fstat(f.fileno())
                file_size = input_stat.st_size
            if file_size == 0:
                raise ValueError("Input is empty.")

            scales = DEFAULT_SCALES if args.auto else [args.chunk]
            size_limit = file_size if file_size is not None else MAX_CHUNK_SIZE
            chunk_sizes = list(dict.fromkeys(
                min(size, size_limit, MAX_CHUNK_SIZE) for size in scales
            ))
            args.chunk_sizes = chunk_sizes
            if not args.auto and args.step > chunk_sizes[0]:
                csize = chunk_sizes[0]
                sys.stderr.write(f"step={args.step} > window={csize}, forcing step={csize}\n")
                args.step = csize
            out_f = sys.stdout
            if args.output:
                out_f = output_files.enter_context(open_report(args.output, input_stat, gzip_output, args.json))

            if not args.json:
                display_path = "<stdin>" if is_stdin else args.path
                if out_f.encoding:
                    display_path = display_path.encode(out_f.encoding, "backslashreplace").decode(out_f.encoding)
                print(f"File: {display_path}", file=out_f)
                size_display = "unknown" if file_size is None else f"{file_size} bytes"
                print(f"Size: {size_display}", file=out_f)
                print(f"Params: threshold={args.threshold}, step={args.step}, smart={args.smart}, auto={args.auto}", file=out_f)
                print(f"Window sizes: {chunk_sizes}", file=out_f)
                if args.auto:
                    values = ", ".join(f"{size}={window_threshold(args, size):.6g}" for size in chunk_sizes)
                    print(f"Window thresholds: {values} bits/byte", file=out_f)
                    values = ", ".join(f"{size}={min(args.step, size)}" for size in chunk_sizes)
                    print(f"Window steps: {values} bytes", file=out_f)
                print("-" * 80, file=out_f)

            use_mmap = not is_stdin and (sys.maxsize > 2**32 or file_size <= 2 * 1024**3)
            if use_mmap:
                result = scan_file_mmap(f, file_size, args, out_f)
            else:
                result = scan_file_stream(f, file_size, args, out_f, prefix)

            if not args.json:
                print("-" * 80, file=out_f)
                msg = f"Done. Found suspicious regions: {result}"
                if not args.quiet:
                    sys.stderr.write("\r" + " " * 80 + "\r")
                    print(msg, file=sys.stderr)
                if args.output or args.quiet:
                    print(msg, file=out_f)
            if not args.output:
                out_f.flush()
        return 0
    except KeyboardInterrupt:
        sys.stderr.write("\nInterrupted by user.\n")
    except MemoryError:
        sys.stderr.write("\nMemoryError: Not enough memory to process the file.\n")
    except (OSError, ValueError, RuntimeError) as e:
        sys.stderr.write(f"\nSystem error: {e}\n")
    except Exception as e:
        sys.stderr.write(f"\nUnexpected error: {e}\n")
    return 1

def main():
    parser = argparse.ArgumentParser(
        description=f"Paranoia Entropy Scanner {VERSION} - find high-entropy regions in binary data.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter
    )
    parser.add_argument("path", help="Path to file or '-' for stdin")
    parser.add_argument("-t", "--threshold", type=float, default=6.0,
                        help="Entropy threshold (0-8 bits/byte). With --auto, "
                             "threshold/8 is the fraction of each window's maximum entropy.")
    parser.add_argument("-c", "--chunk", type=int, default=256,
                        help="Window size in bytes for single-scale scans")
    parser.add_argument("-s", "--step", type=int, default=64, help="Step size in bytes. Small steps (e.g., 1) drastically increase CPU time.")
    parser.add_argument("-o", "--output", help="Save results to file (use .json.gz for gzip-compressed JSON)")
    parser.add_argument("--smart", action="store_true",
                        help="Show the highest-entropy context in high entropy hits. "
                             "Text reports show the highest-entropy hit per region.")
    parser.add_argument("--auto", action="store_true", help="Multi-scale scan (32,64,128,256) for seekable files")
    parser.add_argument("--quiet", action="store_true", help="Suppress progress bar")
    parser.add_argument("--json", action="store_true", help="Machine-readable JSON output")
    parser.add_argument("--max-hits", type=int, default=DEFAULT_MAX_HITS,
                        help="Maximum JSON hits, shared across all window sizes (0 for unlimited)")
    parser.add_argument("--version", action="version", version=f"'Paranoia' v{VERSION} (MIT)")

    args = parser.parse_args()
    if args.max_hits < 0:
        parser.error("--max-hits must be a non-negative integer (0 for unlimited)")
    return scan_file(args)

if __name__ == "__main__":
    sys.exit(main())
