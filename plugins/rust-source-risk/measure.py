"""Source-owned Rust complexity and LLVM source coverage; no gate verdicts."""
import argparse
from bisect import bisect_right
from collections import defaultdict
from fractions import Fraction
import hashlib
import json
from pathlib import Path
import subprocess

SCHEMA = 'rust-source-risk/v1'
TREESITTER_SCHEMA = 'rust-treesitter-line-crap/v1'

def strict_json_text(text):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError(f'duplicate JSON key: {key}')
            result[key] = value
        return result
    def integer(value):
        result = int(value)
        if abs(result) > 2**53 - 1:
            raise ValueError('unsafe integer')
        return result
    return json.loads(text, object_pairs_hook=pairs, parse_int=integer,
                      parse_constant=lambda x: (_ for _ in ()).throw(ValueError(x)))

def strict_json(path):
    return strict_json_text(Path(path).read_text())

def ratio(numerator, denominator):
    return {'numerator': numerator, 'denominator': denominator} if denominator else None

def crap(complexity, covered, total):
    if not total:
        return None
    value = complexity + complexity**2 * (1 - Fraction(covered, total))**3
    return ratio(value.numerator, value.denominator)

def point_offset(source, point):
    lines = source.splitlines(keepends=True)
    line, column = point
    if not 1 <= line <= len(lines) or not 1 <= column <= len(lines[line-1]) + 1:
        raise ValueError(f'out-of-source position: {point}')
    prefix = lines[line-1][:column-1]
    prefix.decode('utf-8')  # LLVM columns must lie at character boundaries.
    return sum(map(len, lines[:line-1])) + column - 1

def _line_starts(source):
    starts = [0]
    pos = source.find(b'\n')
    while pos != -1:
        starts.append(pos + 1)
        pos = source.find(b'\n', pos + 1)
    return starts

def line_coverage(source, regions, excluded, line_starts=None):
    """Sweep half-open code ranges, choosing innermost ranges over outer counts.

    Counts are merged across monomorphizations before this operation. Nested
    callable ranges are removed from their parent. Gaps never create code lines.
    """
    if line_starts is None:
        line_starts = _line_starts(source)
    boundaries = sorted({p for r in regions for p in r[:2]} | {p for r in excluded for p in r})
    lines = {}
    for start, end in zip(boundaries, boundaries[1:]):
        if start == end or any(a <= start < b for a, b in excluded):
            continue
        active = [r for r in regions if r[0] <= start and end <= r[1]]
        if not active:
            continue
        inner = [r for r in active if not any(r[0] <= s[0] and s[1] <= r[1] and r[:2] != s[:2] for s in active)]
        if len(inner) != 1:
            raise ValueError('crossing source regions are ambiguous')
        covered = inner[0][2] > 0
        cursor = start
        for fragment in source[start:end].splitlines(keepends=True):
            # Whitespace between regions cannot manufacture line coverage.
            if fragment.strip():
                line = bisect_right(line_starts, cursor)
                lines[line] = lines.get(line, False) or covered
            cursor += len(fragment)
    return sum(lines.values()), len(lines)

def target_configuration(value):
    """Validate the recorded target identity used by the source inventory."""
    if not isinstance(value, dict) or set(value) != {'target', 'cfg'}:
        raise ValueError('invalid target configuration shape')
    target = value['target']
    cfg = value['cfg']
    if not isinstance(target, str) or not target or any(c.isspace() for c in target):
        raise ValueError('invalid target triple')
    if (not isinstance(cfg, list) or not cfg or any(not isinstance(v, str) or not v for v in cfg)
            or cfg != sorted(set(cfg))):
        raise ValueError('target configuration must be a nonempty sorted unique list')
    return {'target': target, 'cfg': cfg}


def source_inventories(source_root, production_files, ast_binary, target_cfg):
    """Validate paths first, then report compatibility failures across all files.

    Failed inventories are never returned as an incomplete production boundary.
    Corrupt paths or unavailable tooling remain immediate infrastructure errors.
    """
    root = Path(source_root).resolve(strict=True)
    paths = {}
    for relative in production_files:
        p = Path(relative)
        if p.is_absolute() or '..' in p.parts or str(p) != relative or p.suffix != '.rs':
            raise ValueError('noncanonical production source path')
        path = root / p
        if path.is_symlink() or not path.resolve(strict=True).is_relative_to(root):
            raise ValueError('source escapes root')
        if relative in paths:
            raise ValueError('duplicate source')
        paths[relative] = path
    target_cfg = target_configuration(target_cfg)
    inventories = {}
    errors = []
    for relative, path in sorted(paths.items()):
        result = subprocess.run([str(ast_binary), str(path), '--target-cfg'],
                                input=json.dumps(target_cfg), capture_output=True, text=True)
        if result.returncode == 1:
            errors.append(f'{relative}: {result.stderr.strip() or "inventory rejected source"}')
        else:
            result.check_returncode()
            inventories[relative] = json.loads(result.stdout)
    if errors:
        raise ValueError('source compatibility failed; no measurements produced:\n' + '\n'.join(errors))
    return inventories


def measure(source_root, production_files, llvm_path, ast_binary, target_cfg, coverage_root=None):
    root = Path(source_root).resolve(strict=True)
    native_root = Path(coverage_root or root)
    llvm = strict_json(llvm_path)
    if llvm.get('type') != 'llvm.coverage.json.export' or llvm.get('version') != '3.1.0':
        raise ValueError('unsupported LLVM source coverage format')
    inventories = source_inventories(root, production_files, ast_binary, target_cfg)
    paths = {str(native_root / relative): relative for relative in inventories}
    native = defaultdict(list)
    names = set()
    mapping_errors = []
    for unit in llvm['data']:
        for function in unit['functions']:
            if not function['regions']:
                raise ValueError('native function without region')
            if type(function['count']) is not int or function['count'] < 0:
                raise ValueError('invalid native entry count')
            for region in function['regions']:
                if len(region) != 8 or any(type(v) is not int or v < 0 for v in region):
                    raise ValueError('invalid native region')
                if region[5] >= len(function['filenames']):
                    raise ValueError('invalid native file index')
            first = function['regions'][0]
            filename = function['filenames'][first[5]]
            relative = paths.get(filename)
            if relative is None:
                # Dependencies are outside the signed production inventory.
                file_path = Path(filename)
                if file_path.is_relative_to(native_root):
                    rel_parts = file_path.relative_to(native_root).parts
                    if not (rel_parts and rel_parts[0] == 'tests'):
                        mapping_errors.append(f'uninventoried project function: {filename}:{first[:2]}')
                continue
            key = (filename, function['name'])
            if key in names:
                raise ValueError('duplicate native function')
            names.add(key)
            matches = [i for i, f in enumerate(inventories[relative]) if first[:2] in f['anchors']]
            if len(matches) != 1:
                detail = 'missing' if not matches else 'ambiguous'
                mapping_errors.append(f'{detail} exact source anchor: {relative}:{first[:2]}')
                continue
            native[relative, matches[0]].append(function)
    missing = [f'{relative}:{f["start"]} ({f["kind"]})'
               for relative, functions in inventories.items()
               for index, f in enumerate(functions) if not native[relative, index]]
    if missing:
        mapping_errors.append('source callable missing native mapping: ' + '; '.join(missing)
                              + '; no exact LLVM entry counter; parent execution is not a substitute')
    if mapping_errors:
        # Monomorphizations may repeat the same bad source position. Retain
        # every distinct diagnostic without flooding the operator with copies.
        raise ValueError('source mapping failed; no measurements produced:\n'
                         + '\n'.join(dict.fromkeys(mapping_errors)))
    results = []
    for relative, functions in inventories.items():
        source = (root / relative).read_bytes()
        line_starts = _line_starts(source)
        spans = [(point_offset(source, f['start']), point_offset(source, f['end'])) for f in functions]
        for index, f in enumerate(functions):
            records = native[relative, index]
            bounds = spans[index]
            excluded = [s for i, s in enumerate(spans) if i != index and bounds[0] <= s[0] and s[1] <= bounds[1]]
            regions = {}
            execution = []
            for record in records:
                first = record['regions'][0]
                if record['count'] != first[4]:
                    raise ValueError('entry count disagrees with first region')
                if f['asynchronous'] and first[:2] != f['body']:
                    # Constructing a future must not cover its source body or signature.
                    continue
                execution.append(record['count'])
                for region in record['regions']:
                    sl, sc, el, ec, count, file_id, expanded_id, kind = region
                    if record['filenames'][file_id] != str(native_root / relative):
                        raise ValueError('multi-file native expansion needs a certified mapping')
                    if count < 0 or kind != 0:
                        raise ValueError('unsupported native region kind/count')
                    a, b = point_offset(source, [sl, sc]), point_offset(source, [el, ec])
                    if not bounds[0] <= a <= b <= bounds[1]:
                        raise ValueError('region outside exact source owner')
                    if a == b or any(x <= a and b <= y for x, y in excluded):
                        continue
                    regions[a, b] = max(regions.get((a, b), 0), count)
            if not execution:
                raise ValueError('async execution body has no native counter')
            normalized = [(a, b, count) for (a, b), count in regions.items()]
            covered, total = line_coverage(source, normalized, excluded, line_starts=line_starts)
            results.append({
                'source': relative, 'source_sha256': hashlib.sha256(source).hexdigest(),
                **f, 'native_instances': len(records),
                'coverage.line': ratio(covered, total),
                'coverage.region': ratio(sum(n > 0 for n in regions.values()), len(regions)),
                'coverage.function': ratio(int(any(n > 0 for n in execution)), 1),
                'risk.crap': crap(f['complexity'], covered, total),
            })
    return {'schema': SCHEMA, 'functions': results}

def validate_changed_spans(changed_spans):
    """Validate optional diff-scoped line ranges supplied by Host/Core."""
    if changed_spans is None:
        return None
    if not isinstance(changed_spans, dict):
        raise ValueError('changed_spans must be an object mapping relative paths to line spans')
    normalized = {}
    for relative, spans in sorted(changed_spans.items()):
        if not isinstance(relative, str):
            raise ValueError('changed_spans key must be a relative path string')
        p = Path(relative)
        if (p.is_absolute() or '..' in p.parts or str(p) != relative or p.suffix != '.rs'
                or any(c in relative for c in '\\:\x00\n\r')):
            raise ValueError('noncanonical changed_spans path: ' + relative)
        if not isinstance(spans, list):
            raise ValueError('changed_spans entry must be a list of [start_line, end_line] pairs')
        pairs = []
        for item in spans:
            if (not isinstance(item, (list, tuple)) or len(item) != 2
                    or type(item[0]) is not int or type(item[1]) is not int
                    or item[0] < 1 or item[1] < item[0]):
                raise ValueError(f'invalid changed span for {relative}: {item!r}')
            pairs.append([item[0], item[1]])
        normalized[relative] = sorted(pairs)
    return normalized


def _spans_intersect(start_line, end_line, spans):
    return any(low <= end_line and high >= start_line for low, high in spans)


def _validated_production_paths(source_root, production_files):
    root = Path(source_root).resolve(strict=True)
    paths = {}
    for relative in production_files:
        p = Path(relative)
        if p.is_absolute() or '..' in p.parts or str(p) != relative or p.suffix != '.rs':
            raise ValueError('noncanonical production source path')
        path = root / p
        if path.is_symlink() or not path.resolve(strict=True).is_relative_to(root):
            raise ValueError('source escapes root')
        if relative in paths:
            raise ValueError('duplicate source')
        paths[relative] = path
    return root, paths


def treesitter_inventories(source_root, production_files, ast_binary, target_cfg=None):
    """Extract production function inventories via the compiled tree-sitter engine."""
    _, paths = _validated_production_paths(source_root, production_files)
    stdin_payload = None
    extra_args = ['--engine', 'treesitter']
    if target_cfg is not None:
        stdin_payload = json.dumps(target_configuration(target_cfg))
        extra_args.append('--target-cfg')
    inventories = {}
    errors = []
    for relative, path in sorted(paths.items()):
        result = subprocess.run([str(ast_binary), str(path), *extra_args],
                                input=stdin_payload, capture_output=True, text=True)
        if result.returncode == 1:
            errors.append(f'{relative}: {result.stderr.strip() or "tree-sitter inventory rejected source"}')
        else:
            result.check_returncode()
            inventories[relative] = json.loads(result.stdout)
    if errors:
        raise ValueError('tree-sitter inventory failed; no measurements produced:\n' + '\n'.join(errors))
    return inventories


def file_line_coverage_from_regions(source, regions, line_starts=None):
    """Build per-line hit map from LLVM CodeRegions using innermost-region sweep."""
    if not regions:
        return {}
    if line_starts is None:
        line_starts = _line_starts(source)
    starts = defaultdict(list)
    ends = defaultdict(list)
    points = set()
    for a, b, count in regions:
        if a >= b:
            continue
        entry = (a, b, count)
        starts[a].append(entry)
        ends[b].append(entry)
        points.add(a)
        points.add(b)
    boundaries = sorted(points)
    active = []
    lines = {}
    for start, end in zip(boundaries, boundaries[1:]):
        if start in ends:
            to_remove = set(ends[start])
            active = [r for r in active if r not in to_remove]
        if start in starts:
            active.extend(starts[start])
        if not active or start == end:
            continue
        min_len = min(r[1] - r[0] for r in active)
        covered = any(r[2] > 0 for r in active if (r[1] - r[0]) == min_len)
        cursor = start
        for fragment in source[start:end].splitlines(keepends=True):
            if fragment.strip():
                line = bisect_right(line_starts, cursor)
                lines[line] = lines.get(line, False) or covered
            cursor += len(fragment)
    return lines


def extract_file_line_hits(llvm, inventories, root, native_root):
    """Parse LLVM JSON 3.1.0 CodeRegions into per-file executable line hit maps."""
    if llvm.get('type') != 'llvm.coverage.json.export' or llvm.get('version') != '3.1.0':
        raise ValueError('unsupported LLVM source coverage format')
    paths = {}
    sources_bytes = {}
    line_starts_map = {}
    for relative in inventories:
        paths[str(native_root / relative)] = relative
        paths[str((native_root / relative).resolve())] = relative
        data = (root / relative).read_bytes()
        sources_bytes[relative] = data
        line_starts_map[relative] = _line_starts(data)
    data_units = llvm.get('data')
    if not isinstance(data_units, list):
        raise ValueError('invalid LLVM export data')
    per_file_regions = defaultdict(dict)
    for unit in data_units:
        if not isinstance(unit, dict) or not isinstance(unit.get('functions'), list):
            raise ValueError('invalid LLVM export unit')
        for function in unit['functions']:
            if (not isinstance(function, dict)
                    or not isinstance(function.get('filenames'), list)
                    or not isinstance(function.get('regions'), list)):
                raise ValueError('invalid LLVM function record')
            filenames = function['filenames']
            for region in function['regions']:
                if len(region) != 8 or any(type(v) is not int or v < 0 for v in region):
                    raise ValueError('invalid native region')
                sl, sc, el, ec, count, file_id, _expanded_id, kind = region
                if file_id >= len(filenames):
                    raise ValueError('invalid native file index')
                if kind != 0:
                    continue  # Only executable CodeRegion contributes to line coverage.
                relative = paths.get(filenames[file_id])
                if relative is None:
                    continue
                src = sources_bytes[relative]
                a = point_offset(src, [sl, sc])
                b = point_offset(src, [el, ec])
                if a >= b:
                    continue
                bucket = per_file_regions[relative]
                bucket[a, b] = max(bucket.get((a, b), 0), count)
    file_lines = {}
    for relative in inventories:
        merged = [(a, b, count) for (a, b), count in per_file_regions[relative].items()]
        file_lines[relative] = file_line_coverage_from_regions(
            sources_bytes[relative], merged, line_starts=line_starts_map[relative]
        )
    digests = {rel: hashlib.sha256(data).hexdigest() for rel, data in sources_bytes.items()}
    return file_lines, digests


def measure_treesitter(source_root, production_files, llvm_path, ast_binary, target_cfg,
                       coverage_root=None, changed_spans=None):
    """Measure functions using Tree-sitter complexity and LLVM JSON 3.1.0 line ranges."""
    root = Path(source_root).resolve(strict=True)
    native_root = Path(coverage_root or root)
    spans_filter = validate_changed_spans(changed_spans)
    inventories = treesitter_inventories(root, production_files, ast_binary, target_cfg)
    llvm = strict_json(llvm_path)
    file_lines, digests = extract_file_line_hits(llvm, inventories, root, native_root)
    results = []
    for relative, functions in inventories.items():
        file_hits = file_lines.get(relative, {})
        file_spans = None if spans_filter is None else spans_filter.get(relative, [])
        for f in functions:
            if file_spans is not None and not _spans_intersect(f['start_line'], f['end_line'], file_spans):
                continue
            hits = [hit for line, hit in file_hits.items() if f['start_line'] <= line <= f['end_line']]
            total = len(hits)
            covered = sum(1 for hit in hits if hit)
            results.append({
                'source': relative,
                'source_sha256': digests[relative],
                **f,
                'coverage.line': ratio(covered, total),
                'coverage.function': ratio(1 if covered > 0 else 0, 1) if total else None,
                'risk.crap': crap(f['complexity'], covered, total),
            })
    return {'schema': TREESITTER_SCHEMA, 'functions': results}


def measure_treesitter_complexity_only(source_root, production_files, ast_binary,
                                       target_cfg=None, changed_spans=None):
    """Measure Tree-sitter cyclomatic complexity only (zero compile, no coverage)."""
    root = Path(source_root).resolve(strict=True)
    spans_filter = validate_changed_spans(changed_spans)
    inventories = treesitter_inventories(root, production_files, ast_binary, target_cfg)
    results = []
    for relative, functions in inventories.items():
        digest = hashlib.sha256((root / relative).read_bytes()).hexdigest()
        file_spans = None if spans_filter is None else spans_filter.get(relative, [])
        for f in functions:
            if file_spans is not None and not _spans_intersect(f['start_line'], f['end_line'], file_spans):
                continue
            results.append({
                'source': relative,
                'source_sha256': digest,
                **f,
                'coverage.line': None,
                'coverage.function': None,
                'risk.crap': None,
            })
    return {'schema': TREESITTER_SCHEMA, 'functions': results}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--source-root', required=True)
    parser.add_argument('--source', action='append', required=True)
    parser.add_argument('--llvm-json')
    parser.add_argument('--ast-binary', required=True)
    parser.add_argument('--target-config', required=True)
    parser.add_argument('--engine', choices=['syn', 'treesitter'], default='syn')
    parser.add_argument('--changed-spans')
    parser.add_argument('--output', required=True)
    args = parser.parse_args()
    target_cfg = strict_json(args.target_config)
    if args.engine == 'treesitter':
        changed = strict_json(args.changed_spans) if args.changed_spans else None
        if args.llvm_json:
            result = measure_treesitter(args.source_root, args.source, args.llvm_json,
                                        args.ast_binary, target_cfg, changed_spans=changed)
        else:
            result = measure_treesitter_complexity_only(args.source_root, args.source,
                                                        args.ast_binary, target_cfg,
                                                        changed_spans=changed)
    else:
        if not args.llvm_json:
            raise ValueError('--llvm-json is required for syn engine')
        result = measure(args.source_root, args.source, args.llvm_json, args.ast_binary, target_cfg)
    Path(args.output).write_text(json.dumps(result, indent=2) + '\n')

if __name__ == '__main__':
    main()
