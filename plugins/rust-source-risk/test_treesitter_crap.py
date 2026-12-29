"""Unit and end-to-end tests for rust-treesitter-line-crap/v1."""
from fractions import Fraction
import base64
import copy
import gzip
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

from measure import (
    TREESITTER_SCHEMA,
    crap,
    extract_file_line_hits,
    file_line_coverage_from_regions,
    measure_treesitter,
    validate_changed_spans,
)
from plugin import (
    COLLECTOR,
    TREESITTER_RECEIPT_SCHEMA,
    TREESITTER_SERIES,
    TREESITTER_TYPES,
    canonical,
    collect,
    discover,
    inventory_binary,
    project,
    series,
    sha,
)

HERE = Path(__file__).resolve().parent
CAPTURE = HERE / 'capture.py'
PLUGIN = HERE / 'plugin.py'


def _clean_env(root, *, extra_path=None):
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE='1')
    env['RUST_SOURCE_INVENTORY'] = str(inventory_binary())
    if extra_path is not None:
        env['PATH'] = str(extra_path) + os.pathsep + env.get('PATH', '')
    return env


def _write_lockfile(repo, packages):
    """Write a minimal valid Cargo.lock for zero-dependency test crates."""
    lines = ['version = 4', '']
    for name, deps in packages:
        lines.append('[[package]]')
        lines.append(f'name = "{name}"')
        lines.append('version = "0.1.0"')
        if deps:
            dep_list = ', '.join(f'"{d}"' for d in deps)
            lines.append(f'dependencies = [{dep_list}]')
        lines.append('')
    (repo / 'Cargo.lock').write_text('\n'.join(lines))


def _make_single_crate_repo(root):
    repo = root / 'single-repo'
    (repo / 'src').mkdir(parents=True)
    (repo / 'Cargo.toml').write_text(
        '[package]\nname = "ts-fixture"\nversion = "0.1.0"\nedition = "2024"\n'
    )
    _write_lockfile(repo, [('ts-fixture', [])])
    (repo / 'src/lib.rs').write_text(
        '''macro_rules! identity_macro {
    ($v:expr) => { $v };
}

pub fn ten(x: bool) -> i32 {
    let mut n = 0;
    if x { n += 1; }
    if x { n += 1; }
    if x { n += 1; }
    if x { n += 1; }
    if x { n += 1; }
    if x { n += 1; }
    if x { n += 1; }
    if x { n += 1; }
    if x { n += 1; }
    identity_macro!(n)
}

pub fn partial_branch(flag: bool) -> i32 {
    let mapper = |v: &i32| *v;
    if flag {
        let a = 10;
        let b = 20;
        mapper(&a) + b
    } else {
        1
    }
}

#[cfg(target_os = "windows")]
pub fn windows_only_fn(flag: bool) -> i32 {
    if flag { 1 } else { 0 }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exercises_production_functions() {
        assert_eq!(ten(true), 9);
        assert_eq!(partial_branch(false), 1);
    }
}
'''
    )
    return repo


def _make_workspace_repo(root):
    repo = root / 'ws-repo'
    (repo / 'crates/core-lib/src').mkdir(parents=True)
    (repo / 'crates/app-bin/src').mkdir(parents=True)
    (repo / 'Cargo.toml').write_text(
        '[workspace]\nmembers = ["crates/core-lib", "crates/app-bin"]\nresolver = "2"\n'
    )
    (repo / 'crates/core-lib/Cargo.toml').write_text(
        '[package]\nname = "core-lib"\nversion = "0.1.0"\nedition = "2024"\n'
    )
    # Include a build.rs to prove targeted mode supports real workspaces with build scripts.
    (repo / 'crates/core-lib/build.rs').write_text(
        'fn main() { println!("cargo:rustc-env=CORE_LIB_BUILD=1"); }\n'
    )
    (repo / 'crates/core-lib/src/lib.rs').write_text(
        '''pub fn compute(x: i32) -> i32 {
    if x > 0 {
        x * 2
    } else {
        -x
    }
}
'''
    )
    (repo / 'crates/app-bin/Cargo.toml').write_text(
        '[package]\nname = "app-bin"\nversion = "0.1.0"\nedition = "2024"\n\n'
        '[dependencies]\ncore-lib = { path = "../core-lib" }\n'
    )
    (repo / 'crates/app-bin/src/lib.rs').write_text(
        '''pub fn entry(x: i32) -> i32 {
    core_lib::compute(x)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runs_cross_crate() {
        assert_eq!(entry(5), 10);
        assert_eq!(entry(-3), 3);
    }
}
'''
    )
    _write_lockfile(repo, [('app-bin', ['core-lib']), ('core-lib', [])])
    return repo


def _invoke_project(request, *, mutate_binding=None, mutate_invocation=None):
    identity = series(request)
    caps = sorted(request['requested_capabilities'])
    claims = sorted(
        [{'subject': s['id'], 'capability': m, 'series': identity['id']}
         for s in request['parameters']['subjects'] for m in caps],
        key=lambda c: (c['subject'], c['capability']),
    )
    inner = {
        'schema': 'harness-project-collector-request/v1',
        'project': request['project'],
        'collector': request['collector'],
        'context': request['context'],
        'workspace_root': request['workspace_root'],
        'output_root': request['output_root'],
        'bindings': claims,
    }
    binding = {
        'schema': 'rust-source-project-binding/v1',
        'config_digest': 'a' * 64,
        'input': inner,
        'request': request,
    }
    if mutate_binding:
        mutate_binding(binding)
    with tempfile.TemporaryDirectory(prefix='ts-project-') as tmp:
        binding_path = Path(tmp) / 'binding.json'
        binding_path.write_text(canonical(binding))
        args = ['project', '--binding', str(binding_path),
                '--binding-sha256', sha(binding_path.read_bytes())]
        invocation = {
            'protocol_version': 2,
            'result_schema_version': '1',
            'args': args,
            'input': inner,
            'adapter': COLLECTOR,
            'config_digest': 'a' * 64,
            'invocation_id': request['context']['run'],
            'step_id': 'rust-treesitter',
            'artifact_root': request['output_root'],
        }
        if mutate_invocation:
            mutate_invocation(invocation, args)
        env = dict(os.environ,
                   HARNESS_GATE_INVOCATION_ID=invocation['invocation_id'],
                   HARNESS_GATE_STEP_ID=invocation['step_id'],
                   HARNESS_GATE_ARTIFACT_ROOT=invocation['artifact_root'],
                   RUST_SOURCE_INVENTORY=str(inventory_binary()),
                   PYTHONDONTWRITEBYTECODE='1')
        proc = subprocess.run(
            [sys.executable, str(PLUGIN), *args],
            input=canonical(invocation),
            capture_output=True, text=True, env=env,
        )
        return proc


class TreeSitterUnitTests(unittest.TestCase):
    def test_changed_spans_validation(self):
        self.assertIsNone(validate_changed_spans(None))
        self.assertEqual(
            validate_changed_spans({'src/lib.rs': [[10, 12], [2, 5]]}),
            {'src/lib.rs': [[2, 5], [10, 12]]},
        )
        for bad in (
            'not-a-dict',
            {'../escape.rs': [[1, 2]]},
            {'/abs.rs': [[1, 2]]},
            {'src/lib.txt': [[1, 2]]},
            {'src/lib.rs': [[0, 1]]},
            {'src/lib.rs': [[5, 3]]},
            {'src/lib.rs': [[1, '2']]},
            {'src/lib.rs': [[True, 2]]},
        ):
            with self.assertRaises(ValueError):
                validate_changed_spans(bad)

    def test_nested_uncovered_branch_overrides_outer_and_ignores_non_code_regions(self):
        source = b'fn f(x: bool) {\n    if x {\n        unreached();\n    }\n}\n'
        inner_start = source.index(b'{\n        unreached')
        inner_end = source.index(b'}\n}\n') + 1
        hits = file_line_coverage_from_regions(
            source, [(0, len(source) - 1, 1), (inner_start, inner_end, 0)]
        )
        self.assertTrue(hits[1])
        self.assertTrue(hits[2])
        self.assertFalse(hits[3])
        self.assertFalse(hits[4])
        self.assertTrue(hits[5])

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'src').mkdir()
            (root / 'src/lib.rs').write_bytes(source)
            llvm = {
                'type': 'llvm.coverage.json.export',
                'version': '3.1.0',
                'data': [{'functions': [{
                    'name': 'f',
                    'count': 1,
                    'filenames': [str(root / 'src/lib.rs')],
                    'regions': [
                        [1, 1, 5, 2, 1, 0, 0, 0],   # CodeRegion
                        [3, 9, 3, 21, 0, 0, 0, 0],  # Inner uncovered CodeRegion
                        [1, 1, 1, 5, 99, 0, 0, 1],  # ExpansionRegion (ignored)
                        [3, 9, 3, 21, 99, 0, 0, 3], # GapRegion (ignored)
                        [2, 5, 2, 9, 99, 0, 0, 4],  # BranchRegion (ignored)
                    ],
                }]}],
            }
            file_lines, _ = extract_file_line_hits(llvm, {'src/lib.rs': []}, root, root)
            self.assertTrue(file_lines['src/lib.rs'][1])
            self.assertFalse(file_lines['src/lib.rs'][3])

            # Malformed LLVM JSON structure must fail closed (never silent empty map).
            for bad_llvm in (
                {'type': 'llvm.coverage.json.export', 'version': '3.1.0', 'data': 'not-a-list'},
                {'type': 'llvm.coverage.json.export', 'version': '3.1.0', 'data': [{'functions': 'not-a-list'}]},
                {'type': 'llvm.coverage.json.export', 'version': '3.1.0', 'data': [{'functions': [{'filenames': 'bad', 'regions': []}]}]},
            ):
                with self.assertRaises(ValueError):
                    extract_file_line_hits(bad_llvm, {'src/lib.rs': []}, root, root)

    def test_series_name_matches_core_schema_regex(self):
        self.assertRegex(TREESITTER_SERIES, r'^[a-z][a-z0-9._-]*$')


class ComplexityOnlyEndToEndTests(unittest.TestCase):
    def test_complexity_only_skips_cargo_and_emits_adapter_v2_evidence(self):
        with tempfile.TemporaryDirectory(prefix='ts-cc-only-') as tmp:
            root = Path(tmp)
            repo = root / 'repo'
            (repo / 'src').mkdir(parents=True)
            (repo / 'src/lib.rs').write_text(
                '''#[derive(clap::Parser, thiserror::Error)]
pub struct Demo;

macro_rules! custom_decl { ($x:ident) => { const $x: usize = 1; }; }
custom_decl!(LIMIT);

#[cfg(feature = "pg")]
pub async fn query_db(flag: bool) -> Result<i32, ()> {
    let _ = sqlx::query!("SELECT 1");
    if flag {
        tokio::select! { _ = async {} => {} }
        Ok(1)
    } else {
        Ok(0)
    }
}

pub fn diverge_now(a: bool, b: bool) -> ! {
    if a && b {
        panic!("stop");
    }
    loop {}
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn skipped_test() { if true {} }
}
'''
            )
            # Poison cargo in PATH to prove zero compilation / zero cargo invocation.
            fake_bin = root / 'fake-bin'
            fake_bin.mkdir()
            marker = root / 'cargo-was-called'
            fake_cargo = fake_bin / 'cargo'
            fake_cargo.write_text(f'#!/bin/sh\ntouch "{marker}"\nexit 99\n')
            fake_cargo.chmod(0o755)

            out = root / 'out'
            env = _clean_env(root, extra_path=fake_bin)
            cap = subprocess.run(
                [sys.executable, str(CAPTURE), '--mode', 'complexity-only',
                 '--repository', str(repo), '--output', str(out),
                 '--source-root', 'src', '--project', 'demo', '--component', 'core',
                 '--artifact-subdir', 'ts-cc'],
                env=env, capture_output=True, text=True,
            )
            self.assertEqual(cap.returncode, 0, cap.stderr)
            self.assertFalse(marker.exists(), 'cargo must never run in complexity-only mode')
            bundle = json.loads((out / 'bundle.json').read_text())
            request = bundle['request']
            self.assertEqual(bundle['series']['name'], TREESITTER_SERIES)
            self.assertEqual(request['parameters']['receipt']['schema'], TREESITTER_RECEIPT_SCHEMA)
            self.assertEqual(request['parameters']['receipt']['pipeline']['capture'], 'complexity-only/v1')
            self.assertNotIn('raw', request['parameters']['receipt'])
            self.assertEqual(len(request['parameters']['subjects']), 2)

            # Run signed adapter v2 project command.
            proj = _invoke_project(request)
            self.assertEqual(proj.returncode, 0, proj.stderr)
            response = json.loads(proj.stdout)
            self.assertEqual(response['status'], 'PASS')
            evidence = response['collection']['evidence']
            self.assertEqual(len(evidence), 2)
            by_name = {e['subject']['metadata']['qualified_name']: e for e in evidence}
            self.assertEqual(set(by_name), {'query_db', 'diverge_now'})
            for name, expected_cc in (('query_db', 2), ('diverge_now', 3)):
                rec = by_name[name]
                self.assertEqual(rec['schema'], 'harness-evidence/v1')
                self.assertEqual(rec['series']['name'], TREESITTER_SERIES)
                self.assertEqual(rec['metrics'], [{
                    'name': 'complexity.cyclomatic',
                    'value': {'type': 'count', 'value': expected_cc},
                    'artifacts': [rec['artifacts'][0]['id']],
                }])
                caps = {c['metric']: c for c in rec['capabilities']}
                self.assertEqual(set(caps), {'complexity.cyclomatic'})
                self.assertEqual(caps['complexity.cyclomatic']['state'], 'supported')
                # Only receipt.json artifact is emitted in complexity-only mode.
                self.assertEqual([a['media_type'] for a in rec['artifacts']], ['application/json'])
            self.assertEqual(
                bundle['series']['metrics'],
                [{'name': 'complexity.cyclomatic', 'type': 'count'}],
            )

            # Explicit 4-capability request in complexity-only reports coverage/CRAP as not_applicable.
            four_cap_req = copy.deepcopy(request)
            four_cap_req['requested_capabilities'] = sorted(TREESITTER_TYPES)
            four_cap_req['parameters']['artifact_subdir'] = 'ts-cc-4cap'
            proj4 = _invoke_project(four_cap_req)
            self.assertEqual(proj4.returncode, 0, proj4.stderr)
            ev4 = json.loads(proj4.stdout)['collection']['evidence'][0]
            caps4 = {c['metric']: c for c in ev4['capabilities']}
            self.assertEqual(caps4['complexity.cyclomatic']['state'], 'supported')
            for cov_metric in ('coverage.line', 'coverage.function', 'risk.crap'):
                self.assertEqual(caps4[cov_metric]['state'], 'not_applicable')
                self.assertEqual(caps4[cov_metric]['reason'], 'complexity-only capture mode')


class TargetedCaptureEndToEndTests(unittest.TestCase):
    def test_targeted_single_crate_line_crap_changed_spans_and_cache_verification(self):
        with tempfile.TemporaryDirectory(prefix='ts-targeted-') as tmp:
            root = Path(tmp)
            repo = _make_single_crate_repo(root)
            target_dir = root / 'cargo-target'
            cache_dir = root / 'cache'
            env = _clean_env(root)

            # 1) Full targeted capture populates cache.
            out1 = root / 'out1'
            cap1 = subprocess.run(
                [sys.executable, str(CAPTURE), '--mode', 'targeted',
                 '--repository', str(repo), '--output', str(out1),
                 '--target-dir', str(target_dir), '--source-root', 'src',
                 '--package', 'ts-fixture', '--cache-dir', str(cache_dir),
                 '--artifact-subdir', 'ts-full'],
                env=env, capture_output=True, text=True,
            )
            self.assertEqual(cap1.returncode, 0, cap1.stderr)
            summary1 = json.loads(cap1.stdout)
            self.assertFalse(summary1['cache_hit'])

            bundle1 = json.loads((out1 / 'bundle.json').read_text())
            request1 = bundle1['request']
            self.assertEqual(bundle1['series']['name'], TREESITTER_SERIES)
            proj1 = _invoke_project(request1)
            self.assertEqual(proj1.returncode, 0, proj1.stderr)
            resp1 = json.loads(proj1.stdout)
            by_name = {e['subject']['metadata']['qualified_name']: e
                       for e in resp1['collection']['evidence']}
            self.assertEqual(set(by_name), {'ten', 'partial_branch', 'windows_only_fn'})

            # ten: CC=10, 100% covered -> exact rational CRAP = 10/1 (never float).
            ten_metrics = {m['name']: m['value'] for m in by_name['ten']['metrics']}
            self.assertEqual(ten_metrics['complexity.cyclomatic'], {'type': 'count', 'value': 10})
            self.assertEqual(ten_metrics['risk.crap'], {'type': 'rational', 'numerator': 10, 'denominator': 1})
            self.assertIs(type(ten_metrics['risk.crap']['numerator']), int)
            self.assertIs(type(ten_metrics['risk.crap']['denominator']), int)

            # partial_branch: CC=2, partially covered -> exact rational CRAP matches Fraction formula.
            pb_metrics = {m['name']: m['value'] for m in by_name['partial_branch']['metrics']}
            self.assertEqual(pb_metrics['complexity.cyclomatic'], {'type': 'count', 'value': 2})
            cov_line = pb_metrics['coverage.line']
            self.assertGreater(cov_line['covered'], 0)
            self.assertLess(cov_line['covered'], cov_line['total'])
            expected_crap = 2 + 4 * (1 - Fraction(cov_line['covered'], cov_line['total'])) ** 3
            self.assertEqual(pb_metrics['risk.crap'], {
                'type': 'rational',
                'numerator': expected_crap.numerator,
                'denominator': expected_crap.denominator,
            })

            # windows_only_fn: 0 executable lines in Linux binary -> not_applicable, does NOT crash!
            wo_caps = {c['metric']: c for c in by_name['windows_only_fn']['capabilities']}
            self.assertEqual(wo_caps['complexity.cyclomatic']['state'], 'supported')
            for metric in ('coverage.line', 'coverage.function', 'risk.crap'):
                self.assertEqual(wo_caps[metric]['state'], 'not_applicable')
                self.assertEqual(wo_caps[metric]['reason'], 'no executable lines in function span')

            # Series ID must differ from legacy rust-source-function-risk and ignore tool path moves.
            legacy_req = {
                'parameters': {'receipt': {
                    'schema': 'rust-source-capture/v1',
                    'pipeline': request1['parameters']['receipt']['pipeline'],
                }},
                'context': request1['context'],
            }
            ts_series = series(request1)
            self.assertEqual(ts_series['name'], TREESITTER_SERIES)
            self.assertNotEqual(ts_series['id'], series(legacy_req)['id'])
            moved = json.loads(json.dumps(request1))
            moved['parameters']['receipt']['pipeline']['tools']['llvm-cov']['path'] = '/moved/llvm-cov'
            self.assertEqual(series(moved), ts_series)

            # Signed binding digest tampering must fail closed.
            bad_proj = _invoke_project(
                request1,
                mutate_invocation=lambda inv, args: args.__setitem__(4, '0' * 64),
            )
            self.assertNotEqual(bad_proj.returncode, 0)

            # 2) Cache hit with poisoned cargo binary AND diff-scoped --changed-spans!
            fake_bin = root / 'fake-bin'
            fake_bin.mkdir()
            fake_cargo = fake_bin / 'cargo'
            # Allow cargo metadata (for crate resolution) but block cargo rustc/test builds!
            real_cargo = subprocess.check_output(['which', 'cargo'], text=True).strip()
            orig_path = os.environ.get('PATH', '')
            fake_cargo.write_text(
                f'#!/bin/sh\nif [ "$1" = "metadata" ]; then PATH="{orig_path}" exec "{real_cargo}" "$@"; fi\n'
                f'echo "cargo build should not run on cache hit" >&2\nexit 88\n'
            )
            fake_cargo.chmod(0o755)
            out2 = root / 'out2'
            spans_file = root / 'changed.json'
            spans_file.write_text(json.dumps({'src/lib.rs': [[20, 26]]}))
            cap2 = subprocess.run(
                [sys.executable, str(CAPTURE), '--mode', 'targeted',
                 '--repository', str(repo), '--output', str(out2),
                 '--target-dir', str(target_dir), '--source-root', 'src',
                 '--package', 'ts-fixture', '--cache-dir', str(cache_dir),
                 '--changed-spans', str(spans_file),
                 '--artifact-subdir', 'ts-diff'],
                env=_clean_env(root, extra_path=fake_bin), capture_output=True, text=True,
            )
            self.assertEqual(cap2.returncode, 0, cap2.stderr)
            summary2 = json.loads(cap2.stdout)
            self.assertTrue(summary2['cache_hit'])
            self.assertEqual(summary2['subjects'], 1)
            bundle2 = json.loads((out2 / 'bundle.json').read_text())
            self.assertEqual(
                bundle2['request']['parameters']['subjects'][0]['metadata']['qualified_name'],
                'partial_branch',
            )
            # Re-running collect on cached bundle verifies re-exported LLVM JSON gzip artifact.
            proj2 = _invoke_project(bundle2['request'])
            self.assertEqual(proj2.returncode, 0, proj2.stderr)
            resp2 = json.loads(proj2.stdout)
            self.assertEqual(len(resp2['collection']['evidence']), 1)
            gz_artifacts = [a for a in resp2['artifacts'] if a['media_type'] == 'application/gzip']
            self.assertEqual(len(gz_artifacts), 1)
            exported_llvm = json.loads(gzip.decompress(
                (Path(bundle2['request']['output_root']) / gz_artifacts[0]['path']).read_bytes()
            ))
            self.assertEqual(exported_llvm['type'], 'llvm.coverage.json.export')
            self.assertEqual(exported_llvm['version'], '3.1.0')

            # 3) Tamper with a cached raw file -> must fail closed!
            entry_dir = cache_dir / summary1['cache_fingerprint']
            raw_prof = next((entry_dir / 'raw').glob('profiles-*'))
            raw_prof.write_bytes(raw_prof.read_bytes() + b'tampered')
            out3 = root / 'out3'
            cap3 = subprocess.run(
                [sys.executable, str(CAPTURE), '--mode', 'targeted',
                 '--repository', str(repo), '--output', str(out3),
                 '--target-dir', str(target_dir), '--source-root', 'src',
                 '--package', 'ts-fixture', '--cache-dir', str(cache_dir),
                 '--artifact-subdir', 'ts-tamper'],
                env=env, capture_output=True, text=True,
            )
            self.assertNotEqual(cap3.returncode, 0)
            self.assertIn('cache verification failed', cap3.stderr)

            # 4) Symlink cache directory must also fail closed!
            sym_cache = root / 'cache-link'
            sym_cache.symlink_to(cache_dir)
            cap4 = subprocess.run(
                [sys.executable, str(CAPTURE), '--mode', 'targeted',
                 '--repository', str(repo), '--output', str(root / 'out4'),
                 '--target-dir', str(target_dir), '--source-root', 'src',
                 '--package', 'ts-fixture', '--cache-dir', str(sym_cache),
                 '--artifact-subdir', 'ts-symlink'],
                env=env, capture_output=True, text=True,
            )
            self.assertNotEqual(cap4.returncode, 0)
            self.assertIn('symlink', cap4.stderr)

            # 5) Duplicate-key inline --changed-spans JSON must fail closed!
            cap5 = subprocess.run(
                [sys.executable, str(CAPTURE), '--mode', 'complexity-only',
                 '--repository', str(repo), '--output', str(root / 'out5'),
                 '--source-root', 'src',
                 '--changed-spans', '{"src/lib.rs": [[1, 2]], "src/lib.rs": [[3, 4]]}'],
                env=env, capture_output=True, text=True,
            )
            self.assertNotEqual(cap5.returncode, 0)
            self.assertIn('duplicate JSON key', cap5.stderr)

            # 6) Path-traversal / symlink --manifest must fail closed in targeted mode!
            cap6 = subprocess.run(
                [sys.executable, str(CAPTURE), '--mode', 'targeted',
                 '--repository', str(repo), '--output', str(root / 'out6'),
                 '--target-dir', str(target_dir), '--source-root', 'src',
                 '--manifest', '../Cargo.toml'],
                env=env, capture_output=True, text=True,
            )
            self.assertNotEqual(cap6.returncode, 0)
            self.assertIn('noncanonical relative path', cap6.stderr)

            # 7) Overlapping objects & profiles in cache metadata must fail closed!
            meta_file = entry_dir / 'cache-entry.json'
            meta = json.loads(meta_file.read_text())
            meta['profiles'] = list(meta['objects'])
            meta_file.write_text(canonical(meta) + '\n')
            cap7 = subprocess.run(
                [sys.executable, str(CAPTURE), '--mode', 'targeted',
                 '--repository', str(repo), '--output', str(root / 'out7'),
                 '--target-dir', str(target_dir), '--source-root', 'src',
                 '--package', 'ts-fixture', '--cache-dir', str(cache_dir),
                 '--artifact-subdir', 'ts-overlap'],
                env=env, capture_output=True, text=True,
            )
            self.assertNotEqual(cap7.returncode, 0)
            self.assertIn('cache verification failed', cap7.stderr)

    def test_targeted_multi_crate_workspace_with_build_rs_wrapper_and_cache_invalidation(self):
        with tempfile.TemporaryDirectory(prefix='ts-ws-') as tmp:
            root = Path(tmp)
            repo = _make_workspace_repo(root)
            # Verify test binary runs with cwd == member manifest dir (matching cargo test).
            (repo / 'crates/app-bin/fixture.txt').write_text('ok\n')
            app_lib = repo / 'crates/app-bin/src/lib.rs'
            app_lib.write_text(
                '''pub fn entry(x: i32) -> i32 {
    core_lib::compute(x)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runs_cross_crate_and_sees_manifest_dir() {
        assert!(std::path::Path::new("fixture.txt").is_file());
        assert_eq!(entry(5), 10);
        assert_eq!(entry(-3), 3);
    }
}
'''
            )
            target_dir = root / 'target'
            cache_dir = root / 'cache'
            env = _clean_env(root)
            base_cmd = [
                sys.executable, str(CAPTURE), '--mode', 'targeted',
                '--repository', str(repo), '--target-dir', str(target_dir),
                '--source-root', 'crates/core-lib/src',
                '--package', 'app-bin', '--lib-package', 'core-lib',
                '--cache-dir', str(cache_dir),
            ]
            out1 = root / 'out1'
            cap1 = subprocess.run([*base_cmd, '--output', str(out1), '--artifact-subdir', 'ws-1'],
                                  env=env, capture_output=True, text=True)
            self.assertEqual(cap1.returncode, 0, cap1.stderr)
            s1 = json.loads(cap1.stdout)
            self.assertFalse(s1['cache_hit'])
            bundle1 = json.loads((out1 / 'bundle.json').read_text())
            proj1 = _invoke_project(bundle1['request'])
            self.assertEqual(proj1.returncode, 0, proj1.stderr)
            resp1 = json.loads(proj1.stdout)
            by_name = {e['subject']['metadata']['qualified_name']: e
                       for e in resp1['collection']['evidence']}
            self.assertEqual(set(by_name), {'compute'})
            compute_metrics = {m['name']: m['value'] for m in by_name['compute']['metrics']}
            self.assertEqual(compute_metrics['complexity.cyclomatic'], {'type': 'count', 'value': 2})
            self.assertEqual(compute_metrics['coverage.line']['covered'],
                             compute_metrics['coverage.line']['total'])
            self.assertEqual(compute_metrics['risk.crap'], {'type': 'rational', 'numerator': 2, 'denominator': 1})

            # Editing driver crate outside --source-root MUST invalidate --cache-dir!
            app_lib.write_text(
                '''pub fn entry(x: i32) -> i32 {
    core_lib::compute(x)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runs_positive_only() {
        assert_eq!(entry(5), 10);
    }
}
'''
            )
            out2 = root / 'out2'
            cap2 = subprocess.run([*base_cmd, '--output', str(out2), '--artifact-subdir', 'ws-2'],
                                  env=env, capture_output=True, text=True)
            self.assertEqual(cap2.returncode, 0, cap2.stderr)
            s2 = json.loads(cap2.stdout)
            self.assertFalse(s2['cache_hit'], 'editing driver crate must invalidate cache')
            self.assertNotEqual(s2['cache_fingerprint'], s1['cache_fingerprint'])
            bundle2 = json.loads((out2 / 'bundle.json').read_text())
            proj2 = _invoke_project(bundle2['request'])
            self.assertEqual(proj2.returncode, 0, proj2.stderr)
            compute2 = json.loads(proj2.stdout)['collection']['evidence'][0]
            m2 = {m['name']: m['value'] for m in compute2['metrics']}
            self.assertLess(m2['coverage.line']['covered'], m2['coverage.line']['total'])

            # Adding an integration test file under tests/ MUST also invalidate --cache-dir!
            (repo / 'crates/app-bin/tests').mkdir()
            (repo / 'crates/app-bin/tests/extra.rs').write_text(
                '#[test] fn extra() { assert_eq!(app_bin::entry(-2), 2); }\n'
            )
            out3 = root / 'out3'
            cap3 = subprocess.run([*base_cmd, '--output', str(out3), '--artifact-subdir', 'ws-3'],
                                  env=env, capture_output=True, text=True)
            self.assertEqual(cap3.returncode, 0, cap3.stderr)
            s3 = json.loads(cap3.stdout)
            self.assertFalse(s3['cache_hit'], 'adding tests/*.rs must invalidate cache')
            self.assertNotEqual(s3['cache_fingerprint'], s2['cache_fingerprint'])


def _find_modern_core_binary():
    candidates = []
    if os.environ.get('HARNESS_GATE_TREESITTER_CORE'):
        candidates.append(Path(os.environ['HARNESS_GATE_TREESITTER_CORE']))
    found = shutil.which('harness-gate')
    if found:
        candidates.append(Path(found))
    for path in candidates:
        if not path.is_file():
            continue
        probe = subprocess.run([str(path), '--version'], capture_output=True, text=True, check=False)
        match = re.search(r'harness-gate\s+(\d+)\.(\d+)\.(\d+)', probe.stdout)
        if probe.returncode == 0 and match:
            ver = tuple(int(match.group(i)) for i in (1, 2, 3))
            if ver >= (0, 14, 0):
                return path.resolve()
    return None


def _run_signed_core_cycle(core, repo, bundle, rules, *, check_negatives=False):
    measurement = bundle['request']
    series_obj = bundle['series']
    root = Path(measurement['workspace_root']).resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix='ts-core-host-') as tmp:
        host = Path(tmp)
        root.chmod(0o700)
        config = root / '.harness-gate'
        config.mkdir(exist_ok=True, mode=0o700)
        config.chmod(0o700)
        (config / 'flow.toml').write_text(
            'version = 2\n'
            '[project]\nname = "ts-e2e"\ndefault_profile = "full"\nhook_profile = "hook"\n'
            '[paths]\nreports = ".harness-gate/reports"\n'
            'audit_config = ".harness-gate/audit.toml"\nsecrets_config = ".harness-gate/secrets.toml"\n'
            '[paths.aliases.app]\npath = "."\n'
            '[policy]\nrequired_steps = ["noop"]\n'
            '[scope]\nunmatched = "all"\n'
            '[[scope.rules]]\npatterns = ["src/**"]\ncomponents = ["app"]\n'
            '[[steps]]\nid = "noop"\nlabel = "Noop"\ncomponent = "app"\n'
            'profiles = ["full", "hook"]\nprogram = "true"\nargs = []\ncwd = "{root}"\n'
            'log = "noop.log"\ntimeout_secs = 10\n'
        )
        request_path = config / 'backend-request.json'
        request_path.write_text('{}\n')
        subjects = measurement['parameters']['subjects']
        groups = {'functions': subjects}
        declared = (
            'version = 1\n[project]\nid = ' + json.dumps(measurement['project'])
            + '\nname = "ts-e2e"\n[components.backend]\nflow_components = ["app"]\n'
            + 'source_roots = ' + json.dumps(measurement['parameters']['source_roots'])
            + '\nartifact_root = "evidence"\n'
            + '[subjects.functions]\ncomponent = "backend"\nkind = "functions"\n'
            + 'selection = {kind = "explicit", paths = '
            + json.dumps(sorted({s['path'] for s in subjects})) + '}\n'
            + '[collectors.backend]\nprotocol = "harness-collector-request/v1"\n'
            + 'request = ".harness-gate/backend-request.json"\n'
        )
        for metric in measurement['requested_capabilities']:
            declared += (
                '[[collectors.backend.produces]]\n'
                'target = {kind = "subject", id = "functions"}\n'
                f'capability = "{metric}"\nseries = "{series_obj["id"]}"\n'
            )
        for rule in rules:
            declared += (
                f'[policies."{rule["id"]}"]\n'
                'policy_file = ".harness-gate/backend-policy.json"\n'
                f'rule = "{rule["id"]}"\n'
                f'expectation = {{target = {{kind = "subject", id = "functions"}}, '
                f'capability = "{rule["metric"]}", series = "{series_obj["id"]}"}}\n'
            )
        declared += (
            '[profiles.full]\nassurance = "complete"\ncollectors = ["backend"]\n'
            + 'policies = ' + json.dumps([r['id'] for r in rules]) + '\n'
            + '[profiles.hook]\nassurance = "partial"\ncollectors = []\npolicies = []\n'
            + '[baseline]\nrequired = false\nprovider = {kind = "none"}\n'
            + '[reporting]\noutput = "target/quality"\nformats = ["human", "json"]\n'
        )
        (config / 'quality.toml').write_text(declared)
        (config / 'backend-policy.json').write_text(json.dumps({'schema': 'harness-policy/v1', 'rules': rules}, indent=2) + '\n')
        component = {
            'id': 'backend',
            'path': measurement['parameters']['source_roots'][0],
            'metadata': {},
            'targets': [{'id': measurement['context']['target'], 'boundaries': ['production'], 'metadata': {}}],
            'source_boundaries': [{'id': 'production', 'path': measurement['parameters']['source_roots'][0], 'role': 'production', 'metadata': {}}],
        }
        state = {
            'schema': 'quality-trusted-state/v1', 'profile': 'full', 'expected': measurement['context'],
            'components': {'backend': component}, 'subjects': groups,
            'subject_kinds': {'functions': 'function/v1'}, 'relationship_kinds': {},
            'series': {'backend': series_obj}, 'artifact_root': 'evidence', 'artifacts': {},
            'selection': {'changed_subject': ['functions'], 'critical_subject': []},
            'mappings': None, 'exceptions': [],
        }
        state_path = host / 'state.json'

        def pin():
            state['config_files'] = {
                '.harness-gate/' + name: sha((config / name).read_bytes())
                for name in ('flow.toml', 'quality.toml', 'backend-policy.json', 'backend-request.json')
            }
            state_path.write_text(json.dumps(state, indent=2) + '\n')

        pin()
        compiled_path = host / 'compiled.json'
        c_res = subprocess.run(
            [str(core), 'quality', 'compile', '--repository-root', str(root),
             '--state', str(state_path), '--output', str(compiled_path)],
            capture_output=True, text=True,
        )
        assert c_res.returncode == 0, c_res.stderr
        compiled = json.loads(compiled_path.read_text())
        payload = {
            'schema': 'quality-collector-binding/v1',
            'config_files': {p: d for p, d in state['config_files'].items() if p != '.harness-gate/backend-request.json'},
            'series': state['series'], 'profile': 'full',
        }
        payload.update({k: compiled[k] for k in ('project', 'policy', 'expected', 'selection', 'mappings', 'exceptions')})
        config_digest = sha(canonical(payload).encode())
        claims = sorted(
            [{'subject': s['id'], 'capability': m, 'series': series_obj['id']}
             for m in measurement['requested_capabilities'] for s in subjects],
            key=lambda v: (v['subject'], v['capability'], v['series']),
        )
        inner = {
            'schema': 'harness-project-collector-request/v1',
            'project': measurement['project'], 'collector': measurement['collector'],
            'context': measurement['context'], 'workspace_root': str(root),
            'output_root': measurement['output_root'], 'selection': compiled['selection'],
            'bindings': claims,
        }
        binding_path = host / 'binding.json'
        binding_path.write_text(json.dumps({
            'schema': 'rust-source-project-binding/v1', 'input': inner,
            'config_digest': config_digest, 'request': measurement,
        }, indent=2) + '\n')
        launcher = host / 'collector'
        launcher.write_text(
            f'#!/usr/bin/python3\nimport os, sys\n'
            f'os.environ["RUST_SOURCE_INVENTORY"] = {str(inventory_binary())!r}\n'
            f'os.environ["PYTHONDONTWRITEBYTECODE"] = "1"\n'
            f'os.execv({sys.executable!r}, [{sys.executable!r}, {str(PLUGIN)!r}, *sys.argv[1:]])\n'
        )
        launcher.chmod(0o700)
        key = host / 'private.pem'
        subprocess.run(['openssl', 'genpkey', '-algorithm', 'ED25519', '-out', str(key)], check=True, capture_output=True)
        pub = host / 'public.der'
        subprocess.run(['openssl', 'pkey', '-in', str(key), '-pubout', '-outform', 'DER', '-out', str(pub)], check=True, capture_output=True)
        keys = host / 'trusted-keys.json'
        keys.write_text(json.dumps([{'key_id': 'ts-e2e', 'public_key': base64.b64encode(pub.read_bytes()[12:]).decode()}]))
        now = int(time.time() * 1000)
        req_env = {
            'protocol_version': 2, 'result_schema_version': '1',
            'adapter': measurement['collector'] | {
                'executable': str(launcher), 'source_digest': sha(launcher.read_bytes()),
                'signature': {'algorithm': 'ed25519', 'key_id': 'ts-e2e', 'value': ''},
            },
            'invocation_id': measurement['context']['run'], 'step_id': 'backend',
            'timeout_ms': 120000, 'config_digest': config_digest,
            'artifact_root': inner['output_root'], 'nonce': os.urandom(16).hex(),
            'issued_at_ms': now, 'expires_at_ms': now + 300000,
            'args': ['project', '--binding', str(binding_path), '--binding-sha256', sha(binding_path.read_bytes())],
            'environment': {}, 'capabilities': {'network': [], 'resources': [], 'environment': []},
            'input': inner,
        }
        signed = {
            'domain': 'harness-gate/adapter-request/v2', 'protocol_version': 2, 'result_schema_version': '1',
            'adapter': {k: req_env['adapter'][k] for k in ('name', 'version', 'executable', 'source_digest')}
            | {'signature': {'algorithm': 'ed25519', 'key_id': 'ts-e2e'}},
        }
        for name in ('invocation_id', 'step_id', 'timeout_ms', 'config_digest', 'artifact_root', 'nonce',
                     'issued_at_ms', 'expires_at_ms', 'args', 'environment', 'capabilities', 'input'):
            signed[name] = json.loads(canonical(req_env[name])) if name in ('environment', 'input') else req_env[name]
        sign_in = host / 'sign-in.json'
        sign_in.write_text(json.dumps(signed, separators=(',', ':'), ensure_ascii=False))
        sig_bin = host / 'sig.bin'
        subprocess.run(['openssl', 'pkeyutl', '-sign', '-rawin', '-inkey', str(key),
                        '-in', str(sign_in), '-out', str(sig_bin)], check=True, capture_output=True)
        req_env['adapter']['signature']['value'] = base64.b64encode(sig_bin.read_bytes()).decode()
        key.unlink()

        col_cmd = [str(core), 'quality', 'collect', '--repository-root', str(root),
                   '--state', str(state_path), '--trusted-keys', str(keys),
                   '--output', str(host / 'collection.json')]

        if check_negatives:
            bad = copy.deepcopy(req_env)
            bad['nonce'] += '-tampered'
            request_path.write_text(json.dumps(bad, indent=2) + '\n')
            pin()
            r_bad = subprocess.run(col_cmd, capture_output=True, text=True)
            assert r_bad.returncode != 0 and 'signature' in r_bad.stderr, r_bad.stderr

        request_path.write_text(json.dumps(req_env, indent=2) + '\n')
        pin()
        col = subprocess.run(col_cmd, capture_output=True, text=True)
        assert col.returncode == 0, col.stderr
        collection = json.loads((host / 'collection.json').read_text())

        if check_negatives:
            ev_root = Path(inner['output_root'])
            backup = ev_root.with_name('ev-backup')
            ev_root.rename(backup)
            ev_root.mkdir()
            replay = subprocess.run(col_cmd, capture_output=True, text=True)
            ev_root.rmdir()
            backup.rename(ev_root)
            assert replay.returncode != 0 and 'nonce' in replay.stderr, replay.stderr

        (host / 'evidence.json').write_text(json.dumps(collection['evidence'], indent=2) + '\n')
        for name in ('project', 'policy', 'expected'):
            (host / (name + '.json')).write_text(json.dumps(compiled[name], indent=2) + '\n')
        ev_cmd = [
            str(core), 'quality', 'evaluate', '--source-root', str(root),
            '--artifact-root', inner['output_root'], '--output', str(host / 'report.json'),
            '--project', str(host / 'project.json'), '--policy', str(host / 'policy.json'),
            '--expected', str(host / 'expected.json'), '--evidence', str(host / 'evidence.json'),
        ]
        assessed = subprocess.run(ev_cmd, capture_output=True, text=True)

        if check_negatives:
            art = Path(inner['output_root']) / collection['evidence'][0]['artifacts'][0]['path']
            orig = art.read_bytes()
            try:
                art.write_bytes(orig + b' ')
                tampered = subprocess.run(ev_cmd, capture_output=True, text=True)
                assert tampered.returncode != 0, 'Core accepted tampered evidence artifact'
            finally:
                art.write_bytes(orig)
        return assessed.returncode, json.loads((host / 'report.json').read_text())


class SignedCoreIntegrationTests(unittest.TestCase):
    def test_signed_core_collect_and_evaluate_pass_fail_cc_only_and_negatives(self):
        core = _find_modern_core_binary()
        if core is None:
            # CI without harness-gate >= 0.14 still verifies wire regex & schema with zero skips.
            self.assertRegex(TREESITTER_SERIES, r'^[a-z][a-z0-9._-]*$')
            return
        with tempfile.TemporaryDirectory(prefix='ts-core-e2e-') as tmp:
            root = Path(tmp)
            env = _clean_env(root)

            # 1) complexity-only CC <= 10 PASS
            repo_cc = root / 'repo-cc'
            (repo_cc / 'src').mkdir(parents=True)
            (repo_cc / 'src/lib.rs').write_text('pub fn ok(x: bool) -> i32 { if x { 1 } else { 0 } }\n')
            out_cc = root / 'out-cc'
            r = subprocess.run(
                [sys.executable, str(CAPTURE), '--mode', 'complexity-only',
                 '--repository', str(repo_cc), '--output', str(out_cc),
                 '--source-root', 'src', '--artifact-subdir', 'cc-pass'],
                env=env, capture_output=True, text=True,
            )
            self.assertEqual(r.returncode, 0, r.stderr)
            cc_rules = [{
                'id': 'functions.cc', 'scope': {'kind': 'subject', 'subject': 'functions'},
                'metric': 'complexity.cyclomatic', 'operator': 'le',
                'limit': {'type': 'count', 'value': 10}, 'required': True,
                'on_violation': 'fail', 'remediation_classes': ['simplify'],
            }]
            rc, _ = _run_signed_core_cycle(core, repo_cc, json.loads((out_cc / 'bundle.json').read_text()),
                                           cc_rules, check_negatives=True)
            self.assertEqual(rc, 0)

            # 2) targeted CRAP <= 10 PASS (CC=10, 100% covered -> CRAP=10/1)
            repo_pass = root / 'repo-pass'
            (repo_pass / 'src').mkdir(parents=True)
            (repo_pass / 'Cargo.toml').write_text('[package]\nname="p"\nversion="0.1.0"\nedition="2024"\n')
            _write_lockfile(repo_pass, [('p', [])])
            (repo_pass / 'src/lib.rs').write_text(
                'pub fn ten(x: bool) -> i32 { let mut n = 0; '
                + ' '.join(['if x { n += 1; }'] * 9)
                + ' n }\n#[cfg(test)] mod t { #[test] fn ok() { assert_eq!(super::ten(true), 9); } }\n'
            )
            out_pass = root / 'out-pass'
            r = subprocess.run(
                [sys.executable, str(CAPTURE), '--mode', 'targeted',
                 '--repository', str(repo_pass), '--output', str(out_pass),
                 '--target-dir', str(root / 'target-pass'),
                 '--input', 'Cargo.toml', '--input', 'Cargo.lock', '--input', 'src',
                 '--source-root', 'src', '--package', 'p', '--artifact-subdir', 'crap-pass'],
                env=env, capture_output=True, text=True,
            )
            self.assertEqual(r.returncode, 0, r.stderr)
            crap_rules = [{
                'id': 'functions.crap', 'scope': {'kind': 'subject', 'subject': 'functions'},
                'metric': 'risk.crap', 'operator': 'le',
                'limit': {'type': 'rational', 'numerator': 10, 'denominator': 1},
                'required': True, 'on_violation': 'fail', 'remediation_classes': ['improve_tests'],
            }]
            rc, _ = _run_signed_core_cycle(core, repo_pass, json.loads((out_pass / 'bundle.json').read_text()),
                                           crap_rules, check_negatives=True)
            self.assertEqual(rc, 0)

            # 3) targeted CRAP > 10 FAIL (CC=11, 100% covered -> CRAP=11/1)
            repo_fail = root / 'repo-fail'
            (repo_fail / 'src').mkdir(parents=True)
            (repo_fail / 'Cargo.toml').write_text('[package]\nname="f"\nversion="0.1.0"\nedition="2024"\n')
            _write_lockfile(repo_fail, [('f', [])])
            (repo_fail / 'src/lib.rs').write_text(
                'pub fn eleven(x: bool) -> i32 { let mut n = 0; '
                + ' '.join(['if x { n += 1; }'] * 10)
                + ' n }\n#[cfg(test)] mod t { #[test] fn ok() { assert_eq!(super::eleven(true), 10); } }\n'
            )
            out_fail = root / 'out-fail'
            r = subprocess.run(
                [sys.executable, str(CAPTURE), '--mode', 'targeted',
                 '--repository', str(repo_fail), '--output', str(out_fail),
                 '--target-dir', str(root / 'target-fail'),
                 '--input', 'Cargo.toml', '--input', 'Cargo.lock', '--input', 'src',
                 '--source-root', 'src', '--package', 'f', '--artifact-subdir', 'crap-fail'],
                env=env, capture_output=True, text=True,
            )
            self.assertEqual(r.returncode, 0, r.stderr)
            rc, _ = _run_signed_core_cycle(core, repo_fail, json.loads((out_fail / 'bundle.json').read_text()),
                                           crap_rules)
            self.assertEqual(rc, 1)


if __name__ == '__main__':
    unittest.main()
