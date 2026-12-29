"""Unit and end-to-end tests for rust-treesitter-line-crap/v1."""
from fractions import Fraction
import gzip
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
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
                self.assertEqual(caps['complexity.cyclomatic']['state'], 'supported')
                for cov_metric in ('coverage.line', 'coverage.function', 'risk.crap'):
                    self.assertEqual(caps[cov_metric]['state'], 'not_applicable')
                    self.assertEqual(caps[cov_metric]['reason'], 'complexity-only capture mode')
                # Only receipt.json artifact is emitted in complexity-only mode.
                self.assertEqual([a['media_type'] for a in rec['artifacts']], ['application/json'])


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

    def test_targeted_multi_crate_workspace_with_build_rs_and_wrapper(self):
        with tempfile.TemporaryDirectory(prefix='ts-ws-') as tmp:
            root = Path(tmp)
            repo = _make_workspace_repo(root)
            out = root / 'out'
            cap = subprocess.run(
                [sys.executable, str(CAPTURE), '--mode', 'targeted',
                 '--repository', str(repo), '--output', str(out),
                 '--target-dir', str(root / 'target'),
                 '--source-root', 'crates/core-lib/src',
                 '--source-root', 'crates/app-bin/src',
                 '--package', 'app-bin', '--lib-package', 'core-lib',
                 '--artifact-subdir', 'ws-targeted'],
                env=_clean_env(root), capture_output=True, text=True,
            )
            self.assertEqual(cap.returncode, 0, cap.stderr)
            bundle = json.loads((out / 'bundle.json').read_text())
            proj = _invoke_project(bundle['request'])
            self.assertEqual(proj.returncode, 0, proj.stderr)
            resp = json.loads(proj.stdout)
            by_name = {e['subject']['metadata']['qualified_name']: e
                       for e in resp['collection']['evidence']}
            self.assertEqual(set(by_name), {'compute', 'entry'})
            # Cross-crate test in app-bin covered both branches of core-lib::compute!
            compute_metrics = {m['name']: m['value'] for m in by_name['compute']['metrics']}
            self.assertEqual(compute_metrics['complexity.cyclomatic'], {'type': 'count', 'value': 2})
            self.assertEqual(compute_metrics['coverage.line']['covered'],
                             compute_metrics['coverage.line']['total'])
            self.assertEqual(compute_metrics['risk.crap'], {'type': 'rational', 'numerator': 2, 'denominator': 1})


if __name__ == '__main__':
    unittest.main()
