#!/usr/bin/env python3
"""Local capture host: snapshot inputs, run tests, retain native objects/counters.

This command does not sign requests or approve a quality verdict. An external
trusted host must authorize its bundle before production collection.
"""
import argparse
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import tomllib
import uuid
from plugin import (
    COLLECTOR,
    TREESITTER_RECEIPT_SCHEMA,
    TREESITTER_TYPES,
    TYPES,
    canonical,
    discover,
    file as checked_file,
    inventory,
    inventory_binary,
    relative as relative_path,
    series,
    sha,
)
from measure import (
    source_inventories,
    strict_json,
    strict_json_text,
    target_configuration,
    treesitter_inventories,
    validate_changed_spans,
)

CACHE_SCHEMA = 'rust-treesitter-targeted-cache/v1'
WRAPPER_SCRIPT = """#!/usr/bin/env python3
import os
import sys

crates = {name.strip() for name in os.environ.get('GP_INSTRUMENT_CRATES', '').split(',') if name.strip()}
args = sys.argv[1:]
if '--crate-name' in args:
    idx = args.index('--crate-name')
    if idx + 1 < len(args):
        crate = args[idx + 1]
        if crate in crates and not crate.startswith('build_script_'):
            args = [*args, '-C', 'instrument-coverage']
os.execvp(args[0], args)
"""


FORBIDDEN_BUILD_KEYS = {
    'rustc', 'rustc-wrapper', 'rustc-workspace-wrapper', 'rustdoc',
    'target', 'rustflags', 'rustdocflags', 'linker', 'runner',
}
FORBIDDEN_ENV_KEYS = {
    'RUSTFLAGS', 'CARGO_ENCODED_RUSTFLAGS', 'CARGO_BUILD_TARGET',
    'CARGO_BUILD_RUSTFLAGS', 'CARGO_BUILD_RUSTC', 'CARGO_BUILD_RUSTC_WRAPPER',
    'CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER', 'CARGO_BUILD_RUSTDOC',
    'CARGO_BUILD_RUSTDOCFLAGS', 'RUSTC', 'RUSTC_WRAPPER',
    'RUSTC_WORKSPACE_WRAPPER', 'RUSTUP_TOOLCHAIN',
}


def host_target(cwd):
    version = subprocess.check_output(['rustc', '-vV'], cwd=cwd, text=True)
    return next(line.removeprefix('host: ') for line in version.splitlines() if line.startswith('host: '))


def compiler_configuration(target, cwd):
    values = sorted(set(subprocess.check_output(
        ['rustc', '--print', 'cfg', '--target', target], cwd=cwd, text=True).splitlines()))
    return target_configuration({'target': target, 'cfg': values})


def rustc_version(cwd):
    return subprocess.check_output(['rustc', '-vV'], cwd=cwd, text=True).strip()


def validate_environment(repo):
    for name in ('RUSTFLAGS', 'CARGO_ENCODED_RUSTFLAGS', 'CARGO_BUILD_TARGET', 'CARGO_BUILD_RUSTFLAGS',
                 'CARGO_BUILD_RUSTC', 'CARGO_BUILD_RUSTC_WRAPPER', 'CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER',
                 'CARGO_BUILD_RUSTDOC', 'CARGO_BUILD_RUSTDOCFLAGS',
                 'RUSTC', 'RUSTC_WRAPPER', 'RUSTC_WORKSPACE_WRAPPER'):
        if os.environ.get(name):
            raise ValueError(f'unsupported environment variable for capture: {name}')
    for name in os.environ:
        if name.startswith('CARGO_TARGET_') and name.endswith('_RUSTFLAGS'):
            raise ValueError(f'unsupported environment variable for capture: {name}')


def configuration_sources(repo, root):
    paths = set()
    for base in (repo, root, *root.parents):
        paths.add(base / '.cargo/config.toml')
        paths.add(base / '.cargo/config')
    cargo_home = Path(os.environ.get('CARGO_HOME', Path.home() / '.cargo')).resolve()
    paths.add(cargo_home / 'config.toml')
    paths.add(cargo_home / 'config')
    return sorted(path for path in paths if path.is_file())


def validate_configuration(repo, root):
    for path in configuration_sources(repo, root):
        text = path.read_text()
        if path.name.endswith('.toml'):
            data = tomllib.loads(text)
            build = data.get('build', {})
            forbidden = FORBIDDEN_BUILD_KEYS & set(build)
            if forbidden:
                raise ValueError(f'unsupported build configuration in {path}: {sorted(forbidden)}')
            for target, values in data.get('target', {}).items():
                forbidden = FORBIDDEN_BUILD_KEYS & set(values)
                if forbidden:
                    raise ValueError(f'unsupported target configuration in {path} ({target}): {sorted(forbidden)}')
            for key in data.get('env', {}):
                if key in FORBIDDEN_ENV_KEYS or (key.startswith('CARGO_TARGET_') and key.endswith('_RUSTFLAGS')):
                    raise ValueError(f'unsupported environment override in {path}: {key}')
        elif any(token in text for token in (*FORBIDDEN_BUILD_KEYS, *FORBIDDEN_ENV_KEYS)):
            raise ValueError(f'unsupported Cargo configuration in {path}')


def validate_effective_cfg_sources(repo, root):
    repo = Path(repo)
    root = Path(root)
    root_manifests = {
        path for path in root.rglob('Cargo.toml')
        if not any(part in {'.git', 'target'} for part in path.parts)
    }
    captured_dirs = {path.parent.relative_to(root) for path in root_manifests}
    manifests = set(root_manifests)
    for rel_dir in captured_dirs:
        repo_manifest = repo / rel_dir / 'Cargo.toml'
        if repo_manifest.is_file():
            manifests.add(repo_manifest)
    disabled_build = set()
    for path in sorted(manifests):
        try:
            data = tomllib.loads(path.read_text())
        except (OSError, tomllib.TOMLDecodeError) as error:
            raise ValueError(f'invalid Cargo manifest for effective cfg: {path}: {error}') from error
        package = data.get('package', {})
        if not isinstance(package, dict):
            raise ValueError(f'invalid package table for effective cfg: {path}')
        build = package.get('build')
        if build is False:
            disabled_build.add(path.parent.resolve())
            continue
        if build is not None:
            if isinstance(build, str) and build:
                raise ValueError(f'unsupported custom build script for effective cfg: {path}')
            raise ValueError(f'invalid package.build for effective cfg: {path}')
    build_scripts = {
        path for path in root.rglob('build.rs')
        if not any(part in {'.git', 'target'} for part in path.parts)
    }
    for rel_dir in captured_dirs:
        repo_build = repo / rel_dir / 'build.rs'
        if repo_build.is_file():
            build_scripts.add(repo_build)
    for path in sorted(build_scripts):
        if path.parent.resolve() not in disabled_build:
            raise ValueError(f'unsupported build script for effective cfg: {path}')


def validate_toolchain(repo, root):
    repository_version = rustc_version(repo)
    snapshot_version = rustc_version(root)
    if repository_version != snapshot_version:
        raise ValueError('rustc version differs between repository and snapshot cwd')
    return snapshot_version


def locate_llvm_tool(name, cwd):
    sysroot = Path(subprocess.check_output(['rustc', '--print', 'sysroot'], cwd=cwd, text=True).strip())
    host = host_target(cwd)
    candidate = sysroot / 'lib' / 'rustlib' / host / 'bin' / name
    if candidate.is_file():
        return candidate.resolve()
    found = shutil.which(name)
    if found:
        return Path(found).resolve()
    raise ValueError(f'required LLVM tool not found: {name}')


def load_changed_spans(raw_value):
    if not raw_value:
        return None
    text = raw_value.strip()
    if text.startswith('{'):
        data = strict_json_text(text)
    else:
        p = Path(text)
        if p.is_symlink() or not p.is_file():
            raise ValueError('changed_spans file must be a regular non-symlink file')
        data = strict_json(p)
    return validate_changed_spans(data)


def git_revision(repo, sources):
    result = subprocess.run(['git', '-C', str(repo), 'rev-parse', 'HEAD'],
                            capture_output=True, text=True, check=False)
    if result.returncode == 0 and result.stdout.strip():
        return result.stdout.strip()
    return sha(canonical(sources).encode())[:40]


def snapshot_inputs(repo, root, input_specs):
    inputs = {}
    for name in input_specs:
        path = repo / name
        if path.is_symlink() or not path.resolve(strict=True).is_relative_to(repo):
            raise ValueError('input escapes repository')
        candidates = sorted(path.rglob('*')) if path.is_dir() else [path]
        for p in candidates:
            if p.is_symlink():
                raise ValueError('symlink build input')
            if not p.is_file():
                continue
            relative = p.relative_to(repo)
            if str(relative) in inputs:
                raise ValueError('overlapping input roots')
            data = p.read_bytes()
            destination = root / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(data)
            inputs[str(relative)] = sha(data)
    return inputs


def snapshot_source_roots(repo, root, source_roots):
    inputs = {}
    for name in source_roots:
        rel_root = relative_path(name)
        current = repo
        for part in rel_root.parts:
            current = current / part
            if current.is_symlink() or not current.is_dir():
                raise ValueError('invalid source root: ' + name)
        for p in sorted(current.rglob('*')):
            if p.is_symlink():
                raise ValueError('symlink in source root: ' + str(p))
            if p.is_file() and p.suffix == '.rs':
                relative = p.relative_to(repo).as_posix()
                if relative in inputs:
                    raise ValueError('overlapping source roots')
                data = p.read_bytes()
                destination = root / relative
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_bytes(data)
                inputs[relative] = sha(data)
    return inputs


def _validate_manifest_path(root, manifest_rel):
    relative_path(manifest_rel)
    return checked_file(root, manifest_rel)


def _checked_contained_file(root, path):
    path = Path(path)
    resolved = path.resolve(strict=True)
    if not resolved.is_relative_to(root):
        raise ValueError(f'path escapes workspace root: {path}')
    rel = resolved.relative_to(root).as_posix()
    checked_file(root, rel)
    return rel, resolved


def collect_pipeline_files(root, manifest_rel, package_manifests=()):
    files = {}
    candidates = [_validate_manifest_path(root, manifest_rel)]
    lock = (root / relative_path(manifest_rel)).parent / 'Cargo.lock'
    if lock.exists() or lock.is_symlink():
        candidates.append(lock)
    for config_rel in ('.cargo/config.toml', '.cargo/config'):
        cfg = root / config_rel
        if cfg.exists() or cfg.is_symlink():
            candidates.append(cfg)
    candidates.extend(package_manifests)
    for path in sorted(set(candidates), key=str):
        rel, resolved = _checked_contained_file(root, path)
        files[rel] = sha(resolved.read_bytes())
    return files


def collect_cache_inputs(root, manifest_rel, closure_manifests):
    """Hash all manifests, Cargo.lock, .cargo/config*, and .rs files in closure packages."""
    files = collect_pipeline_files(root, manifest_rel, closure_manifests)
    for pkg_manifest in sorted(set(closure_manifests), key=str):
        _, resolved_manifest = _checked_contained_file(root, pkg_manifest)
        pkg_dir = resolved_manifest.parent
        for current, dirs, filenames in os.walk(pkg_dir):
            current_path = Path(current)
            if current_path.is_symlink():
                raise ValueError(f'symlink directory in package closure: {current_path}')
            dirs[:] = sorted(d for d in dirs if d not in ('.git', 'target'))
            for d in dirs:
                if (current_path / d).is_symlink():
                    raise ValueError(f'symlink directory in package closure: {current_path / d}')
            for name in sorted(filenames):
                candidate = current_path / name
                if candidate.is_symlink():
                    if candidate.suffix == '.rs' or name in ('Cargo.toml', 'Cargo.lock'):
                        raise ValueError(f'symlink file in package closure: {candidate}')
                    continue
                if candidate.suffix == '.rs' or name in ('Cargo.toml', 'Cargo.lock'):
                    rel, resolved = _checked_contained_file(root, candidate)
                    files[rel] = sha(resolved.read_bytes())
    return dict(sorted(files.items()))


def resolve_target_crates(root, manifest_rel, packages, lib_packages, source_roots):
    manifest_file = _validate_manifest_path(root, manifest_rel)
    meta = json.loads(subprocess.check_output(
        ['cargo', 'metadata', '--no-deps', '--locked', '--format-version', '1',
         '--manifest-path', str(manifest_file)],
        cwd=root, text=True,
    ))
    selected_names = set(packages) | set(lib_packages)
    workspace_packages = meta.get('packages', [])
    by_name = {pkg['name']: pkg for pkg in workspace_packages}
    if not selected_names:
        resolved_roots = [(root / relative_path(sr)).resolve() for sr in source_roots]
        for pkg in workspace_packages:
            pkg_dir = Path(pkg['manifest_path']).resolve().parent
            if any(sr.is_relative_to(pkg_dir) for sr in resolved_roots):
                selected_names.add(pkg['name'])
        if not selected_names:
            selected_names = set(by_name)
    crates = set()
    pkg_manifests = []
    found_packages = set()
    lib_packages_found = set()
    for pkg in workspace_packages:
        if pkg['name'] not in selected_names:
            continue
        found_packages.add(pkg['name'])
        pkg_manifests.append(Path(pkg['manifest_path']))
        for target in pkg.get('targets', []):
            kinds = set(target.get('kind', []))
            if kinds & {'custom-build', 'proc-macro'}:
                continue
            if kinds & {'lib', 'rlib', 'dylib', 'cdylib', 'staticlib'}:
                lib_packages_found.add(pkg['name'])
            crates.add(target['name'].replace('-', '_'))
    missing = sorted(selected_names - found_packages)
    if missing:
        raise ValueError('unknown Cargo package(s): ' + ', '.join(missing))
    # Compute transitive workspace dependency closure for sound cache invalidation.
    closure_names = set(selected_names)
    queue = list(selected_names)
    while queue:
        current = queue.pop()
        for dep in by_name[current].get('dependencies', []):
            dep_name = dep.get('name')
            if dep_name in by_name and dep_name not in closure_names:
                closure_names.add(dep_name)
                queue.append(dep_name)
    closure_manifests = [Path(by_name[name]['manifest_path']) for name in sorted(closure_names)]
    return sorted(crates), pkg_manifests, lib_packages_found, closure_manifests


def compute_targeted_fingerprint(sources, inputs, pipeline_files, cache_inputs,
                                 packages, lib_packages, tests, manifest, target_cfg, tools):
    impl_hashes = {
        'plugin.py': sha((Path(__file__).resolve().parent / 'plugin.py').read_bytes()),
        'measure.py': sha((Path(__file__).resolve().parent / 'measure.py').read_bytes()),
        'capture.py': sha((Path(__file__).resolve().parent / 'capture.py').read_bytes()),
        'inventory': sha(inventory_binary().read_bytes()),
        'ast/Cargo.lock': sha((Path(__file__).resolve().parent / 'ast/Cargo.lock').read_bytes()),
    }
    normalized_tools = _normalized_tools(tools)
    payload = {
        'schema': CACHE_SCHEMA,
        'sources': sources,
        'inputs': inputs,
        'pipeline_files': pipeline_files,
        'cache_inputs': cache_inputs,
        'packages': sorted(set(packages)),
        'lib_packages': sorted(set(lib_packages)),
        'tests': sorted(set(tests)),
        'manifest': manifest,
        'target_cfg': target_cfg,
        'tools': normalized_tools,
        'implementation': impl_hashes,
    }
    return sha(canonical(payload).encode())


def _normalized_tools(tools):
    out = {}
    for k, v in sorted(tools.items()):
        out[k] = {tk: tv for tk, tv in v.items() if tk != 'path'} if isinstance(v, dict) else v
    return out


def load_verified_cache(entry_dir, fingerprint, sources, inputs, pipeline_files,
                        cache_inputs, tools, raw_dest):
    if entry_dir.is_symlink() or not entry_dir.is_dir():
        raise ValueError('cache verification failed: invalid cache entry directory')
    meta_path = entry_dir / 'cache-entry.json'
    if meta_path.is_symlink() or not meta_path.is_file():
        raise ValueError('cache verification failed: missing cache-entry.json')
    try:
        entry = strict_json(meta_path)
    except (ValueError, OSError, json.JSONDecodeError) as error:
        raise ValueError(f'cache verification failed: corrupt metadata: {error}') from error
    if entry.get('schema') != CACHE_SCHEMA or entry.get('fingerprint') != fingerprint:
        raise ValueError('cache verification failed: fingerprint or schema mismatch')
    if (entry.get('sources') != sources or entry.get('inputs', {}) != inputs
            or entry.get('pipeline_files') != pipeline_files
            or entry.get('cache_inputs') != cache_inputs):
        raise ValueError('cache verification failed: source or pipeline digest mismatch')
    if _normalized_tools(entry.get('tools', {})) != _normalized_tools(tools):
        raise ValueError('cache verification failed: toolchain identity mismatch')
    objects = entry.get('objects')
    profiles = entry.get('profiles')
    raw_map = entry.get('raw')
    if (not isinstance(objects, list) or not isinstance(profiles, list)
            or not isinstance(raw_map, dict) or not objects or not profiles
            or len(set(objects)) != len(objects) or len(set(profiles)) != len(profiles)
            or (set(objects) & set(profiles))
            or set(objects + profiles) != set(raw_map)):
        raise ValueError('cache verification failed: incomplete or overlapping raw inventory')
    cache_raw = entry_dir / 'raw'
    if cache_raw.is_symlink() or not cache_raw.is_dir():
        raise ValueError('cache verification failed: missing raw directory')
    retained = {}
    for name, expected_sha in sorted(raw_map.items()):
        rel = relative_path(name)
        if len(rel.parts) != 1:
            raise ValueError('cache verification failed: unsafe raw member name')
        src_file = cache_raw / rel
        if src_file.is_symlink() or not src_file.is_file():
            raise ValueError('cache verification failed: missing raw member: ' + name)
        data = src_file.read_bytes()
        if sha(data) != expected_sha:
            raise ValueError('cache verification failed: tampered raw member: ' + name)
        dst_file = raw_dest / rel
        dst_file.write_bytes(data)
        dst_file.chmod(0o600)
        retained[name] = expected_sha
    coverage_root = entry.get('coverage_root')
    if not isinstance(coverage_root, str) or not Path(coverage_root).is_absolute():
        raise ValueError('cache verification failed: invalid coverage_root')
    return retained, {'objects': objects, 'profiles': profiles}, coverage_root


def store_cache_entry(cache_dir, fingerprint, sources, inputs, pipeline_files, cache_inputs,
                      tools, retained, groups, raw_dir, coverage_root):
    if cache_dir.is_symlink():
        raise ValueError('cache directory must not be a symlink')
    cache_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    final_dir = cache_dir / fingerprint
    if final_dir.exists() or final_dir.is_symlink():
        return
    staging = cache_dir / ('.tmp-' + fingerprint + '-' + uuid.uuid4().hex)
    staging_raw = staging / 'raw'
    staging_raw.mkdir(parents=True, mode=0o700)
    try:
        for name in sorted(retained):
            shutil.copy2(raw_dir / name, staging_raw / name)
        entry = {
            'schema': CACHE_SCHEMA,
            'fingerprint': fingerprint,
            'sources': sources,
            'inputs': inputs,
            'pipeline_files': pipeline_files,
            'cache_inputs': cache_inputs,
            'tools': _normalized_tools(tools),
            'objects': groups['objects'],
            'profiles': groups['profiles'],
            'raw': retained,
            'coverage_root': str(coverage_root),
        }
        (staging / 'cache-entry.json').write_text(canonical(entry) + '\n')
        try:
            staging.rename(final_dir)
        except OSError:
            shutil.rmtree(staging, ignore_errors=True)
    except Exception:
        shutil.rmtree(staging, ignore_errors=True)
        raise


def parse_cargo_test_executables(stdout_text, default_cwd):
    executables = []
    seen = set()
    for line in stdout_text.splitlines():
        line = line.strip()
        if not line.startswith('{'):
            continue
        try:
            message = json.loads(line)
        except json.JSONDecodeError:
            continue
        if message.get('reason') != 'compiler-artifact':
            continue
        executable = message.get('executable')
        if executable and message.get('profile', {}).get('test'):
            path = Path(executable).resolve()
            if path.is_file() and str(path) not in seen:
                seen.add(str(path))
                manifest_path = message.get('manifest_path')
                manifest_dir = Path(manifest_path).resolve().parent if manifest_path else default_cwd
                executables.append((path, manifest_dir))
    return executables


def run_targeted_capture(args, repo, out, changed_spans):
    if args.target_dir is None:
        raise ValueError('--target-dir is required for targeted capture')
    if args.input:
        root = out / 'workspace'
        root.mkdir()
        inputs = snapshot_inputs(repo, root, args.input)
        evidence_root = root / 'evidence'
    else:
        root = repo
        inputs = {}
        evidence_root = out / 'evidence'
    evidence_root.mkdir(parents=True, exist_ok=True)
    manifest_file = _validate_manifest_path(root, args.manifest)
    target_triple = args.target or host_target(root)
    target_cfg = compiler_configuration(target_triple, root)
    sources = inventory({'workspace_root': str(root),
                         'parameters': {'source_roots': args.source_root}})
    treesitter_inventories(root, list(sources), inventory_binary(), target_cfg)
    crates, pkg_manifests, lib_packages_found, closure_manifests = resolve_target_crates(
        root, args.manifest, args.package, args.lib_package, args.source_root
    )
    if args.input:
        config = {p: h for p, h in inputs.items() if p.endswith(('Cargo.toml', 'Cargo.lock')) or p.startswith('.cargo/')}
        cache_inputs = inputs
    else:
        config = collect_pipeline_files(root, args.manifest, pkg_manifests)
        cache_inputs = collect_cache_inputs(root, args.manifest, closure_manifests)
    tools = {}
    for name in ('llvm-cov', 'llvm-profdata'):
        p = locate_llvm_tool(name, root)
        tools[name] = {
            'path': str(p),
            'sha256': sha(p.read_bytes()),
            'version': subprocess.check_output([str(p), '--version'], text=True).strip(),
        }
    tools['rustc'] = rustc_version(root)
    raw = out / 'raw'
    raw.mkdir()
    fingerprint = compute_targeted_fingerprint(
        sources, inputs, config, cache_inputs, args.package, args.lib_package,
        args.test, args.manifest, target_cfg, tools
    )
    cache_hit = False
    coverage_root = str(root)
    if args.cache_dir is not None:
        if args.cache_dir.is_symlink():
            raise ValueError('cache directory must not be a symlink')
        cache_dir = args.cache_dir.resolve()
        entry_dir = cache_dir / fingerprint
        if entry_dir.exists() or entry_dir.is_symlink():
            retained, groups, coverage_root = load_verified_cache(
                entry_dir, fingerprint, sources, inputs, config, cache_inputs, tools, raw
            )
            cache_hit = True
    if not cache_hit:
        env = dict(os.environ, CARGO_TARGET_DIR=str(args.target_dir.resolve()))
        direct_single = (
            len(args.package) == 1
            and args.package[0] in lib_packages_found
            and not args.lib_package
            and not args.test
        )
        if direct_single:
            command = [
                'cargo', 'rustc', '--manifest-path', str(manifest_file),
                '--locked', '-p', args.package[0], '--lib', '--profile', 'test',
                '--message-format=json',
            ]
            if args.target:
                command += ['--target', args.target]
            command += ['--', '-C', 'instrument-coverage']
        else:
            wrapper = out / 'rustc-wrapper.py'
            wrapper.write_text(WRAPPER_SCRIPT)
            wrapper.chmod(0o700)
            env['RUSTC_WORKSPACE_WRAPPER'] = str(wrapper)
            env['GP_INSTRUMENT_CRATES'] = ','.join(crates)
            command = [
                'cargo', 'test', '--no-run', '--manifest-path', str(manifest_file),
                '--locked', '--message-format=json',
            ]
            for pkg in args.package:
                command += ['-p', pkg]
            for test in args.test:
                command += ['--test', test]
            if args.target:
                command += ['--target', args.target]
        build = subprocess.run(command, env=env, cwd=root, capture_output=True, text=True)
        (out / 'capture.stdout').write_text(build.stdout)
        (out / 'capture.stderr').write_text(build.stderr)
        if build.returncode != 0:
            raise ValueError(f'targeted cargo build failed ({build.returncode}):\n{build.stderr[-2000:]}')
        test_targets = parse_cargo_test_executables(build.stdout, root)
        if not test_targets:
            raise ValueError('targeted capture produced no test executables')
        profraw_dir = out / 'profraw'
        profraw_dir.mkdir()
        objects = []
        for i, (exe, manifest_dir) in enumerate(test_targets):
            objects.append(exe)
            run_env = dict(
                env,
                LLVM_PROFILE_FILE=str(profraw_dir / 'targeted-%p-%m.profraw'),
                CARGO_MANIFEST_DIR=str(manifest_dir),
            )
            test_run = subprocess.run([str(exe)], env=run_env, cwd=manifest_dir,
                                      capture_output=True, text=True)
            (out / f'test-{i}.stdout').write_text(test_run.stdout)
            (out / f'test-{i}.stderr').write_text(test_run.stderr)
            if test_run.returncode != 0:
                raise ValueError(f'targeted test binary failed ({exe.name}, rc={test_run.returncode}):\n{test_run.stdout[-1000:]}\n{test_run.stderr[-1000:]}')
        profiles = sorted(profraw_dir.rglob('*.profraw'))
        if not profiles:
            raise ValueError('targeted capture produced no .profraw profile files')
        retained = {}
        groups = {}
        for kind, paths in [('objects', objects), ('profiles', profiles)]:
            groups[kind] = []
            for i, p in enumerate(paths):
                name = f'{kind}-{i}-{p.name}'
                shutil.copy2(p, raw / name)
                retained[name] = sha((raw / name).read_bytes())
                groups[kind].append(name)
        if args.cache_dir is not None:
            store_cache_entry(args.cache_dir.resolve(), fingerprint, sources, inputs, config,
                              cache_inputs, tools, retained, groups, raw, coverage_root)
    revision = git_revision(repo, sources)
    request = {
        'schema': 'harness-collector-request/v1',
        'project': args.project,
        'component': args.component,
        'collector': COLLECTOR,
        'context': {'commit': revision, 'base_commit': revision,
                    'run': 'rust-treesitter-' + uuid.uuid4().hex, 'target': target_triple},
        'requested_capabilities': sorted(TREESITTER_TYPES),
        'workspace_root': str(root),
        'output_root': str(evidence_root),
        'parameters': {'source_roots': args.source_root, 'boundary': 'production',
                       'artifact_subdir': args.artifact_subdir},
    }
    request['parameters']['receipt'] = {
        'schema': TREESITTER_RECEIPT_SCHEMA,
        'context': request['context'],
        'coverage_root': coverage_root,
        'sources': sources,
        'inputs': inputs,
        'changed_spans': changed_spans,
        'pipeline': {
            'files': config,
            'tools': tools,
            'packages': sorted(set(args.package)),
            'lib_packages': sorted(set(args.lib_package)),
            'instrumented_crates': crates,
            'tests': args.test,
            'manifest': args.manifest,
            'capture': 'targeted-instrument-coverage/v1',
            'target_cfg': target_cfg,
            'cache_fingerprint': fingerprint,
        },
        'raw_root': str(raw),
        'raw': retained,
        **groups,
    }
    request['parameters']['subjects'] = discover(request)
    bundle = {'request': request, 'series': series(request)}
    (out / 'bundle.json').write_text(canonical(bundle) + '\n')
    print(canonical({
        'bundle': str(out / 'bundle.json'),
        'subjects': len(request['parameters']['subjects']),
        'series': bundle['series']['id'],
        'cache_hit': cache_hit,
        'cache_fingerprint': fingerprint,
    }))


def run_complexity_only_capture(args, repo, out, changed_spans):
    root = out / 'workspace'
    root.mkdir()
    if args.input:
        inputs = snapshot_inputs(repo, root, args.input)
    else:
        inputs = snapshot_source_roots(repo, root, args.source_root)
    target_triple = args.target or host_target(repo)
    target_cfg = compiler_configuration(target_triple, repo)
    sources = inventory({'workspace_root': str(root),
                         'parameters': {'source_roots': args.source_root}})
    treesitter_inventories(root, list(sources), inventory_binary(), target_cfg)
    config = {p: h for p, h in inputs.items() if p.endswith(('Cargo.toml', 'Cargo.lock')) or p.startswith('.cargo/')}
    revision = git_revision(repo, sources)
    evidence_root = root / 'evidence'
    evidence_root.mkdir()
    request = {
        'schema': 'harness-collector-request/v1',
        'project': args.project,
        'component': args.component,
        'collector': COLLECTOR,
        'context': {'commit': revision, 'base_commit': revision,
                    'run': 'rust-treesitter-cc-' + uuid.uuid4().hex, 'target': target_triple},
        'requested_capabilities': ['complexity.cyclomatic'],
        'workspace_root': str(root),
        'output_root': str(evidence_root),
        'parameters': {'source_roots': args.source_root, 'boundary': 'production',
                       'artifact_subdir': args.artifact_subdir},
    }
    request['parameters']['receipt'] = {
        'schema': TREESITTER_RECEIPT_SCHEMA,
        'context': request['context'],
        'sources': sources,
        'inputs': inputs,
        'changed_spans': changed_spans,
        'pipeline': {
            'files': config,
            'tools': {},
            'manifest': args.manifest,
            'capture': 'complexity-only/v1',
            'target_cfg': target_cfg,
        },
    }
    request['parameters']['subjects'] = discover(request)
    bundle = {'request': request, 'series': series(request)}
    (out / 'bundle.json').write_text(canonical(bundle) + '\n')
    print(canonical({
        'bundle': str(out / 'bundle.json'),
        'subjects': len(request['parameters']['subjects']),
        'series': bundle['series']['id'],
        'mode': 'complexity-only',
    }))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--repository', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--target-dir', type=Path)
    parser.add_argument('--manifest', default='Cargo.toml')
    parser.add_argument('--source-root', action='append', required=True)
    parser.add_argument('--input', action='append', default=[], help='file/directory to snapshot, including all build/test/migration inputs')
    parser.add_argument('--test', action='append', default=[])
    parser.add_argument('--package', action='append', default=[], help='Cargo package(s) for targeted coverage mode')
    parser.add_argument('--lib-package', action='append', default=[], help='Additional workspace library package(s) to instrument in targeted mode')
    parser.add_argument('--mode', choices=['llvm-cov', 'targeted', 'complexity-only'], default='llvm-cov')
    parser.add_argument('--changed-spans', help='JSON file path or JSON object mapping relative .rs paths to [[start_line, end_line], ...]')
    parser.add_argument('--cache-dir', type=Path, help='Deterministic fingerprint cache directory for targeted mode')
    parser.add_argument('--target')
    parser.add_argument('--project', default='codexsymphony')
    parser.add_argument('--component', default='backend')
    parser.add_argument('--artifact-subdir', default='backend-source')
    args = parser.parse_args()
    if not args.project or not args.component:
        raise ValueError('project and component must be nonempty')
    if len(relative_path(args.artifact_subdir).parts) != 1:
        raise ValueError('artifact subdirectory must be one component')
    repo = args.repository.resolve(strict=True)
    changed_spans = load_changed_spans(args.changed_spans)
    out = args.output.absolute()
    if args.mode == 'complexity-only':
        out.mkdir(mode=0o700)
        run_complexity_only_capture(args, repo, out, changed_spans)
        return
    if args.mode == 'targeted':
        out.mkdir(mode=0o700)
        run_targeted_capture(args, repo, out, changed_spans)
        return
    if args.target_dir is None:
        raise ValueError('--target-dir is required for llvm-cov capture')
    if not args.input:
        raise ValueError('--input is required for llvm-cov capture')
    validate_environment(repo)
    out.mkdir(mode=0o700)
    root = out / 'workspace'
    root.mkdir()
    inputs = snapshot_inputs(repo, root, args.input)
    (root / '.local-capture-snapshot').write_text('backend-source-only rehearsal\n')
    validate_configuration(repo, root)
    validate_effective_cfg_sources(repo, root)
    target_triple = args.target or host_target(root)
    target_cfg = compiler_configuration(target_triple, root)
    validate_toolchain(repo, root)
    # Inspect the same immutable input snapshot that will be compiled. Cheap
    # syntax/Serde failures must be reported together before cargo is started.
    sources = inventory({'workspace_root': str(root),
                         'parameters': {'source_roots': args.source_root}})
    source_inventories(root, list(sources), inventory_binary(), target_cfg)
    env = dict(os.environ, CARGO_TARGET_DIR=str(args.target_dir.absolute()))
    command = ['cargo', 'llvm-cov', '--manifest-path', str(root / args.manifest), '--locked', '--json', '--output-path', str(out / 'cargo-coverage.json'), '--target', target_triple, '--verbose']
    for test in args.test:
        command += ['--test', test]
    with (out / 'capture.stdout').open('wb') as stdout, (out / 'capture.stderr').open('wb') as stderr:
        subprocess.run(command, env=env, cwd=root, stdout=stdout, stderr=stderr, check=True)
    exports = [shlex.split(line.strip()[len('Running `'):-1]) for line in (out / 'capture.stderr').read_text().splitlines()
               if line.strip().startswith('Running `') and '/llvm-cov export ' in line]
    if len(exports) != 1:
        raise ValueError('expected one native LLVM export invocation')
    export = exports[0]
    objects = [Path(export[i+1]) for i, arg in enumerate(export) if arg == '-object']
    profdata = Path(next(arg.split('=', 1)[1] for arg in export if arg.startswith('-instr-profile=')))
    profiles = sorted(profdata.parent.rglob('*.profraw'))
    raw = out / 'raw'
    raw.mkdir()
    retained = {}
    groups = {}
    for kind, paths in [('objects', objects), ('profiles', profiles)]:
        groups[kind] = []
        for i, p in enumerate(paths):
            name = f'{kind}-{i}-{p.name}'
            shutil.copyfile(p, raw / name)
            retained[name] = sha((raw / name).read_bytes())
            groups[kind].append(name)
    tools = {}
    for name in ('llvm-cov', 'llvm-profdata'):
        p = Path(export[0]).with_name(name)
        tools[name] = {'path': str(p), 'sha256': sha(p.read_bytes()), 'version': subprocess.check_output([p, '--version'], text=True).strip()}
    tools['rustc'] = rustc_version(root)
    tools['cargo-llvm-cov'] = subprocess.check_output(['cargo', 'llvm-cov', '--version'], cwd=root, text=True).strip()
    config = {p: h for p, h in inputs.items() if p.endswith(('Cargo.toml', 'Cargo.lock')) or p.startswith('.cargo/')}
    revision = subprocess.check_output(['git', '-C', repo, 'rev-parse', 'HEAD'], text=True).strip()
    request = {'schema': 'harness-collector-request/v1', 'project': args.project, 'component': args.component,
               'collector': COLLECTOR, 'context': {'commit': revision, 'base_commit': revision, 'run': 'rust-source-' + uuid.uuid4().hex, 'target': target_triple},
               'requested_capabilities': sorted(TYPES), 'workspace_root': str(root), 'output_root': str(root / 'evidence'),
               'parameters': {'source_roots': args.source_root, 'boundary': 'production', 'artifact_subdir': args.artifact_subdir}}
    (root / 'evidence').mkdir()
    request['parameters']['receipt'] = {'schema': 'rust-source-capture/v1', 'context': request['context'], 'coverage_root': str(root),
                                         'sources': inventory(request), 'inputs': inputs,
                                         'pipeline': {'files': config, 'tools': tools, 'tests': args.test, 'manifest': args.manifest, 'capture': 'cargo-llvm-cov-locked/v1', 'target_cfg': target_cfg},
                                         'raw_root': str(raw), 'raw': retained, **groups}
    request['parameters']['subjects'] = discover(request)
    bundle = {'request': request, 'series': series(request)}
    (out / 'bundle.json').write_text(canonical(bundle) + '\n')
    print(canonical({'bundle': str(out / 'bundle.json'), 'subjects': len(request['parameters']['subjects']), 'series': bundle['series']['id']}))

if __name__ == '__main__':
    try:
        main()
    except (ValueError, KeyError, OSError, subprocess.CalledProcessError) as error:
        print(str(error), file=sys.stderr)
        raise SystemExit(1)
