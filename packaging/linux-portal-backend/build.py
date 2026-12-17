#!/usr/bin/env python3
"""Build a pinned experimental portal backend into a fresh staging directory."""
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import subprocess
import tarfile

RECIPE = Path(__file__).resolve().parent


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def tree_pins(root):
    paths = list(root.rglob('*'))
    if any(p.is_symlink() for p in paths):
        raise ValueError('source symlink refused')
    return {str(p.relative_to(root)): digest(p) for p in paths if p.is_file()}


def prepare(archive, output, recipe=RECIPE):
    manifest = json.loads((recipe / 'source-manifest.json').read_text())
    if manifest['schema'] != 1:
        raise ValueError('unsupported source manifest')
    patch_name = manifest.get('patch_file', 'creator-lifetime.patch')
    if not isinstance(patch_name, str) or not patch_name or Path(patch_name).name != patch_name or patch_name in {'.', '..'}:
        raise ValueError('patch filename refused')
    for path, expected in [
        (archive, manifest['archive']['sha256']),
        (recipe / patch_name, manifest['patch_sha256']),
        (recipe / 'UPSTREAM-LICENSE', manifest['upstream_license_sha256']),
    ]:
        if digest(path) != expected:
            raise ValueError('pinned input digest mismatch')
    if output.exists() or output.is_symlink():
        raise ValueError('output must be a new directory')
    before, after = manifest['before'], manifest['after']
    if set(before) != set(after) or sorted(p for p in before if before[p] != after[p]) != sorted(manifest['changed_paths']):
        raise ValueError('source delta does not match manifest')
    prefix = manifest['archive']['prefix']
    with tarfile.open(archive, 'r:gz') as bundle:
        members = {}
        for member in bundle.getmembers():
            parts = PurePosixPath(member.name).parts
            if not parts or parts[0] != prefix or '..' in parts or member.name.startswith('/'):
                raise ValueError('archive path refused')
            relative = str(PurePosixPath(*parts[1:]))
            if member.isdir():
                continue
            if not member.isfile() or relative in members or relative not in before:
                raise ValueError('unexpected archive entry')
            members[relative] = member
        if set(members) != set(before):
            raise ValueError('incomplete source archive')
        output.mkdir(parents=True, exist_ok=False)
        source = output / 'source'
        for relative, member in members.items():
            target = source / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            with bundle.extractfile(member) as data, target.open('xb') as dest:
                shutil.copyfileobj(data, dest)
    if tree_pins(source) != before:
        raise ValueError('extracted source digest mismatch')
    # No fuzz, offsets, interactive questions, or archive-selected patch paths.
    with (output / 'patch.log').open('xb') as log:
        subprocess.run(['patch', '--batch', '--fuzz=0', '-p1', '-i',
                        str((recipe / patch_name).resolve())],
                       cwd=source, stdout=log, stderr=subprocess.STDOUT, check=True)
    if tree_pins(source) != after:
        raise ValueError('patched source digest mismatch')
    for name in ['source-manifest.json', patch_name, 'UPSTREAM-LICENSE']:
        shutil.copyfile(recipe / name, output / name)
    receipt = {'prepared': True, 'source_files': len(after),
               'archive_sha256': manifest['archive']['sha256'],
               'recipe_files': {name: digest(recipe / name) for name in
                                ['build.py', 'source-manifest.json', patch_name, 'UPSTREAM-LICENSE']},
               'scope': manifest['scope']}
    (output / 'prepare-result.json').write_text(json.dumps(receipt, indent=2) + '\n')
    return source, receipt


def build(source, output, receipt, sanitize):
    build_dir = output / 'build'
    setup = ['meson', 'setup', str(build_dir), str(source), '--buildtype=debugoptimized',
             '-Dman-pages=disabled', '-Dsystemd=disabled', '-Dsd-bus-provider=libsystemd',
             '-Dwerror=true', '-Dwrap_mode=nodownload']
    if sanitize:
        setup += ['-Db_sanitize=address,undefined', '-Db_lundef=false']
    compile_command = ['meson', 'compile', '-C', str(build_dir), '-j', '2']
    result = dict(receipt, built=False, sanitizer='address,undefined' if sanitize else 'none',
                  commands=[setup, compile_command])
    env = os.environ.copy()
    for key in ['CC', 'CXX', 'CFLAGS', 'CXXFLAGS', 'CPPFLAGS', 'LDFLAGS']:
        env.pop(key, None)
    env['LC_ALL'] = 'C'
    try:
        with (output / 'build.log').open('xb') as log:
            for command in result['commands']:
                subprocess.run(command, env=env, stdout=log, stderr=subprocess.STDOUT,
                               check=True, timeout=300)
        if tree_pins(source) != json.loads((output / 'source-manifest.json').read_text())['after']:
            raise ValueError('source changed during build')
        binary = build_dir / 'xdg-desktop-portal-wlr'
        result.update(built=True, binary_sha256=digest(binary))
    finally:
        (output / 'build-result.json').write_text(json.dumps(result, indent=2) + '\n')
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--archive', type=Path, required=True, help='previously downloaded pinned upstream tar.gz')
    parser.add_argument('--output', type=Path, required=True, help='new staging directory; never installed')
    parser.add_argument('--prepare-only', action='store_true')
    parser.add_argument('--sanitize', action='store_true', help='build with AddressSanitizer and UndefinedBehaviorSanitizer')
    args = parser.parse_args()
    output = args.output.absolute()
    source, receipt = prepare(args.archive.resolve(), output)
    result = receipt if args.prepare_only else build(source, output, receipt, args.sanitize)
    print(json.dumps(result))


if __name__ == '__main__':
    main()
