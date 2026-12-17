#!/usr/bin/env python3
"""Prepare or build the pinned experimental GTK portal backend without installation."""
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
    return {p.relative_to(root).as_posix(): digest(p) for p in paths if p.is_file()}


def prepare(archive, output, recipe=RECIPE):
    manifest = json.loads((recipe / 'source-manifest.json').read_text())
    if manifest['schema'] != 1:
        raise ValueError('unsupported manifest')
    expected_names = {'ubuntu-appchooser.patch', 'lifecycle.patch'}
    if set(manifest['patches']) != expected_names or set(manifest['licenses']) != {'UPSTREAM-LICENSE', 'DEBIAN-COPYRIGHT'}:
        raise ValueError('unexpected recipe inputs')
    if digest(archive) != manifest['archive']['sha256']:
        raise ValueError('archive digest mismatch')
    for name, expected in (manifest['patches'] | manifest['licenses']).items():
        if digest(recipe / name) != expected:
            raise ValueError('recipe input digest mismatch')
    if output.exists() or output.is_symlink():
        raise ValueError('output must be a new directory')
    prefix = manifest['archive']['prefix']
    before = manifest['before']
    with tarfile.open(archive, 'r:*') as bundle:
        members = {}
        for member in bundle.getmembers():
            parts = PurePosixPath(member.name).parts
            if not parts or parts[0] != prefix or '..' in parts or member.name.startswith('/'):
                raise ValueError('archive path refused')
            if member.isdir():
                continue
            relative = str(PurePosixPath(*parts[1:]))
            if not member.isfile() or relative in members or relative not in before:
                raise ValueError('unexpected archive member')
            members[relative] = member
        if set(members) != set(before):
            raise ValueError('incomplete source archive')
        output.mkdir(parents=True, exist_ok=False)
        source = output / 'source'
        for relative, member in members.items():
            dest = source / relative
            dest.parent.mkdir(parents=True, exist_ok=True)
            with bundle.extractfile(member) as data, dest.open('xb') as stream:
                shutil.copyfileobj(data, stream)
            dest.chmod(manifest['source_modes'][relative])
    if tree_pins(source) != before:
        raise ValueError('extracted source mismatch')
    for name, expected in [('ubuntu-appchooser.patch', manifest['after_distro']),
                           ('lifecycle.patch', manifest['after'])]:
        with (output / (name + '.log')).open('xb') as log:
            subprocess.run(['patch', '--batch', '--fuzz=0', '-p1', '-i', str((recipe / name).resolve())],
                           cwd=source, stdout=log, stderr=subprocess.STDOUT, check=True, timeout=30)
        if tree_pins(source) != expected:
            raise ValueError('patched source mismatch')
    names = ['build.py', 'source-manifest.json', *manifest['patches'], *manifest['licenses']]
    for name in names:
        shutil.copyfile(recipe / name, output / name)
    receipt = {'prepared': True, 'source_files': len(manifest['after']),
               'archive_sha256': digest(archive),
               'recipe_files': {name: digest(recipe / name) for name in names},
               'scope': manifest['scope'], 'production_accepted': False}
    (output / 'prepare-result.json').write_text(json.dumps(receipt, indent=2) + '\n')
    return source, receipt


def build(source, output, receipt, sanitize):
    build_dir = output / 'build'
    commands = [['meson', 'setup', str(build_dir), str(source), '--buildtype=debugoptimized',
                 '-Dwallpaper=disabled', '-Dsettings=disabled', '-Dappchooser=disabled',
                 '-Dlockdown=disabled', '-Dwrap_mode=nodownload', '-Dwerror=true'],
                ['meson', 'compile', '-C', str(build_dir), '-j', '2']]
    if sanitize:
        commands[0] += ['-Db_sanitize=address,undefined', '-Db_lundef=false']
    result = dict(receipt, built=False, commands=commands,
                  sanitizer='address,undefined' if sanitize else 'none')
    env = os.environ.copy()
    for key in ['CC', 'CXX', 'CFLAGS', 'CXXFLAGS', 'CPPFLAGS', 'LDFLAGS']:
        env.pop(key, None)
    env['LC_ALL'] = 'C'
    try:
        with (output / 'build.log').open('xb') as log:
            for command in commands:
                subprocess.run(command, env=env, stdout=log, stderr=subprocess.STDOUT,
                               check=True, timeout=300)
        if tree_pins(source) != json.loads((output / 'source-manifest.json').read_text())['after']:
            raise ValueError('source changed during build')
        binary = build_dir / 'src/xdg-desktop-portal-gtk'
        result.update(built=True, binary_sha256=digest(binary))
    finally:
        (output / 'build-result.json').write_text(json.dumps(result, indent=2) + '\n')
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--archive', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--prepare-only', action='store_true')
    parser.add_argument('--sanitize', action='store_true')
    args = parser.parse_args()
    output = args.output.absolute()
    source, receipt = prepare(args.archive.resolve(), output)
    print(json.dumps(receipt if args.prepare_only else build(source, output, receipt, args.sanitize)))


if __name__ == '__main__':
    main()
