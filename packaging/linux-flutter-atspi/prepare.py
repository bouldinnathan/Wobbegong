#!/usr/bin/env python3
"""Prepare exact private-library sources offline; never installs or downloads."""
import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import subprocess
import tarfile


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def safe_name(name):
    parts = PurePosixPath(name).parts
    if not parts or name.startswith('/') or '..' in parts or '\\' in name:
        raise ValueError('unsafe source path')
    return PurePosixPath(*parts).as_posix()


def inventory(root):
    result = {}
    for path in root.rglob('*'):
        if path.is_symlink():
            raise ValueError('source symlink refused')
        if path.is_file():
            result[path.relative_to(root).as_posix()] = digest(path)
        elif not path.is_dir():
            raise ValueError('special source file refused')
    return result


def prepare(package, archive_dir, output, recipe=None):
    recipe = recipe or Path(__file__).resolve().parent
    if package not in ('at-spi2-core',):
        raise ValueError('unknown package')
    manifest_path = recipe / (package + '.json')
    manifest = json.loads(manifest_path.read_text())
    if manifest['schema'] != 1 or manifest['package'] != package:
        raise ValueError('invalid manifest')
    before = manifest['before']
    after = manifest['after']
    if any(safe_name(n) != n for n in set(before) | set(after)):
        raise ValueError('noncanonical manifest path')
    if set(manifest['modes']) != set(before):
        raise ValueError('incomplete mode manifest')
    patch_name = manifest['patch']['filename']
    if patch_name != package + '.patch':
        raise ValueError('unexpected patch name')
    patch = recipe / patch_name
    if digest(patch) != manifest['patch']['sha256']:
        raise ValueError('patch digest mismatch')
    for entry in manifest['archives']:
        if Path(entry['filename']).name != entry['filename']:
            raise ValueError('invalid archive filename')
        if digest(archive_dir / entry['filename']) != entry['sha256']:
            raise ValueError('archive digest mismatch')
    if output.exists() or output.is_symlink():
        raise ValueError('output must not exist')
    output.mkdir(parents=True, exist_ok=False)
    source = output / 'source'
    source.mkdir()
    seen = set()
    for entry in manifest['archives']:
        with tarfile.open(archive_dir / entry['filename']) as bundle:
            for member in bundle:
                canonical = safe_name(member.name)
                parts = PurePosixPath(canonical).parts
                prefix = entry['prefix']
                if prefix:
                    if parts[0] != prefix:
                        raise ValueError('archive prefix mismatch')
                    parts = parts[1:]
                if member.isdir():
                    continue
                if not member.isfile() or not parts:
                    raise ValueError('special archive member refused')
                name = PurePosixPath(*parts).as_posix()
                if name not in before or name in seen:
                    raise ValueError('unexpected or duplicate archive member')
                data = bundle.extractfile(member).read()
                if hashlib.sha256(data).hexdigest() != before[name]:
                    raise ValueError('archive member digest mismatch')
                mode = manifest['modes'][name]
                if mode & ~0o777 or member.mode != mode:
                    raise ValueError('archive mode mismatch')
                dest = source / name
                dest.parent.mkdir(parents=True, exist_ok=True)
                with dest.open('xb') as stream:
                    stream.write(data)
                dest.chmod(mode)
                seen.add(name)
    if seen != set(before) or inventory(source) != before:
        raise ValueError('incomplete pristine tree')
    with (output / 'patch.log').open('xb') as log:
        subprocess.run(['patch', '--batch', '--fuzz=0', '-p1', '-i', str(patch.resolve())],
                       cwd=source, stdout=log, stderr=subprocess.STDOUT,
                       check=True, timeout=30)
    if inventory(source) != after:
        raise ValueError('candidate source mismatch')
    receipt = {'prepared': True, 'package': package, 'source_files': len(after),
               'manifest_sha256': digest(manifest_path), 'patch_sha256': digest(patch),
               'recipe_sha256': digest(Path(__file__).resolve()),
               'archives': manifest['archives'], 'production_accepted': False,
               'scope': manifest['scope']}
    (output / 'prepare-result.json').write_text(json.dumps(receipt, indent=2) + '\n')
    return receipt


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('package', choices=['at-spi2-core'])
    parser.add_argument('--archive-dir', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(prepare(args.package, args.archive_dir, args.output)))
