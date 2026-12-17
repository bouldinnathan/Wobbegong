#!/usr/bin/env python3
"""Prepare a pinned Flutter engine source overlay offline; never edits the SDK."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

SOURCE = 'flutter/shell/platform/linux/fl_accessible_text_field.cc'


def digest(data):
    return hashlib.sha256(data).hexdigest()


def regular_file(path, root):
    for entry in [path, *path.parents]:
        if entry.is_symlink():
            raise ValueError('symlink refused')
        if entry == root:
            break
    if not path.is_file():
        raise ValueError('regular source file required')
    return path.read_bytes()


def prepare(source_root, output, recipe=None):
    recipe = recipe or Path(__file__).resolve().parent
    manifest_bytes = (recipe / 'manifest.json').read_bytes()
    manifest = json.loads(manifest_bytes)
    if manifest['schema'] != 1 or manifest['source_path'] != SOURCE:
        raise ValueError('unexpected manifest scope')
    patch = regular_file(recipe / 'offsets.patch', recipe)
    if digest(patch) != manifest['patch_sha256']:
        raise ValueError('patch digest mismatch')
    # Even a changed manifest cannot turn this one-file overlay into a patch
    # against another path. Validate both the number and identity of targets.
    headers = [line for line in patch.decode().splitlines()
               if line.startswith(('--- ', '+++ '))]
    if headers != ['--- a/' + SOURCE, '+++ b/' + SOURCE]:
        raise ValueError('unexpected patch target')
    license_bytes = regular_file(recipe / 'LICENSE.flutter', recipe)
    if digest(license_bytes) != manifest['license_sha256']:
        raise ValueError('license digest mismatch')
    source = regular_file(source_root / SOURCE, source_root)
    if digest(source) != manifest['source_sha256']:
        raise ValueError('source digest mismatch')
    if output.exists() or output.is_symlink():
        raise ValueError('output must be new')
    output.mkdir(parents=True, exist_ok=False)
    tree = output / 'overlay'
    destination = tree / SOURCE
    destination.parent.mkdir(parents=True)
    with destination.open('xb') as stream:
        stream.write(source)
    with (output / 'patch.log').open('xb') as log:
        subprocess.run(['patch', '--batch', '--forward', '--fuzz=0', '-p1'],
                       input=patch, cwd=tree, stdout=log,
                       stderr=subprocess.STDOUT, check=True, timeout=30)
    files = [p.relative_to(tree).as_posix() for p in tree.rglob('*')
             if p.is_file() or p.is_symlink()]
    if files != [SOURCE] or digest(regular_file(destination, tree)) != manifest['output_sha256']:
        raise ValueError('patched overlay mismatch')
    # Recheck the original: preparation must leave the installed SDK intact.
    if regular_file(source_root / SOURCE, source_root) != source:
        raise ValueError('source changed during preparation')
    (output / 'LICENSE.flutter').write_bytes(license_bytes)
    result = dict(prepared=True, source_sha256=digest(source),
                  output_sha256=manifest['output_sha256'],
                  patch_sha256=digest(patch), manifest_sha256=digest(manifest_bytes),
                  production_accepted=False, scope=manifest['scope'])
    (output / 'prepare-result.json').write_text(json.dumps(result, indent=2) + '\n')
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source-root', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    print(json.dumps(prepare(args.source_root, args.output)))
