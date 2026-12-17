#!/usr/bin/env python3
"""Stage the pinned experimental PipeWire client-node module without installing it."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import subprocess

RECIPE = Path(__file__).resolve().parent
HELPER = RECIPE.parent / 'build.py'
spec = importlib.util.spec_from_file_location('portal_prepare', HELPER)
shared = importlib.util.module_from_spec(spec)
spec.loader.exec_module(shared)


def build(source, output, receipt, sanitize):
    build_dir = output / 'build'
    setup = ['meson', 'setup', str(build_dir), str(source), '--buildtype=debug',
             '-Dauto_features=disabled', '-Ddbus=disabled', '-Dflatpak=disabled',
             '-Dexamples=disabled', '-Dtests=disabled', '-Dpipewire-jack=disabled',
             '-Dpipewire-v4l2=disabled', '-Dspa-plugins=enabled',
             '-Dsession-managers=[]', '-Dwrap_mode=nodownload']
    if sanitize:
        setup += ['-Db_sanitize=address,undefined', '-Db_lundef=false']
    commands = [setup, ['ninja', '-C', str(build_dir), '-j2',
                       'src/modules/libpipewire-module-client-node.so']]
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
        expected = json.loads((output / 'source-manifest.json').read_text())['after']
        if shared.tree_pins(source) != expected:
            raise ValueError('source changed during build')
        module = build_dir / 'src/modules/libpipewire-module-client-node.so'
        result.update(built=True, module_sha256=shared.digest(module))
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
    source, receipt = shared.prepare(args.archive.resolve(), output, RECIPE)
    receipt['shared_prepare_sha256'] = shared.digest(HELPER)
    (output / 'prepare-result.json').write_text(json.dumps(receipt, indent=2) + '\n')
    print(json.dumps(receipt if args.prepare_only else build(source, output, receipt, args.sanitize)))


if __name__ == '__main__':
    main()
