#!/usr/bin/env python3
"""Assemble a fresh experimental Flutter bundle; never installs system files."""
import argparse
import json
import os
from pathlib import Path
import shutil

from prepare import digest, inventory

LIBRARIES = {
    'build/atk-adaptor/libatk-bridge-2.0.so.0.0.0': 'libatk-bridge-2.0.so.0',
    'build/atk/libatk-1.0.so.0.26210.1': 'libatk-1.0.so.0',
    'build/atspi/libatspi.so.0.0.1': 'libatspi.so.0',
}
FONT_FILES = {
    'fontconfig/fonts/NotoColorEmoji.ttf': '15671215ab769fdc7162a045d56fd7d7e477c51b04e6b3c761d914d8fdd6cc44',
    'licenses/NotoColorEmoji.LICENSE': '6a73f9541c2de74158c0e7cf6b0a58ef774f5a780bf191f2d7ec9cc53efe2bf2',
    'fontconfig/fonts.conf': '476652ada45a7ac8f09a7004b5682e761c530bd6e6e00416ab0c402a5a7ff5a8',
}
LAUNCHER = '''#!/bin/sh
set -eu
bundle=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
for name in libatk-bridge-2.0.so.0 libatk-1.0.so.0 libatspi.so.0; do
    if [ ! -r "$bundle/lib/$name" ]; then
        echo "Required application accessibility library is missing" >&2
        exit 78
    fi
done
for name in fontconfig/fonts.conf fontconfig/fonts/NotoColorEmoji.ttf licenses/NotoColorEmoji.LICENSE; do
    if [ ! -r "$bundle/$name" ]; then
        echo "Required application font asset is missing" >&2
        exit 78
    fi
done
FONTCONFIG_FILE="$bundle/fontconfig/fonts.conf" LD_LIBRARY_PATH="$bundle/lib" exec "$bundle/wobbegong_flutter_candidate" "$@"
'''


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def bundle(candidate, candidate_manifest, prepared, archive, output, recipe=None, font_assets=None):
    recipe = recipe or Path(__file__).resolve().parent
    manifest_path = recipe / 'at-spi2-core.json'
    manifest = json.loads(manifest_path.read_text())
    preparation = json.loads((prepared / 'prepare-result.json').read_text())
    build = json.loads((prepared / 'build-result.json').read_text())
    candidate_pins = json.loads(candidate_manifest.read_text())['bundle_pins']
    require(preparation['prepared'] and build['passed'] and build['source_pins_valid'],
            'dependency build not verified')
    require(preparation['manifest_sha256'] == build['manifest_sha256'] == digest(manifest_path),
            'dependency manifest changed')
    require(preparation['recipe_sha256'] == digest(recipe / 'prepare.py') and
            preparation['patch_sha256'] == digest(recipe / 'at-spi2-core.patch') and
            build['builder_sha256'] == digest(recipe / 'build.py'), 'dependency recipe changed')
    require(inventory(prepared / 'source') == manifest['after'], 'dependency source changed')
    require(digest(recipe / 'licenses/COPYING.at-spi2-core') == manifest['after']['COPYING'],
            'upstream notice changed')
    require(digest(archive) == manifest['archives'][0]['sha256'], 'upstream archive changed')
    require(inventory(candidate) == candidate_pins, 'candidate bundle changed')
    require('wobbegong_flutter_candidate' in candidate_pins, 'candidate executable missing')
    require(os.access(candidate / 'wobbegong_flutter_candidate', os.X_OK),
            'candidate is not executable')
    require(set(build['artifacts']) == set(LIBRARIES), 'unexpected dependency artifact set')
    for name in LIBRARIES:
        require(not (prepared / name).is_symlink() and
                digest(prepared / name) == build['artifacts'][name]['sha256'],
                'dependency artifact changed')
    require(not output.exists() and not output.is_symlink(), 'output must not exist')
    require(font_assets is not None, 'verified font assets are required')
    font_manifest_path = font_assets / 'font-manifest.json'
    font_manifest = json.loads(font_manifest_path.read_text())
    require(font_manifest['upstream_revision'] == '99701e07d3d1fe1bdbcdb14964547f0fd592966f' and
            font_manifest['files'] == FONT_FILES, 'font manifest changed')
    font_inventory = {**FONT_FILES, 'font-manifest.json': digest(font_manifest_path)}
    require(inventory(font_assets) == font_inventory, 'font assets changed')
    reserved = {'run-wobbegong-flutter', 'bundle-receipt.json'}
    require(not any(n in reserved or n.startswith(('share/at-spi2-core/', 'share/noto-emoji/', 'fontconfig/')) or
                    n == 'licenses/NotoColorEmoji.LICENSE' or
                    n in {'lib/' + x for x in LIBRARIES.values()} for n in candidate_pins),
            'candidate collides with package files')
    # Copy rather than hardlink: replacing a packaged library must leave the
    # admitted build and earlier campaigns untouched.
    shutil.copytree(candidate, output)
    for name, installed in LIBRARIES.items():
        (output / 'lib').mkdir(exist_ok=True)
        shutil.copy2(prepared / name, output / 'lib' / installed)
    launch = output / 'run-wobbegong-flutter'
    launch.write_text(LAUNCHER)
    launch.chmod(0o755)
    provenance = output / 'share/at-spi2-core'
    provenance.mkdir(parents=True)
    shutil.copytree(prepared / 'source', provenance / 'source')
    (provenance / 'recipe/licenses').mkdir(parents=True)
    for name in ['prepare.py', 'build.py', 'at-spi2-core.json', 'at-spi2-core.patch',
                 'README.md', 'licenses/COPYING.at-spi2-core']:
        shutil.copy2(recipe / name, provenance / 'recipe' / name)
    shutil.copy2(archive, provenance / manifest['archives'][0]['filename'])
    for name in ['prepare-result.json', 'build-result.json']:
        shutil.copy2(prepared / name, provenance / name)
    for name in FONT_FILES:
        destination = output / name
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(font_assets / name, destination)
    font_provenance = output / 'share/noto-emoji'
    font_provenance.mkdir(parents=True)
    shutil.copy2(font_manifest_path, font_provenance / 'font-manifest.json')
    # Detect changed inputs during copying and verify destination contents.
    require(inventory(candidate) == candidate_pins, 'candidate changed during copy')
    require(inventory(provenance / 'source') == manifest['after'], 'copied source mismatch')
    for name, expected in candidate_pins.items():
        require(digest(output / name) == expected, 'copied candidate mismatch')
    for name, installed in LIBRARIES.items():
        require(digest(output / 'lib' / installed) == build['artifacts'][name]['sha256'],
                'copied dependency mismatch')
    require(digest(provenance / manifest['archives'][0]['filename']) ==
            manifest['archives'][0]['sha256'], 'copied archive mismatch')
    require(inventory(font_assets) == font_inventory, 'font assets changed during copy')
    require(all(digest(output / n) == h for n, h in FONT_FILES.items()), 'copied font mismatch')
    require(digest(font_provenance / 'font-manifest.json') == font_inventory['font-manifest.json'],
            'copied font manifest mismatch')
    receipt = dict(packaged=True, production_accepted=False,
                   candidate_manifest_sha256=digest(candidate_manifest),
                   dependency_manifest_sha256=digest(manifest_path),
                   font_manifest_sha256=font_inventory['font-manifest.json'],
                   bundler_sha256=digest(Path(__file__).resolve()),
                   files=inventory(output),
                   scope='Relocatable experimental bundle; exact native runtime acceptance separate')
    (output / 'bundle-receipt.json').write_text(json.dumps(receipt, indent=2) + '\n')
    return receipt


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ['candidate', 'candidate-manifest', 'prepared', 'archive', 'output', 'font-assets']:
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    result = bundle(args.candidate, args.candidate_manifest, args.prepared,
                    args.archive, args.output, font_assets=args.font_assets)
    print(json.dumps(dict(packaged=result['packaged'], files=len(result['files']),
                          production_accepted=False)))
