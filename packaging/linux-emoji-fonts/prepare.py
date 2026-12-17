"""Prepare pinned Noto Color Emoji assets for an application-private bundle."""
import argparse
import hashlib
import json
from pathlib import Path

FONT_SHA256 = '15671215ab769fdc7162a045d56fd7d7e477c51b04e6b3c761d914d8fdd6cc44'
LICENSE_SHA256 = '6a73f9541c2de74158c0e7cf6b0a58ef774f5a780bf191f2d7ec9cc53efe2bf2'
CONFIG = '''<?xml version="1.0"?>
<!DOCTYPE fontconfig SYSTEM "urn:fontconfig:fonts.dtd">
<fontconfig>
  <include ignore_missing="no">/etc/fonts/fonts.conf</include>
  <dir prefix="relative">fonts</dir>
  <cachedir prefix="xdg">wobbegong-fontconfig</cachedir>
  <alias><family>emoji</family><prefer><family>Noto Color Emoji</family></prefer></alias>
</fontconfig>
'''


def prepare(source: Path, output: Path) -> dict:
    payloads = {}
    for name, expected in [('NotoColorEmoji.ttf', FONT_SHA256), ('LICENSE', LICENSE_SHA256)]:
        path = source / name
        if path.is_symlink() or not path.is_file():
            raise ValueError('source must contain regular font and license files')
        data = path.read_bytes()
        if hashlib.sha256(data).hexdigest() != expected:
            raise ValueError('source digest mismatch: ' + name)
        payloads[name] = data
    if output.exists() or output.is_symlink():
        raise ValueError('output must be new')
    output.mkdir(parents=True)
    files = {'fontconfig/fonts/NotoColorEmoji.ttf': payloads['NotoColorEmoji.ttf'],
             'licenses/NotoColorEmoji.LICENSE': payloads['LICENSE'],
             'fontconfig/fonts.conf': CONFIG.encode()}
    for name, data in files.items():
        path = output / name
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open('xb') as stream:
            stream.write(data)
    result = {'schema': 1, 'upstream_revision': '99701e07d3d1fe1bdbcdb14964547f0fd592966f',
              'source': 'https://github.com/googlefonts/noto-emoji/tree/99701e07d3d1fe1bdbcdb14964547f0fd592966f/2D/fonts',
              'files': {name: hashlib.sha256(data).hexdigest() for name, data in files.items()},
              'activation': 'Set FONTCONFIG_FILE to the absolute bundle fontconfig/fonts.conf path in the application launcher.',
              'scope': 'Font assets only. Requires application rendering, fallback and relocation checks.'}
    with (output / 'font-manifest.json').open('x') as stream:
        json.dump(result, stream, indent=2)
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    print(json.dumps(prepare(args.source, args.output)))
