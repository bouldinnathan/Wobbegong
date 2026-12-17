#!/usr/bin/env python3
"""Offline identity and source checks for the exact local plaintext/key cleanup patch."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import sys
import tomllib

if __package__:
    from . import security_review_packet as packet
else:
    import security_review_packet as packet

ROOT = Path(__file__).resolve().parents[1]
VENDOR = 'third_party/vodozemac-0.10.0'
PROVENANCE = 'third_party/vodozemac-0.10.0.provenance.json'
PROVENANCE_SHA256 = 'b14e7c9e9af41ab383aaf6a9bd28f40d2a8b3a8730f1a805f16e5a5c8c43a20e'
ARCHIVE_SHA256 = 'b98bf83c0992966775b8012f194b07b44928996163e5a05b741b43891571ae5b'
PATCHED_FILES = {'src/cipher/mod.rs', 'src/utilities/mod.rs', 'src/olm/session/root_key.rs'}

def _require(condition: bool) -> None:
    if not condition:
        raise ValueError('local vodozemac patch rejected')

def validate(root: Path = ROOT) -> dict[str, object]:
    fd = packet._open_directory(root.absolute())
    try:
        read = lambda path: packet._read_file(fd, path)
        manifest = read(PROVENANCE)
        _require(hashlib.sha256(manifest).hexdigest() == PROVENANCE_SHA256)
        provenance = json.loads(manifest)
        _require(provenance['schema'] == 'wobbegong-vodozemac-local-patch-v1'
                 and provenance['package'] == 'vodozemac' and provenance['version'] == '0.10.0'
                 and provenance['archive_sha256'] == ARCHIVE_SHA256
                 and set(provenance['patched_files']) == PATCHED_FILES)
        expected = dict(provenance['upstream_files'])
        _require(len(expected) == 52)
        expected.update(provenance['patched_files'])
        for path, digest in expected.items():
            _require(hashlib.sha256(read(f'{VENDOR}/{path}')).hexdigest() == digest)
        observed = set()
        for current, dirs, files in os.walk(root / VENDOR, followlinks=False):
            _require(not any((Path(current) / name).is_symlink() for name in dirs + files))
            for name in files:
                observed.add((Path(current) / name).relative_to(root / VENDOR).as_posix())
        _require(observed == set(expected))

        workspace = tomllib.loads(read('Cargo.toml').decode())
        _require(workspace.get('patch') == {'crates-io': {
            'vodozemac': {'path': VENDOR},
            'libspa': {'path': 'third_party/libspa-0.10.1'},
            # Checked by validate_vendored_patch_records.py.
            'openmls_rust_crypto': {'path': 'third_party/openmls_rust_crypto-0.6.0'},
            'openmls_basic_credential': {'path': 'third_party/openmls_basic_credential-0.6.0'},
            'libcrux-platform': {'path': 'third_party/libcrux-platform-0.0.4'},
        }})
        _require({VENDOR, 'testing/pickle_cleanup'} <= set(workspace['workspace']['exclude']))
        _require(not {VENDOR, 'testing/pickle_cleanup'} & set(workspace['workspace']['members']))
        endpoint = tomllib.loads(read('crates/secure-endpoint/Cargo.toml').decode())
        _require(endpoint['dependencies']['vodozemac'] == {'version': '=0.10.0', 'default-features': False})
        locked = tomllib.loads(read('Cargo.lock').decode())['package']
        selected = [p for p in locked if p['name'] == 'vodozemac']
        _require(len(selected) == 1 and selected[0]['version'] == '0.10.0'
                 and 'source' not in selected[0] and 'checksum' not in selected[0])

        fixture = tomllib.loads(read('testing/pickle_cleanup/Cargo.toml').decode())
        _require(fixture['package']['publish'] is False and fixture['workspace'] == {})
        reference = {'package': 'vodozemac', 'version': '=0.10.0', 'default-features': False,
                     'features': ['low-level-api']}
        _require(fixture['dependencies']['reference'] == reference)
        _require(fixture['dependencies']['candidate'] == dict(reference, path='../../' + VENDOR))
        fixture_lock = tomllib.loads(read('testing/pickle_cleanup/Cargo.lock').decode())['package']
        copies = [p for p in fixture_lock if p['name'] == 'vodozemac']
        _require(len(copies) == 2 and all(p['version'] == '0.10.0' for p in copies))
        _require(sum('source' not in p for p in copies) == 1)
        _require(sum(p.get('source') == 'registry+https://github.com/rust-lang/crates.io-index'
                     and p.get('checksum') == ARCHIVE_SHA256 for p in copies) == 1)
        production = {(p['name'], p['version']): p for p in locked}
        for dependency in fixture_lock:
            if dependency['name'] in {'vodozemac', 'wobbegong-pickle-cleanup-probe'}:
                continue
            actual = production[(dependency['name'], dependency['version'])]
            _require((actual.get('source'), actual.get('checksum')) ==
                     (dependency.get('source'), dependency.get('checksum')))
        return {'package': 'vodozemac', 'version': '0.10.0', 'files': len(expected),
                'patched_files': sorted(PATCHED_FILES), 'provenance_sha256': PROVENANCE_SHA256,
                'production_enabled': False}
    finally:
        os.close(fd)

def main() -> int:
    try:
        _require(len(sys.argv) == 1)
        result = validate()
    except (OSError, ValueError, KeyError, TypeError):
        print('Local vodozemac patch integrity refused')
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0

if __name__ == '__main__':
    raise SystemExit(main())
