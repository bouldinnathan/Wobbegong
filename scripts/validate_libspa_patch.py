#!/usr/bin/env python3
"""Verify the staged libspa source and read-only buffer patch offline."""
from __future__ import annotations

import hashlib
import json
import os
import tomllib
from pathlib import Path

if __package__:
    from . import security_review_packet as packet
else:
    import security_review_packet as packet

ROOT = Path(__file__).resolve().parents[1]
VENDOR = 'third_party/libspa-0.10.1'
PROVENANCE = VENDOR + '.provenance.json'
PATCH = VENDOR + '.readonly.patch'
PROVENANCE_SHA256 = '44b19eb9b55f756de4586bdeb5c45b7350e503748a4b7c6abcd051f695777523'
ARCHIVE_SHA256 = '882f7427e7989dcc9d388b7f05c4630390a1d7696f9ffa469cd4a7a48f0b4c40'


def require(condition: bool) -> None:
    if not condition:
        raise ValueError('local libspa patch rejected')


def validate(root: Path = ROOT) -> dict[str, object]:
    fd = packet._open_directory(root.absolute())
    try:
        manifest = packet._read_file(fd, PROVENANCE)
        require(hashlib.sha256(manifest).hexdigest() == PROVENANCE_SHA256)
        provenance = json.loads(manifest)
        require(provenance['schema'] == 'wobbegong-libspa-local-patch-v1'
                and provenance['archive_sha256'] == ARCHIVE_SHA256
                and provenance['package'] == 'libspa'
                and provenance['version'] == '0.10.1'
                and set(provenance['patched_files']) == {'src/buffer/mod.rs'})
        require(hashlib.sha256(packet._read_file(fd, PATCH)).hexdigest()
                == provenance['patch_sha256'])
        expected = dict(provenance['upstream_files'])
        require(len(expected) == 36 and 'LICENSE' in expected)
        expected.update(provenance['patched_files'])
        for name, digest in expected.items():
            require(hashlib.sha256(packet._read_file(fd, f'{VENDOR}/{name}')).hexdigest()
                    == digest)
        observed = set()
        for current, dirs, files in os.walk(root / VENDOR, followlinks=False):
            require(not any((Path(current) / name).is_symlink() for name in dirs + files))
            for name in files:
                observed.add((Path(current) / name).relative_to(root / VENDOR).as_posix())
        require(observed == set(expected))
        return {'package': 'libspa', 'version': '0.10.1', 'files': len(expected),
                'patched_files': ['src/buffer/mod.rs'],
                'provenance_sha256': PROVENANCE_SHA256,
                'scope': 'source identity only; no workspace, GUI or release acceptance'}
    finally:
        os.close(fd)


def validate_workspace(root: Path = ROOT) -> dict[str, object]:
    result = validate(root)
    fd = packet._open_directory(root.absolute())
    try:
        workspace = tomllib.loads(packet._read_file(fd, 'Cargo.toml').decode())
        require(workspace.get('patch') == {'crates-io': {
            'vodozemac': {'path': 'third_party/vodozemac-0.10.0'},
            'libspa': {'path': VENDOR},
            # Checked by validate_vendored_patch_records.py.
            'openmls_rust_crypto': {'path': 'third_party/openmls_rust_crypto-0.6.0'},
            'openmls_basic_credential': {'path': 'third_party/openmls_basic_credential-0.6.0'},
            'libcrux-platform': {'path': 'third_party/libcrux-platform-0.0.4'},
        }})
        require(VENDOR in workspace['workspace']['exclude']
                and VENDOR not in workspace['workspace']['members'])
        packages = tomllib.loads(packet._read_file(fd, 'Cargo.lock').decode())['package']
        selected = [p for p in packages if p['name'] == 'libspa']
        require(len(selected) == 1 and selected[0]['version'] == '0.10.1'
                and 'source' not in selected[0] and 'checksum' not in selected[0])
        result['workspace_path_selected'] = True
        result['scope'] = 'source and workspace identity; no GTK or release acceptance'
        return result
    finally:
        os.close(fd)


if __name__ == '__main__':
    print(json.dumps(validate_workspace(), sort_keys=True))
