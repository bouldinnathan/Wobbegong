#!/usr/bin/env python3
"""Optional local Olm exchange with an explicitly trusted, isolated libolm.

Libolm is deprecated: test reference only, never a product dependency. No
installation, downloads, user stores, secret-key arguments or carrier traffic.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

if __package__:
    from .run_path_hpke_interop import (BackendUnavailable, InteropRefused,
                                      _command, _environment, _read_regular, _require)
else:
    from run_path_hpke_interop import (BackendUnavailable, InteropRefused,
                                     _command, _environment, _read_regular, _require)

ROOT = Path(__file__).resolve().parents[1]
HELPER = ROOT / 'testing/crypto_interop/olm_reference.py'
MARKERS = (b'wobbegong-olm-interop-v1:sender:4:3:25:13',
           b'wobbegong-olm-interop-v1:initiator:3:1:1:14')

def run() -> dict[str, object]:
    if sys.platform != 'linux' or not hasattr(os, 'WNOWAIT'):
        raise BackendUnavailable()
    configured = os.environ.get('WOBBEGONG_LIBOLM')
    digest = os.environ.get('WOBBEGONG_LIBOLM_SHA256')
    if configured is None or digest is None:
        raise BackendUnavailable()
    library = Path(configured)
    _require(library.is_absolute() and re.fullmatch('[0-9a-f]{64}', digest) is not None)
    original = _read_regular(library, 2*1024*1024)
    _require(original.startswith(b'\x7fELF\x02\x01') and hashlib.sha256(original).hexdigest() == digest)
    source = _read_regular(HELPER, 64*1024)
    cargo = shutil.which('cargo')
    if cargo is None:
        raise BackendUnavailable()
    cargo = str(Path(cargo).resolve(strict=True))
    python = str(Path(sys.executable).resolve(strict=True))
    env = _environment()
    with tempfile.TemporaryDirectory(prefix='wobbegong-olm-exchange.') as name:
        private = Path(name)
        staged_helper, staged_library = private / 'olm_reference.py', private / 'libolm-fixture.so'
        for path, content in ((staged_helper, source), (staged_library, original)):
            with path.open('xb') as stream:
                stream.write(content)
            path.chmod(0o600)
        env.update({'WOBBEGONG_OLM_REFERENCE_PYTHON': python,
                    'WOBBEGONG_OLM_REFERENCE_HELPER': str(staged_helper),
                    'WOBBEGONG_OLM_REFERENCE_LIBRARY': str(staged_library),
                    'WOBBEGONG_OLM_REFERENCE_SHA256': digest})
        tested = _command([cargo, 'test', '--locked', '--offline', '-p', 'wobbegong-secure-endpoint',
            '--features', 'integration-evidence', '--lib', 'integration_evidence::olm_interop::',
            '--', '--include-ignored', '--nocapture', '--test-threads=1'], cwd=ROOT, env=env, timeout=600)
        lines = tested.output.split(b'\n')
        summaries = [line for line in lines if line.startswith(b'test result:')]
        _require(tested.returncode == 0 and all(lines.count(marker) == 1
                 and tested.output.count(marker) == 1 for marker in MARKERS)
                 and len(summaries) == 1 and re.fullmatch(rb'test result: ok\. 3 passed; 0 failed; '
                 rb'0 ignored; 0 measured; [0-9]+ filtered out; finished in [0-9]+\.[0-9]+s', summaries[0]) is not None)
        _require(_read_regular(HELPER, 64*1024) == source and _read_regular(library, 2*1024*1024) == original
                 and _read_regular(staged_helper, 64*1024) == source
                 and _read_regular(staged_library, 2*1024*1024) == original)
    return {'status': 'passed', 'libolm_version': '3.2.16', 'library_sha256': digest,
            'helper_sha256': hashlib.sha256(source).hexdigest(), 'rust_tests': 3,
            'committed_sender_messages': 4, 'fixture_normal_sends': 4,
            'reference_replies': 6, 'rust_native_rejections': 27, 'libolm_native_rejections': 26,
            'production_enabled': False, 'qualified_review': False}

def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    try:
        _require(args in ([], ['--offline']))
        report = run()
    except BackendUnavailable:
        print(json.dumps({'status': 'BackendUnavailable', 'production_enabled': False}, sort_keys=True))
        return 3
    except (InteropRefused, OSError, ValueError, subprocess.SubprocessError):
        print(json.dumps({'status': 'InteropRefused', 'production_enabled': False}, sort_keys=True))
        return 2
    print(json.dumps(report, sort_keys=True))
    return 0

if __name__ == '__main__':
    raise SystemExit(main())
