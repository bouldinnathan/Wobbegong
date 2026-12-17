#!/usr/bin/env python3
"""Build a previously verified private-library source tree without installation."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import time
import sys

from prepare import digest, inventory


def build(package, output):
    if package != 'at-spi2-core':
        raise ValueError('unknown package')
    recipe = Path(__file__).resolve().parent
    output = output.resolve()
    manifest_path = recipe / (package + '.json')
    manifest = json.loads(manifest_path.read_text())
    receipt = json.loads((output / 'prepare-result.json').read_text())
    assert receipt['prepared'] and receipt['package'] == package
    assert receipt['manifest_sha256'] == digest(manifest_path)
    assert receipt['patch_sha256'] == digest(recipe / (package + '.patch'))
    assert receipt['recipe_sha256'] == digest(recipe / 'prepare.py')
    assert inventory(output / 'source') == manifest['after']
    assert not (output / 'build').exists()
    assert not (output / 'build-result.json').exists()
    required = 128 * 1024**2
    assert shutil.disk_usage(output).free >= required
    env = dict(os.environ, LC_ALL='C')
    for key in ['CC', 'CXX', 'CFLAGS', 'CXXFLAGS', 'CPPFLAGS', 'LDFLAGS']:
        env.pop(key, None)
    commands = [
        [sys.executable, '-m', 'mesonbuild.mesonmain', 'setup', 'build', 'source',
         '--wrap-mode=nodownload', '--buildtype=debugoptimized',
         '-Dintrospection=disabled', '-Dgtk2_atk_adaptor=false', '-Ddocs=false',
         '-Duse_systemd=false', '-Ddefault_bus=dbus-daemon'],
        ['ninja', '-C', 'build', '-j4'],
    ]
    cwd = output
    limit = 180
    result = {'passed': False, 'package': package, 'steps': [],
              'manifest_sha256': digest(manifest_path),
              'builder_sha256': digest(Path(__file__).resolve()),
              'scope': 'Fresh offline build only; exact-artifact runtime checks pending',
              'production_accepted': False}
    started = time.monotonic()
    try:
        for index, command in enumerate(commands):
            with (output / f'build-{index}.log').open('xb') as log:
                child = subprocess.Popen(command, cwd=cwd, env=env,
                                         stdin=subprocess.DEVNULL, stdout=log,
                                         stderr=subprocess.STDOUT, start_new_session=True)
                fields = Path(f'/proc/{child.pid}/stat').read_text().rsplit(')', 1)[1].split()
                handle = {'pid': child.pid, 'start_ticks': fields[19], 'step': index}
                (output / 'active-child.json').write_text(json.dumps(handle) + '\n')
                timed_out = False
                try:
                    child.wait(timeout=limit)
                except subprocess.TimeoutExpired:
                    timed_out = True
                    os.killpg(child.pid, signal.SIGKILL)
                    child.wait(timeout=5)
                result['steps'].append(dict(handle, command=command,
                                            exit_code=child.returncode, timed_out=timed_out))
                if child.returncode or timed_out:
                    break
        else:
            paths = [output / name for name in [
                'build/atk-adaptor/libatk-bridge-2.0.so.0.0.0',
                'build/atk/libatk-1.0.so.0.26210.1',
                'build/atspi/libatspi.so.0.0.1']]
            result['artifacts'] = {p.relative_to(output).as_posix():
                                   {'sha256': digest(p), 'bytes': p.stat().st_size} for p in paths}
            result['passed'] = True
    except Exception as error:
        result['failure_class'] = type(error).__name__
    result['source_pins_valid'] = inventory(output / 'source') == manifest['after']
    result['passed'] = result['passed'] and result['source_pins_valid']
    result['elapsed_seconds'] = round(time.monotonic() - started, 3)
    (output / 'build-result.json').write_text(json.dumps(result, indent=2) + '\n')
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('package', choices=['at-spi2-core'])
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.package, args.output)))
