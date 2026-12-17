#!/usr/bin/env python3
"""Fixed public recovery signatures/context interoperability, not a product verifier.

Shares the Python structural decoder and OpenSSL backend with identity fixtures.
Does not authenticate arbitrary histories, nested DMs, or placeholder ciphertext.
Actual recovery HPKE encryption/decryption remains a separate campaign.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys

if __package__:
    from . import validate_device_bound_recovery_wire as wire
    from . import verify_secure_identity_crypto as identity
else:
    import validate_device_bound_recovery_wire as wire
    import verify_secure_identity_crypto as identity

VECTOR_PATH = Path(__file__).resolve().parent.parent / 'docs/schemas/secure-v1/vectors/device-bound-recovery-positive-v1.txt'
MAX_SOURCE_BYTES = 128 * 1024
IDS = ('DBR-OFFER-POSITIVE-001', 'DBR-SELECTION-POSITIVE-001',
       'DBR-PAYLOAD-POSITIVE-001', 'DBR-CHUNK-POSITIVE-001')
SCHEMAS = (19, 20, 27, 28)
CryptoBackendUnavailable = identity.CryptoBackendUnavailable

class CryptoInteropError(Exception):
    def __init__(self):
        super().__init__('recovery crypto interoperability refused')

@dataclass(frozen=True)
class Prepared:
    signatures: tuple = field(repr=False)
    info: bytes = field(repr=False)
    aad: bytes = field(repr=False)
    source_sha256: str

def _require(condition):
    if not condition:
        raise CryptoInteropError()

def _hex(value):
    _require(type(value) is str and re.fullmatch(r'HEX\(([0-9a-f]+)\)', value) is not None)
    return bytes.fromhex(value[4:-1])

def _sha(value):
    return hashlib.sha256(value).digest()

def _u16s(*values):
    return b''.join(value.to_bytes(2, 'big') for value in values)

def _prepare(blob):
    _require(type(blob) is bytes and 0 < len(blob) <= MAX_SOURCE_BYTES)
    records = wire._records(blob.decode('ascii'))
    _require(len(records) == 4 and tuple(x.get('vector') for x in records) == IDS)
    extras = ({'signature_preimage'}, set(), {'source_preimage', 'payload_sha256'}, {'hpke_info', 'hpke_aad'})
    raw, nodes = [], []
    for record, schema, extra in zip(records, SCHEMAS, extras, strict=True):
        _require(set(record) == {'vector', 'schema', 'expect', 'segments'} | extra)
        _require(record['expect'] == 'accept' and wire.SCHEMA_BY_NAME.get(record['schema']) == schema)
        data = _hex(record['segments'])
        validator = wire.old.validate_bytes if schema in (19, 20) else wire.validate_bytes
        _require(not validator(data, schema))
        raw.append(data)
        nodes.append(wire.decode_canonical(data).value)
    offer, selection, payload, chunk = nodes
    credential = wire.old.decode_canonical(offer[2].value).value
    claim = _sha(b'wobbegong.secure-v1.recovery-claim\0' + raw[0])
    _require(selection[2].value == payload[2].value == chunk[2].value == claim)
    _require(payload[3].value == raw[1])
    _require(chunk[5].value == len(raw[2]) and chunk[6].value == _sha(raw[2]))
    _require(chunk[3].value == 0 and chunk[4].value == 1)
    _require(all(chunk[a].value == offer[b].value for a, b in ((7, 3), (8, 4), (9, 5), (10, 6))))
    offer_message = (b'wobbegong.secure-v1.recovery-offer\0' + _u16s(19, 5)
                     + offer[2].value + offer[3].value + offer[4].value
                     + offer[5].value + offer[6].value.to_bytes(8, 'big'))
    history = wire.bound.decode_canonical(payload[4].value).value
    source_credential = history[2].value[5].value
    # This fixed fixture's author is the original enrolled device; not policy replay.
    _require(payload[5].value == source_credential[2].value == bytes([7]) * 32)
    source_message = (b'wobbegong.secure-v1.recovery-v2.payload-authorization\0'
                      + _u16s(27, 7, 26, 6) + claim + _sha(payload[3].value)
                      + _sha(payload[4].value)
                      + _sha(raw[2][payload[6].start:payload[6].end])
                      + payload[5].value
                      + _sha(raw[2][payload[7].start:payload[7].end]))
    _require(_hex(records[0]['signature_preimage']) == offer_message)
    _require(_hex(records[2]['source_preimage']) == source_message)
    _require(_hex(records[2]['payload_sha256']) == _sha(raw[2]))
    binding = (claim + b''.join(chunk[k].value.to_bytes(4, 'big') for k in (3, 4, 5))
               + b''.join(chunk[k].value for k in (6, 7, 8, 9))
               + chunk[10].value.to_bytes(8, 'big'))
    context = _u16s(28, 7, 27, 7, 26, 6)
    info = b'wobbegong.secure-v1.recovery-v2.hpke-info\0' + context + _u16s(32, 1, 1) + b'\1' + binding
    aad = b'wobbegong.secure-v1.recovery-v2.hpke-aad\0' + context + binding
    _require(_hex(records[3]['hpke_info']) == info and _hex(records[3]['hpke_aad']) == aad)
    cases = (identity.SignatureCase('offer', 30, credential[3].value, offer_message, offer[7].value),
             identity.SignatureCase('source', 20, source_credential[3].value, source_message, payload[8].value))
    return Prepared(cases, info, aad, hashlib.sha256(blob).hexdigest())

def prepare_vectors(blob):
    try:
        return _prepare(blob)
    except CryptoInteropError:
        raise
    except Exception:
        raise CryptoInteropError() from None

def verify_vectors(blob):
    prepared = prepare_vectors(blob)  # Bounds and exact projections before optional backend.
    backend = identity._load_backend()
    counts = {'message_mutations_rejected': 0, 'signature_mutations_rejected': 0, 'key_mutations_rejected': 0}
    for case in prepared.signatures:
        _require(backend.verify(case.public, case.message, case.signature))
        _require(backend.reproduce(bytes([case.seed]) * 32, case.message) == (case.public, case.signature))
        for part, data in (('message', case.message), ('signature', case.signature), ('key', case.public)):
            for changed in identity._mutations(data):
                public, message, signature = case.public, case.message, case.signature
                if part == 'message': message = changed
                elif part == 'signature': signature = changed
                else: public = changed
                _require(not backend.verify(public, message, signature))
                counts[part + '_mutations_rejected'] += 1
    first, second = prepared.signatures
    _require(not backend.verify(first.public, second.message, second.signature))
    _require(not backend.verify(second.public, first.message, first.signature))
    return {'schema': 'wobbegong-recovery-signature-context-interop-v1',
            'scope': 'fixed-public-offer-source-signatures-and-hpke-projections',
            'source_sha256': prepared.source_sha256, 'signatures_verified': 2,
            'signatures_reproduced': 2, 'wrong_role_controls': 2, **counts,
            'hpke_info_bytes': len(prepared.info), 'hpke_aad_bytes': len(prepared.aad),
            'hpke_exchange_verified': False, 'nested_dm_verified': False,
            'arbitrary_history_authority_verified': False,
            'cryptography_version': backend.cryptography_version,
            'openssl_version': backend.openssl_version,
            'production_enabled': False, 'independent_review_complete': False}

def _read_source():
    fd = os.open(VECTOR_PATH, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        _require(stat.S_ISREG(before.st_mode) and 0 < before.st_size <= MAX_SOURCE_BYTES)
        blob = os.read(fd, MAX_SOURCE_BYTES + 1)
        after = os.fstat(fd)
        _require((before.st_size, before.st_mtime_ns, before.st_ctime_ns)
                 == (after.st_size, after.st_mtime_ns, after.st_ctime_ns) and len(blob) == before.st_size)
        return blob
    finally:
        os.close(fd)

def main(argv=None):
    try:
        _require(not (sys.argv[1:] if argv is None else argv))
        report = verify_vectors(_read_source())
    except CryptoBackendUnavailable:
        print(json.dumps({'ok': False, 'error': 'BackendUnavailable'})); return 3
    except Exception:
        print(json.dumps({'ok': False, 'error': 'InteropRefused'})); return 2
    print(json.dumps({'ok': True, **report}, sort_keys=True)); return 0

if __name__ == '__main__':
    raise SystemExit(main())
