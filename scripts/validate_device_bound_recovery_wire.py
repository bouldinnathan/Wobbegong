#!/usr/bin/env python3
"""Structural-only oracle for recovery payload/chunk schemas 27 and 28."""
from __future__ import annotations
import argparse
import hashlib
import json
import os
import re
import stat
import sys
from pathlib import Path
try:
    from scripts import validate_secure_recovery_wire as old
    from scripts import validate_device_bound_identity_wire as bound
except ModuleNotFoundError:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from scripts import validate_secure_recovery_wire as old
    from scripts import validate_device_bound_identity_wire as bound
PROFILE = 7
MAX_BUFFER, MAX_DEPTH, MAX_ITEMS = (1000000, 4, 32768)
CHUNK_PLAINTEXT, CHUNK_TAG = (65159, 16)
SCHEMAS = {27: ('recovery-payload-v2', MAX_BUFFER, 4, MAX_ITEMS), 28: ('recovery-transfer-chunk-v2', 65423, 1, 27)}
SCHEMA_BY_NAME = {v[0]: k for k, v in SCHEMAS.items()}
SCHEMA_BY_NAME.update({'recovery-offer-v1': 19, 'recovery-selection-v1': 20})
Node, DecodeError = (old.Node, old.DecodeError)
MAX_ARTIFACT_BYTES = 2 * 1024 * 1024
MAX_VECTOR_RECORDS = 512
VECTOR_FIELDS = frozenset({'vector', 'schema', 'expect', 'segments', 'signature_preimage', 'source_preimage', 'payload_sha256', 'hpke_info', 'hpke_aad'})

def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate JSON key')
        result[key] = value
    return result

def decode_canonical(data: bytes, *, max_items=MAX_ITEMS, max_bytes=MAX_BUFFER, max_depth=MAX_DEPTH):
    if type(data) is not bytes or any((type(value) is not int or value <= 0 for value in (max_items, max_bytes, max_depth))):
        raise DecodeError('E_LIMITS_INVALID')
    return old.decode_canonical(data, max_items=min(max_items, MAX_ITEMS), max_bytes=min(max_bytes, MAX_BUFFER), max_depth=min(max_depth, MAX_DEPTH))

def _map(node, keys, errors, label):
    if node.kind != 'map':
        errors.append(f'{label}: E_INVALID_MAP')
        return False
    if list(node.value) != keys:
        errors.append(f'{label}: E_UNEXPECTED_KEY')
        return False
    return True

def _uint(node, errors, label, *, minimum=None, maximum=None):
    if node.kind != 'uint':
        errors.append(f'{label}: E_UNEXPECTED_TYPE')
        return None
    if minimum is not None and node.value < minimum or (maximum is not None and node.value > maximum):
        errors.append(f'{label}: E_RANGE')
    return node.value

def _bytes(node, errors, label, *, exact=None, minimum=None, maximum=None, nonzero=False):
    if node.kind != 'bytes':
        errors.append(f'{label}: E_UNEXPECTED_TYPE')
        return None
    if exact is not None and len(node.value) != exact or (minimum is not None and len(node.value) < minimum) or (maximum is not None and len(node.value) > maximum):
        errors.append(f'{label}: E_FIELD_LIMIT')
        return None
    if nonzero and (not any(node.value)):
        errors.append(f'{label}: E_ZERO_VALUE')
    return node.value

def _profile(node, errors, label):
    if node.kind != 'uint':
        errors.append(f'{label}: E_UNEXPECTED_TYPE')
        return None
    if node.value != PROFILE:
        errors.append(f'{label}: E_PROFILE')
    return node.value

def _selection(data, claim, errors, max_items):
    try:
        node = decode_canonical(data, max_items=min(45, max_items), max_bytes=1152, max_depth=2)
    except DecodeError:
        errors.append('schema27.selection: E_SELECTION_MISMATCH')
        return None
    local = []
    selected = old._selection_fields(node, local, 'schema27.selection')
    if local:
        errors.append('schema27.selection: E_SELECTION_MISMATCH')
        return None
    if node.value[2].value != claim:
        errors.append('schema27.selection: E_CLAIM_MISMATCH')
    return selected

def _strong(data, errors, label, max_items):
    if bound.validate_bytes(data, 26, max_items=min(16384, max_items), max_bytes=147456):
        errors.append(f'{label}: E_IDENTITY_REJECTED')
        return None
    node = bound.decode_canonical(data, max_items=16384, max_bytes=147456)
    return node.value[2].value[2].value

def _payload(node, errors, max_items):
    if not _map(node, list(range(9)), errors, 'schema27'):
        return
    _uint(node.value[0], errors, 'schema27.schema', minimum=27, maximum=27)
    _profile(node.value[1], errors, 'schema27.profile')
    claim = _bytes(node.value[2], errors, 'schema27.claim', exact=32, nonzero=True)
    selection = _bytes(node.value[3], errors, 'schema27.selection', maximum=1152)
    account_only = selection == b''
    selected = _selection(selection, claim, errors, max_items) if selection else None
    history = _bytes(node.value[4], errors, 'schema27.successor_history', minimum=1, maximum=147456)
    recovering_root = _strong(history, errors, 'schema27.successor_history', max_items) if history is not None else None
    _bytes(node.value[5], errors, 'schema27.source_device', exact=32, nonzero=True)
    contacts = node.value[6]
    contact_roots = []
    if contacts.kind != 'array' or len(contacts.value) > 32:
        errors.append('schema27.contacts: E_CONTACT_HISTORY_LIMIT')
    elif account_only and contacts.value:
        errors.append('schema27.contacts: E_SELECTION_MISMATCH')
    else:
        for item in contacts.value:
            raw = _bytes(item, errors, 'schema27.contact', minimum=1, maximum=147456)
            if raw is None:
                continue
            root = _strong(raw, errors, 'schema27.contact', max_items)
            if root is None:
                continue
            if contact_roots and root <= contact_roots[-1]:
                errors.append('schema27.contacts: E_NONCANONICAL')
            if root == recovering_root:
                errors.append('schema27.contacts: E_HISTORY_MISMATCH')
            contact_roots.append(root)
    items = node.value[7]
    minimum_items = 0 if account_only else 1
    maximum_items = 0 if account_only else 96
    if items.kind != 'array' or not minimum_items <= len(items.value) <= maximum_items:
        errors.append('schema27.items: E_PAYLOAD_ITEM_LIMIT')
    else:
        handles, events = (set(), set())
        for item in items.value:
            local = []
            handle, conversation, bucket, event_ids, author, capability = old._item(item, local, 'schema27.item')
            errors.extend(local)
            if handle is not None:
                if handle in handles:
                    errors.append('schema27.items: E_DUPLICATE_VALUE')
                handles.add(handle)
            for event in event_ids:
                if event in events:
                    errors.append('schema27.items: E_DUPLICATE_VALUE')
                events.add(event)
            if selected is not None and conversation is not None and (bucket is not None):
                if conversation not in selected[0] or not selected[1] <= bucket <= selected[2]:
                    errors.append('schema27.item: E_SELECTION_MISMATCH')
            if author is not None and recovering_root is not None:
                local_root = author == recovering_root
                if not local_root and author not in contact_roots:
                    errors.append('schema27.item: E_HISTORY_MISMATCH')
                if capability is not None and capability != local_root:
                    errors.append('schema27.item: E_CAPABILITY_MISMATCH')
    _bytes(node.value[8], errors, 'schema27.signature', exact=64)

def _chunk(node, errors):
    if not _map(node, list(range(13)), errors, 'schema28'):
        return
    _uint(node.value[0], errors, 'schema28.schema', minimum=28, maximum=28)
    _profile(node.value[1], errors, 'schema28.profile')
    _bytes(node.value[2], errors, 'schema28.claim', exact=32, nonzero=True)
    index = _uint(node.value[3], errors, 'schema28.index', minimum=0, maximum=15)
    count = _uint(node.value[4], errors, 'schema28.count', minimum=1, maximum=16)
    complete = _uint(node.value[5], errors, 'schema28.complete_length', minimum=1, maximum=MAX_BUFFER)
    _bytes(node.value[6], errors, 'schema28.complete_digest', exact=32, nonzero=True)
    for key, label in ((7, 'recipient'), (8, 'challenge'), (9, 'target_commitment'), (11, 'encapsulated')):
        _bytes(node.value[key], errors, f'schema28.{label}', exact=32, nonzero=True)
    _uint(node.value[10], errors, 'schema28.expiry', minimum=1)
    cipher = _bytes(node.value[12], errors, 'schema28.ciphertext', minimum=17, maximum=CHUNK_PLAINTEXT + CHUNK_TAG)
    if index is not None and count is not None and (index >= count):
        errors.append('schema28.index: E_RANGE')
    if complete is not None and count is not None and (index is not None) and (index < count):
        if count != (complete + CHUNK_PLAINTEXT - 1) // CHUNK_PLAINTEXT:
            errors.append('schema28.count: E_CHUNK_MISMATCH')
        expected_cipher = min(CHUNK_PLAINTEXT, complete - index * CHUNK_PLAINTEXT) + CHUNK_TAG
        if cipher is not None and len(cipher) != expected_cipher:
            errors.append('schema28.ciphertext: E_CHUNK_MISMATCH')
        if cipher is None and node.value[12].kind == 'bytes' and (len(node.value[12].value) != expected_cipher):
            errors.append('schema28.ciphertext: E_CHUNK_MISMATCH')

def validate_bytes(data: bytes, expected_schema=None, *, max_items=MAX_ITEMS, max_bytes=MAX_BUFFER, max_depth=MAX_DEPTH):
    if type(data) is not bytes or type(max_items) is not int or type(max_bytes) is not int or (type(max_depth) is not int) or (min(max_items, max_bytes, max_depth) <= 0):
        return ['E_LIMITS_INVALID']
    if expected_schema is not None:
        if type(expected_schema) is not int:
            return ['E_SCHEMA_MISMATCH']
        if expected_schema in SCHEMAS and len(data) > SCHEMAS[expected_schema][1]:
            return ['E_OBJECT_LIMIT']
    try:
        node = decode_canonical(data, max_items=max_items, max_bytes=max_bytes, max_depth=max_depth)
    except DecodeError as error:
        return [error.code]
    if node.kind != 'map' or 0 not in node.value:
        return ['E_INVALID_MAP']
    schema = node.value[0].value if node.value[0].kind == 'uint' else None
    if expected_schema is not None and (type(expected_schema) is not int or schema != expected_schema):
        return ['E_SCHEMA_MISMATCH']
    if schema not in SCHEMAS:
        return ['E_SCHEMA_UNSUPPORTED']
    maximum, depth, item_limit = SCHEMAS[schema][1:]
    if len(data) > maximum:
        return ['E_OBJECT_LIMIT']
    try:
        node = decode_canonical(data, max_bytes=min(max_bytes, maximum), max_depth=min(max_depth, depth), max_items=min(max_items, item_limit))
    except DecodeError as error:
        return [error.code]
    errors = []
    if schema == 28 and any((child.kind in ('map', 'array') for child in node.value.values())):
        errors.append('E_DEPTH_LIMIT')
    if schema == 27:
        _payload(node, errors, max_items)
    else:
        _chunk(node, errors)
    if len(data) > SCHEMAS[schema][1]:
        errors.append('E_OBJECT_LIMIT')
    return list(dict.fromkeys(errors))

def _read(path):
    fd = os.open(path, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0))
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_ARTIFACT_BYTES:
            raise ValueError('E_ARTIFACT_LIMIT')
        data = bytearray()
        while len(data) <= MAX_ARTIFACT_BYTES:
            part = os.read(fd, min(65536, MAX_ARTIFACT_BYTES + 1 - len(data)))
            if not part:
                break
            data.extend(part)
        final = os.fstat(fd)
        if len(data) > MAX_ARTIFACT_BYTES:
            raise ValueError('E_ARTIFACT_LIMIT')
        if len(data) != info.st_size or (info.st_size, info.st_mtime_ns, info.st_ctime_ns) != (final.st_size, final.st_mtime_ns, final.st_ctime_ns):
            raise ValueError('E_ARTIFACT_CHANGED')
        return data.decode('utf-8')
    finally:
        os.close(fd)

def _records(text):
    records, current = ([], None)
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith('#'):
            continue
        if '=' not in line:
            raise ValueError
        key, value = (x.strip() for x in line.split('=', 1))
        if key not in VECTOR_FIELDS:
            raise ValueError('E_VECTOR_RECORD')
        if key == 'vector':
            if current is not None:
                records.append(current)
            if len(records) >= MAX_VECTOR_RECORDS:
                raise ValueError('E_VECTOR_LIMIT')
            current = {}
        if current is None or key in current:
            raise ValueError
        current[key] = value
    if current is not None:
        records.append(current)
    return records

def _vectors(text, positive, known):
    errors, covered = ([], set())
    for record in _records(text):
        name, schema = (record.get('vector', ''), SCHEMA_BY_NAME.get(record.get('schema', '')))
        if not re.fullmatch('[A-Za-z0-9_.-]{1,128}', name) or name in known or schema is None:
            errors.append('E_VECTOR_RECORD')
            continue
        try:
            data = old._expand_vector_segments(record.get('segments', ''), known)
        except (ValueError, KeyError):
            errors.append('E_VECTOR_ENCODING')
            continue
        known[name] = data
        for field in VECTOR_FIELDS - {'vector', 'schema', 'expect', 'segments'}:
            if field in record:
                try:
                    value = old._expand_vector_segments(record[field], known)
                except ValueError:
                    errors.append('E_VECTOR_METADATA')
                    continue
                if field == 'payload_sha256' and (schema != 27 or value != hashlib.sha256(data).digest()):
                    errors.append('E_VECTOR_METADATA')
        actual = old.validate_bytes(data, schema) if schema in (19, 20) else validate_bytes(data, schema)
        expectation = record.get('expect', '')
        match = re.fullmatch('reject:(E_[A-Z0-9_]+)', expectation)
        good = expectation == 'accept' and (not actual) if positive else match is not None and any((error.rsplit(': ', 1)[-1] == match.group(1) for error in actual))
        if good:
            if schema in SCHEMAS:
                covered.add(schema)
        else:
            errors.append('E_VECTOR_RESULT')
    if covered != set(SCHEMAS):
        errors.append('E_VECTOR_COVERAGE')
    return errors

def validate(root):
    base = Path(root) / 'docs/schemas/secure-v1'
    errors, known = ([], {})
    try:
        registry = json.loads(_read(base / 'registry.v1.json'), object_pairs_hook=_unique_object)
    except (OSError, ValueError, UnicodeError, RecursionError):
        return ['E_REGISTRY']
    if not isinstance(registry, dict):
        return ['E_REGISTRY_TYPES']
    for flag in ('production_enabled', 'independent_codec_verified', 'independent_security_review_complete'):
        if registry.get(flag) is not False:
            errors.append('E_CLOSURE')
    expected_metadata = {
        'format': 'org.wobbegong.secure-text.schema-registry/v1',
        'package': 'org.wobbegong.secure-text.schemas',
        'package_version': '1.8.0-foundation',
        'wire_major': 1,
        'canonical_profile': 'wobbegong-deterministic-cbor/v1',
        'hard_max_carrier_envelope_bytes': 65536,
        'hard_max_dm_text_bytes': 8192,
    }
    for key, value in expected_metadata.items():
        actual = registry.get(key)
        if type(actual) is not type(value) or actual != value:
            errors.append('E_PACKAGE_VERSION' if key == 'package_version' else 'E_REGISTRY_METADATA')
    profiles_list = registry.get('wire_profiles', [])
    entries_list = registry.get('schemas', [])
    if not isinstance(profiles_list, list) or not isinstance(entries_list, list) or any((not isinstance(x, dict) or type(x.get('id')) is not int for x in profiles_list + entries_list)):
        errors.append('E_REGISTRY_TYPES')
        profiles_list, entries_list = ([], [])
    if len({x['id'] for x in profiles_list}) != len(profiles_list) or len({x['id'] for x in entries_list}) != len(entries_list):
        errors.append('E_REGISTRY_DUPLICATE')
    profiles = {x['id']: x for x in profiles_list}
    if profiles.get(PROFILE) != {'id': 7, 'name': 'recovery-v2-hpke-base-x25519-hkdf-sha256-aes128gcm', 'status': 'foundation'}:
        errors.append('E_PROFILE_REGISTRY')
    entries = {x['id']: x for x in entries_list}
    for number, (name, maximum, depth, items) in SCHEMAS.items():
        expected = {'id': number, 'name': name, 'cddl_rule': name, 'max_bytes': maximum, 'max_depth': depth, 'max_decoded_items': items, 'visibility': 'recovery-hpke-encrypted' if number == 27 else 'path-encrypted', 'lifecycle': 'foundation', 'implementation': 'wobbegong-secure-recovery-wire'}
        actual = entries.get(number)
        if actual != expected or any(type(actual.get(key)) is not type(value) for key, value in expected.items()):
            errors.append(f'E_SCHEMA_REGISTRY_{number}')
    try:
        definitions = old._cddl_definitions(_read(base / 'secure-text-v1.cddl'))
    except (OSError, ValueError, UnicodeError):
        definitions = {}
    exact_cddl = {'schema-recovery-payload-v2': 'schema-recovery-payload-v2 = 27', 'schema-recovery-transfer-chunk-v2': 'schema-recovery-transfer-chunk-v2 = 28', 'profile-recovery-v2-hpke-base-x25519-hkdf-sha256-aes128gcm': 'profile-recovery-v2-hpke-base-x25519-hkdf-sha256-aes128gcm = 7', 'canonical-identity-history-v2': 'canonical-identity-history-v2 = bstr .size (1..147456)', 'recovery-payload-v2': 'recovery-payload-v2 = { 0: schema-recovery-payload-v2, 1: profile-recovery-v2-hpke-base-x25519-hkdf-sha256-aes128gcm, 2: nonzero-b32, 3: bstr .size (1..1152), 4: canonical-identity-history-v2, 5: nonzero-b32, 6: [*32 canonical-identity-history-v2], 7: [1*96 recovery-payload-item-v1], 8: b64 }', 'recovery-transfer-chunk-v2': 'recovery-transfer-chunk-v2 = { 0: schema-recovery-transfer-chunk-v2, 1: profile-recovery-v2-hpke-base-x25519-hkdf-sha256-aes128gcm, 2: nonzero-b32, 3: 0..15, 4: 1..16, 5: 1..1000000, 6: nonzero-b32, 7: nonzero-b32, 8: nonzero-b32, 9: nonzero-b32, 10: expiry-bucket, 11: nonzero-b32, 12: bstr .size (17..65175) }', 'recovery-selection-v1': 'recovery-selection-v1 = { 0: schema-recovery-selection, 1: profile-recovery-hpke-base-x25519-hkdf-sha256-aes128gcm, 2: nonzero-b32, 3: [1*32 nonzero-b32], 4: nonzero-u64, 5: nonzero-u64 }', 'recovery-payload-item-v1': 'recovery-payload-item-v1 = recovery-live-item-v1 / recovery-tombstone-item-v1'}
    exact_cddl.update(old.EXPECTED_CDDL)
    exact_cddl.update({
        'b32': 'b32 = bstr .size 32',
        'b64': 'b64 = bstr .size 64',
        'nonzero-b32': 'nonzero-b32 = bstr .size 32',
        'nonzero-u64': 'nonzero-u64 = 1..18446744073709551615',
        'expiry-bucket': 'expiry-bucket = 1..18446744073709551615',
        'recovery-offer-v1': 'recovery-offer-v1 = { 0: schema-recovery-offer, 1: profile-recovery-hpke-base-x25519-hkdf-sha256-aes128gcm, 2: canonical-device-role-credential-v1, 3: nonzero-b32, 4: nonzero-b32, 5: nonzero-b32, 6: expiry-bucket, 7: b64 }',
    })
    for name, value in exact_cddl.items():
        if definitions.get(name) != [value]:
            errors.append('E_CDDL')
    for filename, positive in (('device-bound-recovery-positive-v1.txt', True), ('device-bound-recovery-negative-v1.txt', False)):
        try:
            errors.extend(_vectors(_read(base / 'vectors' / filename), positive, known))
        except (OSError, UnicodeError, ValueError, RecursionError):
            errors.append('E_VECTOR_ARTIFACT')
    return list(dict.fromkeys(errors))

class _Parser(argparse.ArgumentParser):

    def error(self, message):
        raise ValueError('E_ARGUMENT')

def main(argv=None):
    parser = _Parser()
    parser.add_argument('--root', type=Path, default=Path(__file__).resolve().parents[1])
    try:
        args = parser.parse_args(argv)
    except ValueError:
        return 2
    errors = validate(args.root.resolve())
    for error in errors:
        print(f'device-bound-recovery-wire: {error}', file=sys.stderr)
    if errors:
        return 1
    print('Device-bound recovery wire structure passed; signatures and HPKE are not verified.')
    return 0
if __name__ == '__main__':
    raise SystemExit(main())
