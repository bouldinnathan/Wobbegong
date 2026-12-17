"""Normalize one fixed libtest envelope before bounded capacity parsing.

This helper returns transient capture bytes. Callers must retain only validated
numeric/enumerated observations, never the capture itself.
"""

MAX_CAPTURE_BYTES = 4 * 1024 * 1024
COUNTER_TEST = (
    b"integration_evidence::native_authentication_attempts::peer::encrypted::"
    b"client_tests::credential_composition::native_counter_and_credentials_in_owned_namespace"
)
LIBTEST_PREFIX = b"test " + COUNTER_TEST + b" ... "
CAPACITY_PREFIXES = (
    b"native-send-preparation-capacity=",
    b"native-send-preparation-capacity-observation=",
)


def normalize_capacity_test_header(data: bytes) -> bytes:
    """Remove only the exact selected test header before a capacity record.

    Keep duplicate, malformed and contradictory rows for the existing strict
    parser to refuse. Do not trim whitespace or accept arbitrary test names.
    """
    if len(data) > MAX_CAPTURE_BYTES:
        return b""
    rows = []
    for row in data.splitlines(keepends=True):
        if row.startswith(LIBTEST_PREFIX):
            candidate = row[len(LIBTEST_PREFIX):]
            if candidate.startswith(CAPACITY_PREFIXES):
                row = candidate
        rows.append(row)
    return b"".join(rows)
