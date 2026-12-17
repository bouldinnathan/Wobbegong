"""Bounded, fixed-value last-sample observations; never a causal timeout claim."""


def fixed_send_stage_samples(data: bytes) -> list[dict[str, str]]:
    """Reject malformed, ambiguous and excess records rather than truncate."""
    if not isinstance(data, bytes) or len(data) > 4 * 1024 * 1024:
        return []
    marker = b"native-send-stage="
    # Only the exact selected libtest header may share the first emitted row.
    prefix = (b"test integration_evidence::native_authentication_attempts::peer::"
              b"encrypted::client_tests::credential_composition::"
              b"native_counter_and_credentials_in_owned_namespace ... ")
    stages = (b"absent", b"draining", b"committing", b"recorded")
    points = (b"entry", b"after-take", b"before-poll", b"after-poll")
    records = []
    for row in data.split(b"\n"):
        if marker not in row:
            continue
        row = row.removesuffix(b"\r")
        if row.startswith(prefix):
            row = row[len(prefix):]
        if len(row) > 128 or not row.startswith(marker) or row.count(marker) != 1:
            return []
        fields = row[len(marker):].split(b";sample=")
        if len(fields) != 2 or fields[0] not in stages or fields[1] not in points:
            return []
        records.append({"stage": fields[0].decode("ascii"), "sample": fields[1].decode("ascii")})
        if len(records) > 4:
            return []
    return records
