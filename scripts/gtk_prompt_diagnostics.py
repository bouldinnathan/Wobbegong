"""Extract fixed prompt states from bounded native GTK diagnostic output."""


def fixed_contact_prompt_steps(data: bytes) -> list[str]:
    """Read standalone markers and the native outer assertion's complete frame.

    Return only fixed labels, never surrounding diagnostic text. Multiple rows
    retain their order; duplicate fields within one row are ambiguous. Keep this
    function self-contained so versioned, hash-pinned guest runners can embed it
    without importing a mutable checkout or changing their execution controls.
    """
    import re

    # Match the collector's largest existing capture bound. Bound both a row and
    # retained observations independently; reject overflow instead of truncating.
    if not isinstance(data, bytes) or len(data) > 4 * 1024 * 1024:
        return []
    marker = b"native-contact-prompt-step="
    labels = {
        b"empty": "empty",
        b"ready": "ready",
        b"worker-checked": "worker-checked",
        b"acknowledged": "acknowledged",
        b"worker-reaped": "worker-reaped",
        b"other": "other",
        b"entry-refused": "entry-refused",
        b"zero-exit": "zero-exit",
        b"restarting": "restarting",
        b"consent-pending": "consent-pending",
        b"startup-reaped": "startup-reaped",
    }
    # The producer's aggregate phase list also contains these fixed key=value
    # labels. Accept only its declared enum values in addition to bare labels.
    phase = (
        rb"(?:[a-z0-9-]+|native-contact-unlock-prompt-stage="
        rb"(?:prompt-artifact-begin|prompt-artifact-ready|worker-artifact-begin|"
        rb"worker-artifact-ready|exec-artifact-begin|exec-artifact-ready|"
        rb"configure-begin|configure-succeeded)|native-peer-helper-stage="
        rb"(?:parent-spawned|helper-entered|socket-created|socket-path-loaded|"
        rb"address-validated|connect-begin|connected|challenge-received|"
        rb"response-sent|forwarded-child-retired|phase-unavailable))"
    )
    header = re.compile(
        rb"native diagnostic source [a-z0-9_.-]+ line [0-9]{1,6} "
        rb"class [a-z0-9-]+ cause [a-z0-9-]+ "
        rb"phase (?:" + phase + rb"(?: \| " + phase + rb")*)?"
    )
    tails = (
        b"fixture mutex observation ",
        b"unlock timing ms ",
        b"contact-owner timing ms ",
        b"abandonment state ",
    )
    result = []
    for line in data.split(b"\n"):
        # Accept conventional CRLF without treating embedded CR/control bytes as
        # line breaks that could turn a fragment into an apparently complete row.
        line = line.removesuffix(b"\r")
        if marker not in line:
            continue
        if len(line) > 64 * 1024 or line.count(marker) != 1:
            continue
        if line.startswith(marker):
            value = line[len(marker):]
        else:
            fields = line.split(b"; ")
            # Newer native failures append one fixed exit category. Older
            # candidates end at "no acceptance". Accept only these two exact
            # envelopes; arbitrary or repeated trailing fields remain refused.
            if len(fields) == 8:
                if fields[-1] not in (
                    b"helper-exit=success", b"helper-exit=nonzero", b"helper-exit=signal"
                ):
                    continue
                fields.pop()
            if len(fields) != 7 or header.fullmatch(fields[0]) is None:
                continue
            if any(byte < 32 or byte > 126 for byte in line):
                continue
            if not fields[1].startswith(marker) or fields[-1] != b"no acceptance":
                continue
            if any(not field.startswith(prefix) or len(field) == len(prefix)
                   for field, prefix in zip(fields[2:6], tails)):
                continue
            value = fields[1][len(marker):]
        label = labels.get(value)
        if label is not None:
            result.append(label)
            if len(result) > 64:
                return []
    return result
