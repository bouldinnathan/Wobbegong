"""Fail-closed GitHub release checking and opaque update staging.

This module is deliberately separate from the local message store, loopback
server, and shared-compute code.  It can inspect one explicitly configured
GitHub repository, select a newer immutable stable release, verify the exact
uploaded asset size and GitHub-reported SHA-256 digest, and stage the still-
opaque ZIP archive.  It never extracts, executes, imports, or activates staged
bytes.

HTTPS and a digest delivered by the same service establish download integrity,
not release authenticity.  Python's standard library supplies no credible
verifier for GitHub release attestations or the project's future signing
policy, so activation is unconditionally unavailable.
"""

from __future__ import annotations

import errno
import hashlib
import json
import os
import re
import shutil
import ssl
import stat
import sys
import tempfile
import threading
import time
import unicodedata
import zipfile
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from enum import Enum
from functools import total_ordering
from pathlib import Path, PurePosixPath
from types import TracebackType
from typing import Any, Protocol
from urllib.error import HTTPError, URLError
from urllib.parse import quote, unquote, urljoin, urlsplit
from urllib.request import (
    HTTPRedirectHandler,
    HTTPSHandler,
    ProxyHandler,
    Request,
    build_opener,
)


METADATA_MAX_BYTES = 256 * 1024
DOWNLOAD_HARD_MAX_BYTES = 128 * 1024 * 1024
ARCHIVE_HARD_MAX_FILES = 4_096
ARCHIVE_HARD_MAX_EXPANDED_BYTES = 512 * 1024 * 1024
ARCHIVE_HARD_MAX_MEMBER_BYTES = 128 * 1024 * 1024
MIN_CHECK_INTERVAL_MS = 15 * 60 * 1_000
MAX_CHECK_INTERVAL_MS = 7 * 24 * 60 * 60 * 1_000
MIN_BACKOFF_MS = 60 * 1_000
MAX_BACKOFF_MS = 24 * 60 * 60 * 1_000
MAX_REDIRECTS = 3
MAX_HTTP_CHUNK_BYTES = 128 * 1024
MAX_HTTP_READS = 16_384
MAX_JSON_DEPTH = 64
MAX_ASSETS = 128
MAX_TAG_CHARS = 128
MAX_URL_CHARS = 2_048
MAX_TIMESTAMP_MS = 253_402_300_799_999
MAX_GITHUB_ID = (1 << 63) - 1
SCHEDULE_SCHEMA = "org.wobbegong.local-update-schedule/v1"
STAGE_SCHEMA = "org.wobbegong.local-staged-update/v1"
SCHEDULE_FILE = "schedule.json"
LOCK_FILE = "update.lock"
STAGE_MANIFEST_FILE = "staged-update.json"
ACTIVATION_AVAILABLE = False

_GITHUB_HOSTS = frozenset({"api.github.com", "github.com"})
_GITHUB_ASSET_HOSTS = frozenset(
    {"objects.githubusercontent.com", "release-assets.githubusercontent.com"}
)
_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
_OWNER_RE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?\Z")
_REPOSITORY_RE = re.compile(r"[A-Za-z0-9_.-]{1,100}\Z")
_ASSET_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+-]{0,127}\.zip\Z")
_SHA256_RE = re.compile(r"[0-9a-f]{64}\Z")
_GIT_OBJECT_RE = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})\Z")
_SEMVER_RE = re.compile(
    r"(?:v)?"
    r"(0|[1-9][0-9]*)\."
    r"(0|[1-9][0-9]*)\."
    r"(0|[1-9][0-9]*)"
    r"(?:-((?:0|[1-9][0-9]*|[0-9A-Za-z-]*[A-Za-z-][0-9A-Za-z-]*)"
    r"(?:\.(?:0|[1-9][0-9]*|[0-9A-Za-z-]*[A-Za-z-][0-9A-Za-z-]*))*))?"
    r"(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?\Z"
)


class UpdateError(RuntimeError):
    """Base class for bounded updater failures."""


class UpdatePolicyError(UpdateError):
    """The local updater policy is invalid."""


class UpdateNetworkError(UpdateError):
    """A request or response failed the GitHub network boundary."""


class UpdateMetadataError(UpdateError):
    """GitHub release metadata is malformed, mutable, or inconsistent."""


class UpdateDownloadError(UpdateError):
    """A release asset failed bounded download or digest verification."""


class UpdateArchiveError(UpdateError):
    """A staged ZIP archive violates the non-extraction safety policy."""


class UpdateLockUnavailable(UpdateError):
    """Another local updater process currently owns the updater lock."""


class UpdateCancelledError(UpdateError):
    """The owning supervisor requested a fail-closed updater shutdown."""


class ActivationStatus(Enum):
    """Automatic activation is unavailable without independent authenticity."""

    DISABLED_UNANCHORED = "disabled_unanchored"


class UpdateCheckStatus(Enum):
    """Result classification for one scheduled metadata check."""

    NOT_DUE = "not_due"
    CURRENT = "current"
    UPDATE_AVAILABLE = "update_available"


@total_ordering
@dataclass(frozen=True, slots=True, eq=False)
class SemanticVersion:
    """Strict SemVer 2.0.0 value with build-insensitive precedence."""

    major: int
    minor: int
    patch: int
    prerelease: tuple[str, ...] = ()
    build: tuple[str, ...] = ()

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, SemanticVersion):
            return NotImplemented
        return self._precedence_parts() == other._precedence_parts()

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, SemanticVersion):
            return NotImplemented
        core = (self.major, self.minor, self.patch)
        other_core = (other.major, other.minor, other.patch)
        if core != other_core:
            return core < other_core
        if not self.prerelease:
            return bool(other.prerelease)
        if not other.prerelease:
            return True
        for left, right in zip(self.prerelease, other.prerelease):
            if left == right:
                continue
            left_numeric = left.isdigit()
            right_numeric = right.isdigit()
            if left_numeric and right_numeric:
                return int(left) < int(right)
            if left_numeric != right_numeric:
                return left_numeric
            return left < right
        return len(self.prerelease) < len(other.prerelease)

    def _precedence_parts(self) -> tuple[int, int, int, tuple[str, ...]]:
        return self.major, self.minor, self.patch, self.prerelease

    def __str__(self) -> str:
        value = f"{self.major}.{self.minor}.{self.patch}"
        if self.prerelease:
            value += "-" + ".".join(self.prerelease)
        if self.build:
            value += "+" + ".".join(self.build)
        return value


def parse_semver(value: str) -> SemanticVersion:
    """Parse one bounded SemVer value, accepting an optional release ``v``."""

    if not isinstance(value, str) or not value or len(value) > MAX_TAG_CHARS:
        raise UpdateMetadataError("version is not a bounded SemVer value")
    if not value.isascii() or any(character.isspace() for character in value):
        raise UpdateMetadataError("version is not a bounded SemVer value")
    match = _SEMVER_RE.fullmatch(value)
    if match is None:
        raise UpdateMetadataError("version is not valid SemVer")
    prerelease = tuple(match.group(4).split(".")) if match.group(4) else ()
    build = tuple(match.group(5).split(".")) if match.group(5) else ()
    return SemanticVersion(
        major=int(match.group(1)),
        minor=int(match.group(2)),
        patch=int(match.group(3)),
        prerelease=prerelease,
        build=build,
    )


def compare_semver(left: str | SemanticVersion, right: str | SemanticVersion) -> int:
    """Return negative, zero, or positive SemVer precedence comparison."""

    parsed_left = parse_semver(left) if isinstance(left, str) else left
    parsed_right = parse_semver(right) if isinstance(right, str) else right
    if not isinstance(parsed_left, SemanticVersion) or not isinstance(
        parsed_right, SemanticVersion
    ):
        raise UpdateMetadataError("version comparison requires SemVer values")
    return (parsed_left > parsed_right) - (parsed_left < parsed_right)


def _validated_segment(value: str, *, field: str, pattern: re.Pattern[str]) -> str:
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise UpdatePolicyError(f"{field} is invalid")
    if value in {".", ".."} or value.endswith("."):
        raise UpdatePolicyError(f"{field} is invalid")
    return value


def _canonicalize_trusted_macos_alias(path: Path) -> Path:
    """Normalize only Apple's fixed, root-owned system directory aliases."""

    if sys.platform != "darwin":
        return path
    aliases = {
        Path("/var"): Path("/private/var"),
        Path("/tmp"): Path("/private/tmp"),
    }
    for alias, expected_target in aliases.items():
        if path != alias and alias not in path.parents:
            continue
        try:
            alias_metadata = os.lstat(alias)
            raw_target = Path(os.readlink(alias))
            observed_target = (
                raw_target
                if raw_target.is_absolute()
                else alias.parent / raw_target
            )
            target_metadata = os.lstat(expected_target)
        except OSError:
            return path
        if (
            not stat.S_ISLNK(alias_metadata.st_mode)
            or getattr(alias_metadata, "st_uid", -1) != 0
            or observed_target != expected_target
            or not stat.S_ISDIR(target_metadata.st_mode)
            or stat.S_ISLNK(target_metadata.st_mode)
            or getattr(target_metadata, "st_uid", -1) != 0
        ):
            return path
        relative = path.relative_to(alias)
        return expected_target / relative
    return path


@dataclass(frozen=True, slots=True, repr=False)
class UpdatePolicy:
    """Explicit immutable policy for one GitHub repository and release asset."""

    owner: str
    repository: str
    asset_name: str
    current_version: SemanticVersion | str
    state_directory: Path | str
    check_interval_ms: int = 6 * 60 * 60 * 1_000
    backoff_base_ms: int = 5 * 60 * 1_000
    backoff_max_ms: int = MAX_BACKOFF_MS
    max_download_bytes: int = 64 * 1024 * 1024
    max_archive_files: int = 2_048
    max_archive_expanded_bytes: int = 256 * 1024 * 1024
    max_archive_member_bytes: int = 64 * 1024 * 1024
    request_timeout_seconds: float = 20.0
    max_redirects: int = MAX_REDIRECTS

    def __post_init__(self) -> None:
        owner = _validated_segment(self.owner, field="owner", pattern=_OWNER_RE)
        repository = _validated_segment(
            self.repository, field="repository", pattern=_REPOSITORY_RE
        )
        if not isinstance(self.asset_name, str) or not _ASSET_RE.fullmatch(
            self.asset_name
        ):
            raise UpdatePolicyError("asset_name must be one explicit safe ZIP filename")
        try:
            version = (
                parse_semver(self.current_version)
                if isinstance(self.current_version, str)
                else self.current_version
            )
            if not isinstance(version, SemanticVersion):
                raise UpdatePolicyError("current_version must be SemVer")
            normalized_version = parse_semver(str(version))
        except UpdateMetadataError as error:
            raise UpdatePolicyError("current_version must be SemVer") from error
        if (
            version.major,
            version.minor,
            version.patch,
            version.prerelease,
            version.build,
        ) != (
            normalized_version.major,
            normalized_version.minor,
            normalized_version.patch,
            normalized_version.prerelease,
            normalized_version.build,
        ):
            raise UpdatePolicyError("current_version must be SemVer")
        try:
            path = Path(self.state_directory)
        except (TypeError, ValueError) as error:
            raise UpdatePolicyError("state_directory must be an absolute path") from error
        path = _canonicalize_trusted_macos_alias(path)
        if (
            not path.is_absolute()
            or "\x00" in os.fspath(path)
            or ".." in path.parts
            or os.fspath(path).startswith(("//", "\\\\"))
        ):
            raise UpdatePolicyError("state_directory must be an absolute path")
        integer_limits = (
            (self.check_interval_ms, MIN_CHECK_INTERVAL_MS, MAX_CHECK_INTERVAL_MS),
            (self.backoff_base_ms, MIN_BACKOFF_MS, MAX_BACKOFF_MS),
            (self.backoff_max_ms, self.backoff_base_ms, MAX_BACKOFF_MS),
            (self.max_download_bytes, 1, DOWNLOAD_HARD_MAX_BYTES),
            (self.max_archive_files, 1, ARCHIVE_HARD_MAX_FILES),
            (
                self.max_archive_expanded_bytes,
                1,
                ARCHIVE_HARD_MAX_EXPANDED_BYTES,
            ),
            (self.max_archive_member_bytes, 1, ARCHIVE_HARD_MAX_MEMBER_BYTES),
            (self.max_redirects, 0, MAX_REDIRECTS),
        )
        if any(
            isinstance(value, bool)
            or not isinstance(value, int)
            or value < minimum
            or value > maximum
            for value, minimum, maximum in integer_limits
        ):
            raise UpdatePolicyError("updater limits are invalid")
        if (
            isinstance(self.request_timeout_seconds, bool)
            or not isinstance(self.request_timeout_seconds, (int, float))
            or not 0 < self.request_timeout_seconds <= 120
        ):
            raise UpdatePolicyError("request timeout is invalid")
        object.__setattr__(self, "owner", owner)
        object.__setattr__(self, "repository", repository)
        object.__setattr__(self, "current_version", version)
        object.__setattr__(self, "state_directory", path)

    def __repr__(self) -> str:
        return (
            "UpdatePolicy("
            f"owner={self.owner!r}, repository={self.repository!r}, "
            f"asset_name={self.asset_name!r}, "
            f"current_version={self.current_version!r}, "
            "state_directory=[REDACTED], ...)"
        )


@dataclass(frozen=True, slots=True, repr=False)
class HttpRequest:
    """Public, secret-free request value accepted by injected transports."""

    url: str
    headers: Mapping[str, str]
    timeout_seconds: float

    def __repr__(self) -> str:
        return (
            "HttpRequest(url=[REDACTED], "
            f"headers={dict(self.headers)!r}, "
            f"timeout_seconds={self.timeout_seconds!r})"
        )


class HttpResponse(Protocol):
    """Minimum response interface required from an injected transport."""

    status: int
    headers: Mapping[str, str]

    def read(self, size: int = -1) -> bytes:
        """Read response bytes."""

    def close(self) -> None:
        """Release response resources."""


HttpTransport = Callable[[HttpRequest], HttpResponse]


def _close_response(response: HttpResponse) -> None:
    try:
        response.close()
    except Exception:
        # Closing is best-effort and must not expose an ephemeral signed URL
        # through a transport-specific exception.
        pass


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(
        self,
        req: Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> None:
        return None


class _StdlibTransport:
    def __init__(self) -> None:
        context = ssl.create_default_context()
        self._opener = build_opener(
            ProxyHandler({}), _NoRedirect(), HTTPSHandler(context=context)
        )

    def __call__(self, request: HttpRequest) -> HttpResponse:
        outbound = Request(request.url, method="GET")
        for name, value in request.headers.items():
            outbound.add_unredirected_header(name, value)
        try:
            return self._opener.open(outbound, timeout=request.timeout_seconds)
        except HTTPError as error:
            return error
        except (OSError, URLError):
            raise UpdateNetworkError("GitHub request failed") from None


def validate_github_https_url(value: str) -> str:
    """Validate a query-free HTTPS URL on the two permitted GitHub hosts."""

    if not isinstance(value, str) or not value or len(value) > MAX_URL_CHARS:
        raise UpdateNetworkError("GitHub URL is invalid")
    if not value.isascii() or any(character.isspace() for character in value):
        raise UpdateNetworkError("GitHub URL is invalid")
    try:
        parsed = urlsplit(value)
        port = parsed.port
    except ValueError as error:
        raise UpdateNetworkError("GitHub URL is invalid") from error
    if (
        parsed.scheme != "https"
        or parsed.hostname not in _GITHUB_HOSTS
        or parsed.username is not None
        or parsed.password is not None
        or port is not None
        or parsed.netloc != parsed.hostname
        or parsed.query
        or parsed.fragment
        or not parsed.path.startswith("/")
        or "\\" in parsed.path
    ):
        raise UpdateNetworkError("GitHub URL is outside the permitted boundary")
    decoded_path = unquote(parsed.path)
    if "\\" in decoded_path or any(character.isspace() for character in decoded_path):
        raise UpdateNetworkError("GitHub URL path is invalid")
    if any(part in {".", ".."} for part in decoded_path.split("/")):
        raise UpdateNetworkError("GitHub URL path is invalid")
    return value


def _validate_asset_redirect_url(value: str) -> str:
    """Validate one ephemeral GitHub asset-CDN URL.

    Unlike API and repository URLs, an asset redirect may contain a signed
    query.  Callers must never persist it or include it in diagnostics.
    """

    if not isinstance(value, str) or not value or len(value) > MAX_URL_CHARS:
        raise UpdateNetworkError("GitHub asset redirect is invalid")
    if not value.isascii() or any(character.isspace() for character in value):
        raise UpdateNetworkError("GitHub asset redirect is invalid")
    try:
        parsed = urlsplit(value)
        port = parsed.port
    except ValueError as error:
        raise UpdateNetworkError("GitHub asset redirect is invalid") from error
    if (
        parsed.scheme != "https"
        or parsed.hostname not in _GITHUB_ASSET_HOSTS
        or parsed.username is not None
        or parsed.password is not None
        or port is not None
        or parsed.netloc != parsed.hostname
        or parsed.fragment
        or not parsed.path.startswith("/")
        or "\\" in parsed.path
    ):
        raise UpdateNetworkError("GitHub asset redirect is outside the permitted boundary")
    decoded_path = unquote(parsed.path)
    if (
        "\\" in decoded_path
        or any(character.isspace() for character in decoded_path)
        or any(part in {".", ".."} for part in decoded_path.split("/"))
        or any(character.isspace() for character in parsed.query)
    ):
        raise UpdateNetworkError("GitHub asset redirect path is invalid")
    return value


def resolve_github_redirect(current_url: str, location: str) -> str:
    """Resolve and validate one explicit GitHub redirect without following it."""

    validate_github_https_url(current_url)
    if not isinstance(location, str) or not location or len(location) > MAX_URL_CHARS:
        raise UpdateNetworkError("GitHub redirect is invalid")
    if any(character.isspace() for character in location):
        raise UpdateNetworkError("GitHub redirect is invalid")
    return validate_github_https_url(urljoin(current_url, location))


def _resolve_download_redirect(
    current_url: str, location: str, policy: UpdatePolicy
) -> str:
    if not isinstance(location, str) or not location or len(location) > MAX_URL_CHARS:
        raise UpdateNetworkError("GitHub asset redirect is invalid")
    if any(character.isspace() for character in location):
        raise UpdateNetworkError("GitHub asset redirect is invalid")
    target = urljoin(current_url, location)
    parsed = urlsplit(target)
    if parsed.hostname in _GITHUB_ASSET_HOSTS:
        return _validate_asset_redirect_url(target)
    if parsed.hostname == "github.com":
        return _validate_policy_url(target, policy, download=True)
    raise UpdateNetworkError("GitHub asset redirect is outside the permitted boundary")


def _policy_api_prefix(policy: UpdatePolicy) -> str:
    return f"/repos/{policy.owner}/{policy.repository}/"


def _validate_policy_url(url: str, policy: UpdatePolicy, *, download: bool) -> str:
    validate_github_https_url(url)
    parsed = urlsplit(url)
    prefix = _policy_api_prefix(policy)
    if parsed.hostname == "api.github.com":
        if not parsed.path.startswith(prefix):
            raise UpdateNetworkError("GitHub URL names another repository")
        return url
    release_prefix = f"/{policy.owner}/{policy.repository}/releases/download/"
    if not download or not parsed.path.startswith(release_prefix):
        raise UpdateNetworkError("GitHub redirect names an unsupported path")
    return url


def _header(headers: Mapping[str, str] | Any, name: str) -> str | None:
    """Return one case-insensitive header, rejecting ambiguous duplicates."""

    try:
        if hasattr(headers, "get_all"):
            raw_values = headers.get_all(name)
            if raw_values is None:
                values = []
            elif isinstance(raw_values, (str, bytes)):
                values = [raw_values]
            else:
                values = list(raw_values)
        else:
            target = name.casefold()
            values = [
                value
                for key, value in headers.items()
                if str(key).casefold() == target
            ]
    except Exception as error:
        raise UpdateNetworkError("response headers are invalid") from error
    if len(values) > 1:
        raise UpdateNetworkError("response contains a duplicate security header")
    if not values:
        return None
    try:
        value = str(values[0])
    except Exception as error:
        raise UpdateNetworkError("response header is invalid") from error
    if (
        len(value) > MAX_URL_CHARS
        or "\x00" in value
        or "\r" in value
        or "\n" in value
    ):
        raise UpdateNetworkError("response header is invalid")
    return value


def _validate_response_framing(headers: Mapping[str, str] | Any) -> None:
    content_length = _header(headers, "Content-Length")
    transfer_encoding = _header(headers, "Transfer-Encoding")
    _header(headers, "Location")
    _header(headers, "Content-Encoding")
    _header(headers, "Content-Type")
    if content_length is not None and transfer_encoding is not None:
        raise UpdateNetworkError("response framing is ambiguous")
    if transfer_encoding is not None and transfer_encoding.casefold() != "chunked":
        raise UpdateNetworkError("response transfer encoding is unsupported")


def _strict_content_length(headers: Mapping[str, str] | Any) -> int | None:
    raw = _header(headers, "Content-Length")
    if raw is None:
        return None
    if not raw or not raw.isascii() or not raw.isdecimal():
        raise UpdateNetworkError("response Content-Length is invalid")
    return int(raw)


def read_bounded(
    response: HttpResponse,
    maximum_bytes: int,
    *,
    cancelled: Callable[[], bool] | None = None,
) -> bytes:
    """Read a response with strict declared and streamed byte ceilings."""

    if isinstance(maximum_bytes, bool) or not isinstance(maximum_bytes, int) or maximum_bytes <= 0:
        raise UpdateNetworkError("response bound is invalid")
    announced = _strict_content_length(response.headers)
    if announced is not None and announced > maximum_bytes:
        raise UpdateNetworkError("response exceeds its byte bound")
    output = bytearray()
    reads = 0
    while reads < MAX_HTTP_READS:
        if cancelled is not None and cancelled():
            raise UpdateCancelledError("update operation was cancelled")
        reads += 1
        chunk = response.read(min(MAX_HTTP_CHUNK_BYTES, maximum_bytes - len(output) + 1))
        if cancelled is not None and cancelled():
            raise UpdateCancelledError("update operation was cancelled")
        if not isinstance(chunk, bytes):
            raise UpdateNetworkError("response returned non-byte content")
        if not chunk:
            break
        output.extend(chunk)
        if len(output) > maximum_bytes:
            raise UpdateNetworkError("response exceeds its byte bound")
    else:
        raise UpdateNetworkError("response exceeded its read-operation bound")
    if announced is not None and len(output) != announced:
        raise UpdateNetworkError("response length does not match Content-Length")
    return bytes(output)


@dataclass(frozen=True, slots=True)
class UpdateCandidate:
    """Immutable identity of one newer GitHub release asset."""

    version: SemanticVersion
    tag: str
    release_id: int
    commit_sha: str
    asset_id: int
    asset_name: str
    asset_size: int
    asset_sha256: str

    def __post_init__(self) -> None:
        if not isinstance(self.version, SemanticVersion):
            raise UpdateMetadataError("candidate version is invalid")
        normalized_version = parse_semver(str(self.version))
        tag_version = parse_semver(self.tag)
        version_parts = (
            self.version.major,
            self.version.minor,
            self.version.patch,
            self.version.prerelease,
            self.version.build,
        )
        if (
            version_parts
            != (
                normalized_version.major,
                normalized_version.minor,
                normalized_version.patch,
                normalized_version.prerelease,
                normalized_version.build,
            )
            or version_parts
            != (
                tag_version.major,
                tag_version.minor,
                tag_version.patch,
                tag_version.prerelease,
                tag_version.build,
            )
            or self.version.prerelease
        ):
            raise UpdateMetadataError("candidate version identity is invalid")
        for value, field in (
            (self.release_id, "candidate.release_id"),
            (self.asset_id, "candidate.asset_id"),
        ):
            if (
                isinstance(value, bool)
                or not isinstance(value, int)
                or not 0 < value <= MAX_GITHUB_ID
            ):
                raise UpdateMetadataError(f"{field} is invalid")
        if not isinstance(self.commit_sha, str) or not _GIT_OBJECT_RE.fullmatch(
            self.commit_sha
        ):
            raise UpdateMetadataError("candidate commit identity is invalid")
        if not isinstance(self.asset_name, str) or not _ASSET_RE.fullmatch(
            self.asset_name
        ):
            raise UpdateMetadataError("candidate asset name is invalid")
        if (
            isinstance(self.asset_size, bool)
            or not isinstance(self.asset_size, int)
            or not 0 < self.asset_size <= DOWNLOAD_HARD_MAX_BYTES
        ):
            raise UpdateMetadataError("candidate asset size is invalid")
        if not isinstance(self.asset_sha256, str) or not _SHA256_RE.fullmatch(
            self.asset_sha256
        ):
            raise UpdateMetadataError("candidate asset digest is invalid")


@dataclass(frozen=True, slots=True)
class UpdateCheckResult:
    """One scheduled check result without raw metadata or URLs."""

    status: UpdateCheckStatus
    candidate: UpdateCandidate | None
    next_check_ms: int


@dataclass(frozen=True, slots=True, repr=False)
class StagedUpdate:
    """Opaque staged archive and its non-authorizing local manifest."""

    candidate: UpdateCandidate
    directory: Path
    archive_path: Path
    manifest_path: Path

    def __repr__(self) -> str:
        return f"StagedUpdate(candidate={self.candidate!r}, paths=[REDACTED])"


@dataclass(frozen=True, slots=True)
class ActivationDecision:
    """Permanent result until an independent verifier is deliberately added."""

    status: ActivationStatus = ActivationStatus.DISABLED_UNANCHORED
    allowed: bool = False
    reason: str = "independent release authenticity verifier is unavailable"


def _candidate_identity(candidate: UpdateCandidate) -> tuple[object, ...]:
    version = candidate.version
    return (
        version.major,
        version.minor,
        version.patch,
        version.prerelease,
        version.build,
        candidate.tag,
        candidate.release_id,
        candidate.commit_sha,
        candidate.asset_id,
        candidate.asset_name,
        candidate.asset_size,
        candidate.asset_sha256,
    )


def _same_candidate(left: UpdateCandidate, right: UpdateCandidate) -> bool:
    return _candidate_identity(left) == _candidate_identity(right)


def _stage_manifest(
    policy: UpdatePolicy, candidate: UpdateCandidate
) -> dict[str, object]:
    return {
        "schema": STAGE_SCHEMA,
        "owner": policy.owner,
        "repository": policy.repository,
        "version": str(candidate.version),
        "tag": candidate.tag,
        "release_id": candidate.release_id,
        "commit_sha": candidate.commit_sha,
        "asset_id": candidate.asset_id,
        "asset_name": candidate.asset_name,
        "asset_size": candidate.asset_size,
        "asset_sha256": candidate.asset_sha256,
        "activation_allowed": False,
        "activation_policy": ActivationStatus.DISABLED_UNANCHORED.value,
    }


def _positive_int(value: object, field: str) -> int:
    if (
        isinstance(value, bool)
        or not isinstance(value, int)
        or not 0 < value <= MAX_GITHUB_ID
    ):
        raise UpdateMetadataError(f"{field} is invalid")
    return value


def _bounded_text(value: object, field: str, maximum: int) -> str:
    if (
        not isinstance(value, str)
        or not value
        or len(value) > maximum
        or "\x00" in value
        or "\r" in value
        or "\n" in value
    ):
        raise UpdateMetadataError(f"{field} is invalid")
    return value


def _duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    output: dict[str, object] = {}
    for key, value in pairs:
        if key in output:
            raise UpdateMetadataError("metadata contains duplicate object members")
        output[key] = value
    return output


def _reject_constant(_value: str) -> None:
    raise UpdateMetadataError("metadata contains a non-JSON number")


def _check_json_depth(value: object) -> None:
    pending: list[tuple[object, int]] = [(value, 1)]
    while pending:
        current, depth = pending.pop()
        if depth > MAX_JSON_DEPTH:
            raise UpdateMetadataError("GitHub metadata nesting is excessive")
        if isinstance(current, dict):
            pending.extend((item, depth + 1) for item in current.values())
        elif isinstance(current, list):
            pending.extend((item, depth + 1) for item in current)


def _strict_json(payload: bytes) -> object:
    try:
        value = json.loads(
            payload.decode("utf-8"),
            object_pairs_hook=_duplicate_keys,
            parse_constant=_reject_constant,
        )
    except (UnicodeDecodeError, ValueError, RecursionError) as error:
        raise UpdateMetadataError("GitHub metadata is invalid JSON") from error
    _check_json_depth(value)
    return value


def validate_archive_member(name: str) -> PurePosixPath:
    """Validate one ZIP member as a relative, portable, non-traversing path."""

    if not isinstance(name, str):
        raise UpdateArchiveError("archive member path is invalid")
    try:
        encoded_name = name.encode("utf-8", "strict")
    except UnicodeEncodeError as error:
        raise UpdateArchiveError("archive member path is invalid") from error
    if (
        not name
        or len(encoded_name) > 1_024
        or "\x00" in name
        or any(ord(character) < 0x20 for character in name)
        or "\\" in name
        or name.startswith("/")
    ):
        raise UpdateArchiveError("archive member path is invalid")
    trimmed = name[:-1] if name.endswith("/") else name
    if not trimmed:
        raise UpdateArchiveError("archive member path is invalid")
    raw_parts = trimmed.split("/")
    if any(part in {"", ".", ".."} for part in raw_parts):
        raise UpdateArchiveError("archive member path is invalid")
    path = PurePosixPath(trimmed)
    if path.is_absolute() or any(part in {"", ".", ".."} for part in path.parts):
        raise UpdateArchiveError("archive member path is invalid")
    reserved = {"con", "prn", "aux", "nul"}
    reserved.update(f"com{number}" for number in range(1, 10))
    reserved.update(f"lpt{number}" for number in range(1, 10))
    for part in path.parts:
        if (
            ":" in part
            or part.endswith((".", " "))
            or part.split(".", 1)[0].casefold() in reserved
        ):
            raise UpdateArchiveError("archive member path is invalid")
    return path


def validate_zip_archive(path: Path | str, policy: UpdatePolicy) -> None:
    """Inspect ZIP metadata without extracting any archive member."""

    if not isinstance(policy, UpdatePolicy):
        raise UpdateArchiveError("archive validation policy is invalid")
    try:
        archive_path = Path(path)
    except (TypeError, ValueError) as error:
        raise UpdateArchiveError("release archive path is invalid") from error
    descriptor: int | None = None
    try:
        before = os.lstat(archive_path)
        if (
            not stat.S_ISREG(before.st_mode)
            or stat.S_ISLNK(before.st_mode)
            or _is_reparse(before)
            or getattr(before, "st_nlink", 1) != 1
        ):
            raise UpdateArchiveError("release archive path is unsafe")
        flags = (
            os.O_RDONLY
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_CLOEXEC", 0)
        )
        descriptor = os.open(archive_path, flags)
        opened = os.fstat(descriptor)
        current = os.lstat(archive_path)
        if (
            not stat.S_ISREG(opened.st_mode)
            or _is_reparse(opened)
            or opened.st_size <= 0
            or opened.st_size > policy.max_download_bytes
            or not stat.S_ISREG(current.st_mode)
            or stat.S_ISLNK(current.st_mode)
            or _is_reparse(current)
            or not os.path.samestat(opened, current)
            or not os.path.samestat(before, opened)
        ):
            raise UpdateArchiveError("release archive changed while it was opened")
        stream = os.fdopen(descriptor, "rb")
        descriptor = None
        with stream, zipfile.ZipFile(stream, "r") as archive:
            members = archive.infolist()
            if not members or len(members) > policy.max_archive_files:
                raise UpdateArchiveError("archive member count is invalid")
            seen: set[str] = set()
            expanded = 0
            for member in members:
                normalized = validate_archive_member(member.filename).as_posix()
                key = unicodedata.normalize("NFC", normalized).casefold()
                if key in seen:
                    raise UpdateArchiveError("archive has duplicate portable paths")
                seen.add(key)
                if member.flag_bits & 0x1:
                    raise UpdateArchiveError("encrypted archive members are forbidden")
                mode = (member.external_attr >> 16) & 0xFFFF
                kind = stat.S_IFMT(mode)
                if kind not in {0, stat.S_IFREG, stat.S_IFDIR}:
                    raise UpdateArchiveError("archive links and special files are forbidden")
                if (member.is_dir() and kind == stat.S_IFREG) or (
                    not member.is_dir() and kind == stat.S_IFDIR
                ):
                    raise UpdateArchiveError("archive member type is inconsistent")
                if member.file_size < 0 or member.file_size > policy.max_archive_member_bytes:
                    raise UpdateArchiveError("archive member exceeds its byte bound")
                if member.compress_size < 0 or member.compress_size > opened.st_size:
                    raise UpdateArchiveError("archive member encoding is invalid")
                expanded += member.file_size
                if expanded > policy.max_archive_expanded_bytes:
                    raise UpdateArchiveError("archive expansion exceeds its byte bound")
    except UpdateArchiveError:
        raise
    except (OSError, zipfile.BadZipFile, zipfile.LargeZipFile) as error:
        raise UpdateArchiveError("release asset is not a valid ZIP archive") from error
    finally:
        if descriptor is not None:
            os.close(descriptor)


def _is_reparse(metadata: os.stat_result) -> bool:
    attributes = getattr(metadata, "st_file_attributes", 0)
    marker = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    return bool(attributes & marker)


def _validate_private_file_metadata(
    metadata: os.stat_result, *, purpose: str
) -> None:
    if (
        not stat.S_ISREG(metadata.st_mode)
        or stat.S_ISLNK(metadata.st_mode)
        or _is_reparse(metadata)
    ):
        raise UpdatePolicyError(f"{purpose} is not a safe regular file")
    if getattr(metadata, "st_nlink", 1) != 1:
        raise UpdatePolicyError(f"{purpose} has an unsafe link count")
    if os.name != "nt" and stat.S_IMODE(metadata.st_mode) & 0o077:
        raise UpdatePolicyError(f"{purpose} must be private")


def _verify_opened_path(path: Path, descriptor: int, *, purpose: str) -> os.stat_result:
    opened = os.fstat(descriptor)
    current = os.lstat(path)
    _validate_private_file_metadata(opened, purpose=purpose)
    _validate_private_file_metadata(current, purpose=purpose)
    if not os.path.samestat(opened, current):
        raise UpdatePolicyError(f"{purpose} changed while it was opened")
    return opened


class _ProcessLock:
    def __init__(self, path: Path) -> None:
        self._path = path
        self._descriptor: int | None = None

    def __enter__(self) -> _ProcessLock:
        flags = (
            os.O_RDWR
            | os.O_CREAT
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_CLOEXEC", 0)
        )
        descriptor: int | None = None
        try:
            try:
                before = os.lstat(self._path)
            except FileNotFoundError:
                before = None
            else:
                _validate_private_file_metadata(before, purpose="updater lock")
            descriptor = os.open(self._path, flags, 0o600)
            metadata = _verify_opened_path(
                self._path, descriptor, purpose="updater lock"
            )
            if before is not None and not os.path.samestat(before, metadata):
                raise UpdatePolicyError("updater lock changed while it was opened")
            if metadata.st_size == 0:
                _write_all(descriptor, b"\0")
                os.fsync(descriptor)
            elif metadata.st_size != 1:
                raise UpdatePolicyError("updater lock has an invalid size")
            os.lseek(descriptor, 0, os.SEEK_SET)
            self._lock_descriptor(descriptor)
            _verify_opened_path(self._path, descriptor, purpose="updater lock")
        except UpdateError:
            if descriptor is not None:
                os.close(descriptor)
            raise
        except OSError as error:
            if descriptor is not None:
                os.close(descriptor)
            raise UpdateLockUnavailable("updater lock is unavailable") from error
        self._descriptor = descriptor
        return self

    @staticmethod
    def _lock_descriptor(descriptor: int) -> None:
        if os.name == "nt":
            import msvcrt

            try:
                msvcrt.locking(descriptor, msvcrt.LK_NBLCK, 1)
            except OSError as error:
                raise UpdateLockUnavailable("another updater owns the lock") from error
            return
        import fcntl

        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as error:
            raise UpdateLockUnavailable("another updater owns the lock") from error

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        descriptor = self._descriptor
        self._descriptor = None
        if descriptor is None:
            return
        try:
            if os.name == "nt":
                import msvcrt

                os.lseek(descriptor, 0, os.SEEK_SET)
                msvcrt.locking(descriptor, msvcrt.LK_UNLCK, 1)
            else:
                import fcntl

                fcntl.flock(descriptor, fcntl.LOCK_UN)
        finally:
            os.close(descriptor)


def _ensure_private_directory(path: Path) -> None:
    if not path.is_absolute():
        raise UpdatePolicyError("updater state directory must be absolute")
    try:
        current = Path(path.anchor)
        parts = path.parts[1:]
        for part in parts:
            current /= part
            try:
                current.mkdir(mode=0o700)
            except FileExistsError:
                pass
            metadata = os.lstat(current)
            if (
                not stat.S_ISDIR(metadata.st_mode)
                or stat.S_ISLNK(metadata.st_mode)
                or _is_reparse(metadata)
            ):
                raise UpdatePolicyError("updater directory ancestry is unsafe")
        metadata = os.lstat(path)
    except FileNotFoundError:
        raise
    except UpdateError:
        raise
    except OSError as error:
        raise UpdatePolicyError("updater state directory is unavailable") from error
    if (
        not stat.S_ISDIR(metadata.st_mode)
        or stat.S_ISLNK(metadata.st_mode)
        or _is_reparse(metadata)
    ):
        raise UpdatePolicyError("updater state directory is unsafe")
    if os.name != "nt" and stat.S_IMODE(metadata.st_mode) & 0o077:
        raise UpdatePolicyError("updater state directory must be private")


def _write_all(descriptor: int, payload: bytes) -> None:
    offset = 0
    while offset < len(payload):
        written = os.write(descriptor, payload[offset:])
        if written <= 0:
            raise OSError("short write")
        offset += written


def _sync_directory(path: Path) -> None:
    if os.name == "nt":
        # Python's standard library does not expose a durable directory flush
        # on Windows.  Files themselves are still flushed before publication.
        return
    flags = (
        os.O_RDONLY
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    descriptor: int | None = None
    try:
        descriptor = os.open(path, flags)
        metadata = os.fstat(descriptor)
        if not stat.S_ISDIR(metadata.st_mode):
            raise UpdatePolicyError("updater state parent is unsafe")
        os.fsync(descriptor)
    except OSError as error:
        if error.errno in {errno.EBADF, errno.EINVAL, errno.ENOTSUP}:
            return
        raise UpdatePolicyError("updater state parent could not be flushed") from error
    finally:
        if descriptor is not None:
            os.close(descriptor)


def _validate_replace_target(path: Path, *, purpose: str) -> None:
    try:
        metadata = os.lstat(path)
    except FileNotFoundError:
        return
    except OSError as error:
        raise UpdatePolicyError(f"{purpose} target is unavailable") from error
    _validate_private_file_metadata(metadata, purpose=purpose)


def _atomic_json(path: Path, value: Mapping[str, object]) -> None:
    payload = (
        json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"))
        + "\n"
    ).encode("ascii")
    _validate_replace_target(path, purpose="updater state")
    temporary: Path | None = None
    descriptor: int | None = None
    try:
        descriptor, raw_temporary = tempfile.mkstemp(
            prefix=f".{path.name}.", suffix=".tmp", dir=path.parent
        )
        temporary = Path(raw_temporary)
        os.chmod(temporary, 0o600)
        _verify_opened_path(temporary, descriptor, purpose="updater temporary state")
        _write_all(descriptor, payload)
        os.fsync(descriptor)
        os.close(descriptor)
        descriptor = None
        _validate_replace_target(path, purpose="updater state")
        os.replace(temporary, path)
        temporary = None
        _sync_directory(path.parent)
    except UpdateError:
        raise
    except OSError as error:
        raise UpdatePolicyError("updater state could not be committed") from error
    finally:
        if descriptor is not None:
            os.close(descriptor)
        if temporary is not None:
            try:
                temporary.unlink()
            except FileNotFoundError:
                pass


def _read_private_file(path: Path, maximum_bytes: int, *, purpose: str) -> bytes:
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    descriptor: int | None = None
    try:
        descriptor = os.open(path, flags)
        metadata = _verify_opened_path(path, descriptor, purpose=purpose)
        if metadata.st_size < 0 or metadata.st_size > maximum_bytes:
            raise UpdatePolicyError(f"{purpose} is oversized")
        output = bytearray()
        while len(output) <= maximum_bytes:
            chunk = os.read(
                descriptor,
                min(MAX_HTTP_CHUNK_BYTES, maximum_bytes - len(output) + 1),
            )
            if not chunk:
                break
            output.extend(chunk)
        after = _verify_opened_path(path, descriptor, purpose=purpose)
        if len(output) > maximum_bytes or len(output) != after.st_size:
            raise UpdatePolicyError(f"{purpose} changed while it was read")
        return bytes(output)
    except FileNotFoundError:
        raise
    except UpdateError:
        raise
    except OSError as error:
        raise UpdatePolicyError(f"{purpose} is unreadable") from error
    finally:
        if descriptor is not None:
            os.close(descriptor)


def _hash_private_file(
    path: Path, expected_size: int, *, purpose: str
) -> tuple[int, str]:
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    descriptor: int | None = None
    try:
        descriptor = os.open(path, flags)
        metadata = _verify_opened_path(path, descriptor, purpose=purpose)
        if metadata.st_size != expected_size:
            raise UpdatePolicyError(f"{purpose} size is inconsistent")
        digest = hashlib.sha256()
        received = 0
        while received <= expected_size:
            chunk = os.read(
                descriptor,
                min(MAX_HTTP_CHUNK_BYTES, expected_size - received + 1),
            )
            if not chunk:
                break
            received += len(chunk)
            if received > expected_size:
                raise UpdatePolicyError(f"{purpose} size is inconsistent")
            digest.update(chunk)
        after = _verify_opened_path(path, descriptor, purpose=purpose)
        if received != expected_size or after.st_size != expected_size:
            raise UpdatePolicyError(f"{purpose} changed while it was read")
        return received, digest.hexdigest()
    except UpdateError:
        raise
    except OSError as error:
        raise UpdatePolicyError(f"{purpose} is unreadable") from error
    finally:
        if descriptor is not None:
            os.close(descriptor)


def _read_schedule(path: Path) -> tuple[int, int]:
    try:
        payload = _read_private_file(path, 16 * 1024, purpose="update schedule")
    except FileNotFoundError:
        return 0, 0
    value = _strict_json(payload)
    if not isinstance(value, dict) or set(value) != {
        "schema",
        "failure_count",
        "next_check_ms",
    }:
        raise UpdatePolicyError("update schedule is malformed")
    if value["schema"] != SCHEDULE_SCHEMA:
        raise UpdatePolicyError("update schedule schema is unsupported")
    failure_count = value["failure_count"]
    next_check_ms = value["next_check_ms"]
    if (
        isinstance(failure_count, bool)
        or not isinstance(failure_count, int)
        or not 0 <= failure_count <= 63
        or isinstance(next_check_ms, bool)
        or not isinstance(next_check_ms, int)
        or not 0 <= next_check_ms <= MAX_TIMESTAMP_MS
    ):
        raise UpdatePolicyError("update schedule is malformed")
    return failure_count, next_check_ms


class GitHubUpdater:
    """Scheduled immutable-release checker and opaque ZIP stager."""

    def __init__(
        self,
        policy: UpdatePolicy,
        *,
        transport: HttpTransport | None = None,
        clock_ms: Callable[[], int] | None = None,
    ) -> None:
        if not isinstance(policy, UpdatePolicy):
            raise UpdatePolicyError("policy must be an UpdatePolicy")
        self.policy = policy
        self._transport = transport or _StdlibTransport()
        self._clock_ms = clock_ms or (lambda: time.time_ns() // 1_000_000)
        self._cancelled = threading.Event()

    @property
    def activation_status(self) -> ActivationDecision:
        """Return the unconditional no-activation policy decision."""

        return ActivationDecision()

    def cancel(self) -> None:
        """Request cooperative shutdown without opening any activation path."""

        self._cancelled.set()

    def _ensure_running(self) -> None:
        if self._cancelled.is_set():
            raise UpdateCancelledError("update operation was cancelled")

    def check_for_update(self, *, force: bool = False) -> UpdateCheckResult:
        """Perform one due release check and durably update its retry schedule."""

        if not isinstance(force, bool):
            raise UpdatePolicyError("force must be a boolean")
        self._ensure_running()
        state_root = Path(self.policy.state_directory)
        _ensure_private_directory(state_root)
        with _ProcessLock(state_root / LOCK_FILE):
            failure_count, next_check_ms = _read_schedule(state_root / SCHEDULE_FILE)
            now_ms = self._now_ms()
            if not force and now_ms < next_check_ms:
                return UpdateCheckResult(UpdateCheckStatus.NOT_DUE, None, next_check_ms)
            try:
                release = self._fetch_json(self._latest_release_url())
                candidate = self._candidate_from_release(release)
            except UpdateCancelledError:
                raise
            except UpdateError:
                failure_count = min(failure_count + 1, 63)
                exponent = min(failure_count - 1, 30)
                delay = min(
                    self.policy.backoff_base_ms * (1 << exponent),
                    self.policy.backoff_max_ms,
                )
                retry_at = min(now_ms + delay, MAX_TIMESTAMP_MS)
                _atomic_json(
                    state_root / SCHEDULE_FILE,
                    {
                        "schema": SCHEDULE_SCHEMA,
                        "failure_count": failure_count,
                        "next_check_ms": retry_at,
                    },
                )
                raise
            self._ensure_running()
            next_check_ms = min(
                now_ms + self.policy.check_interval_ms, MAX_TIMESTAMP_MS
            )
            _atomic_json(
                state_root / SCHEDULE_FILE,
                {
                    "schema": SCHEDULE_SCHEMA,
                    "failure_count": 0,
                    "next_check_ms": next_check_ms,
                },
            )
            if candidate.version <= self.policy.current_version:
                return UpdateCheckResult(UpdateCheckStatus.CURRENT, None, next_check_ms)
            return UpdateCheckResult(
                UpdateCheckStatus.UPDATE_AVAILABLE, candidate, next_check_ms
            )

    def download_and_stage(self, candidate: UpdateCandidate) -> StagedUpdate:
        """Revalidate, download, inspect, and atomically stage one opaque ZIP."""

        self._ensure_running()
        if not isinstance(candidate, UpdateCandidate):
            raise UpdateMetadataError("candidate is invalid")
        if candidate.version <= self.policy.current_version:
            raise UpdateMetadataError("candidate does not advance current SemVer")
        if (
            candidate.asset_name != self.policy.asset_name
            or candidate.asset_size > self.policy.max_download_bytes
        ):
            raise UpdateMetadataError("candidate violates the local update policy")
        state_root = Path(self.policy.state_directory)
        _ensure_private_directory(state_root)
        with _ProcessLock(state_root / LOCK_FILE):
            self._ensure_running()
            release = self._fetch_json(self._release_url(candidate.release_id))
            observed = self._candidate_from_release(release)
            self._ensure_running()
            if not _same_candidate(observed, candidate):
                raise UpdateMetadataError("release identity changed before download")
            return self._stage_candidate(observed, state_root)

    def _now_ms(self) -> int:
        value = self._clock_ms()
        if (
            isinstance(value, bool)
            or not isinstance(value, int)
            or not 0 <= value <= MAX_TIMESTAMP_MS
        ):
            raise UpdatePolicyError("clock returned an invalid timestamp")
        return value

    def _latest_release_url(self) -> str:
        return (
            f"https://api.github.com/repos/{self.policy.owner}/"
            f"{self.policy.repository}/releases/latest"
        )

    def _release_url(self, release_id: int) -> str:
        return (
            f"https://api.github.com/repos/{self.policy.owner}/"
            f"{self.policy.repository}/releases/{release_id}"
        )

    def _asset_url(self, asset_id: int) -> str:
        return (
            f"https://api.github.com/repos/{self.policy.owner}/"
            f"{self.policy.repository}/releases/assets/{asset_id}"
        )

    def _request(self, url: str, *, download: bool) -> tuple[HttpResponse, str]:
        self._ensure_running()
        current = _validate_policy_url(url, self.policy, download=download)
        for redirect_count in range(self.policy.max_redirects + 1):
            self._ensure_running()
            parsed = urlsplit(current)
            headers = {
                "Accept": (
                    "application/octet-stream"
                    if download
                    else "application/vnd.github+json"
                ),
                "Accept-Encoding": "identity",
                "User-Agent": "Wobbegong-Local-Updater/0",
                "X-GitHub-Api-Version": "2022-11-28",
                "Host": parsed.hostname or "",
            }
            try:
                response = self._transport(
                    HttpRequest(current, headers, self.policy.request_timeout_seconds)
                )
            except UpdateError:
                raise
            except Exception:
                # In particular, do not chain an injected transport exception:
                # it might contain an ephemeral signed asset URL.
                raise UpdateNetworkError("GitHub request failed") from None
            if self._cancelled.is_set():
                _close_response(response)
                raise UpdateCancelledError("update operation was cancelled")
            if not callable(getattr(response, "read", None)) or not callable(
                getattr(response, "close", None)
            ):
                raise UpdateNetworkError("GitHub transport returned an invalid response")
            try:
                status = getattr(response, "status", None)
                if isinstance(status, bool) or not isinstance(status, int):
                    raise UpdateNetworkError("GitHub returned an invalid status")
                response_headers = response.headers
                _validate_response_framing(response_headers)
                if status in _REDIRECT_STATUSES:
                    location = _header(response_headers, "Location")
                    if (
                        not download
                        or status != 302
                        or location is None
                        or redirect_count >= self.policy.max_redirects
                        or parsed.hostname in _GITHUB_ASSET_HOSTS
                    ):
                        raise UpdateNetworkError("GitHub redirect policy was exceeded")
                    redirected = _resolve_download_redirect(
                        current, location, self.policy
                    )
                    redirected_host = urlsplit(redirected).hostname
                    if parsed.hostname == "github.com" and redirected_host == "github.com":
                        raise UpdateNetworkError("GitHub redirect policy was exceeded")
                    current = redirected
                    _close_response(response)
                    continue
                if status != 200:
                    raise UpdateNetworkError("GitHub returned an unexpected status")
                encoding = _header(response_headers, "Content-Encoding")
                if encoding is not None and encoding.casefold() not in {"", "identity"}:
                    raise UpdateNetworkError("compressed HTTP responses are forbidden")
            except Exception:
                _close_response(response)
                raise
            return response, current
        raise UpdateNetworkError("GitHub redirect policy was exceeded")

    def _fetch_json(self, url: str) -> Mapping[str, object]:
        response, _final_url = self._request(url, download=False)
        try:
            payload = read_bounded(
                response,
                METADATA_MAX_BYTES,
                cancelled=self._cancelled.is_set,
            )
        finally:
            _close_response(response)
        value = _strict_json(payload)
        if not isinstance(value, dict):
            raise UpdateMetadataError("GitHub metadata must be an object")
        return value

    def _resolve_tag_commit(self, tag: str) -> str:
        encoded_tag = quote(tag, safe="")
        reference_url = (
            f"https://api.github.com/repos/{self.policy.owner}/"
            f"{self.policy.repository}/git/ref/tags/{encoded_tag}"
        )
        value = self._fetch_json(reference_url)
        object_value = value.get("object")
        for _depth in range(4):
            if not isinstance(object_value, Mapping):
                raise UpdateMetadataError("release tag object is invalid")
            kind = object_value.get("type")
            sha = object_value.get("sha")
            if not isinstance(sha, str) or not _GIT_OBJECT_RE.fullmatch(sha):
                raise UpdateMetadataError("release tag object identity is invalid")
            if kind == "commit":
                return sha
            if kind != "tag":
                raise UpdateMetadataError("release tag does not resolve to a commit")
            tag_url = (
                f"https://api.github.com/repos/{self.policy.owner}/"
                f"{self.policy.repository}/git/tags/{sha}"
            )
            nested = self._fetch_json(tag_url)
            object_value = nested.get("object")
        raise UpdateMetadataError("release tag indirection is excessive")

    def _candidate_from_release(
        self, release: Mapping[str, object]
    ) -> UpdateCandidate:
        if release.get("immutable") is not True:
            raise UpdateMetadataError("release is not immutable")
        if release.get("draft") is not False or release.get("prerelease") is not False:
            raise UpdateMetadataError("draft and prerelease updates are forbidden")
        release_id = _positive_int(release.get("id"), "release.id")
        tag = _bounded_text(release.get("tag_name"), "release.tag_name", MAX_TAG_CHARS)
        if release.get("url") != self._release_url(release_id):
            raise UpdateMetadataError("release API identity is inconsistent")
        version = parse_semver(tag)
        if version.prerelease:
            raise UpdateMetadataError("prerelease SemVer updates are forbidden")
        expected_html_url = (
            f"https://github.com/{self.policy.owner}/{self.policy.repository}/"
            f"releases/tag/{quote(tag, safe='')}"
        )
        if release.get("html_url") != expected_html_url:
            raise UpdateMetadataError("release browser identity is inconsistent")
        assets = release.get("assets")
        if not isinstance(assets, list) or not assets or len(assets) > MAX_ASSETS:
            raise UpdateMetadataError("release assets are invalid")
        matching = [
            item
            for item in assets
            if isinstance(item, Mapping) and item.get("name") == self.policy.asset_name
        ]
        if len(matching) != 1:
            raise UpdateMetadataError("release must contain exactly one selected asset")
        asset = matching[0]
        if asset.get("state") != "uploaded":
            raise UpdateMetadataError("release asset is not uploaded")
        asset_id = _positive_int(asset.get("id"), "asset.id")
        asset_size = _positive_int(asset.get("size"), "asset.size")
        if asset_size > self.policy.max_download_bytes:
            raise UpdateMetadataError("release asset exceeds the download bound")
        digest = asset.get("digest")
        if not isinstance(digest, str) or not digest.startswith("sha256:"):
            raise UpdateMetadataError("release asset lacks a SHA-256 digest")
        asset_sha256 = digest[7:]
        if not _SHA256_RE.fullmatch(asset_sha256):
            raise UpdateMetadataError("release asset digest is invalid")
        expected_asset_url = self._asset_url(asset_id)
        if asset.get("url") != expected_asset_url:
            raise UpdateMetadataError("release asset API identity is inconsistent")
        browser_url = asset.get("browser_download_url")
        if not isinstance(browser_url, str):
            raise UpdateMetadataError("release asset download identity is absent")
        _validate_policy_url(browser_url, self.policy, download=True)
        expected_browser_url = (
            f"https://github.com/{self.policy.owner}/{self.policy.repository}/"
            f"releases/download/{quote(tag, safe='')}/"
            f"{quote(self.policy.asset_name, safe='')}"
        )
        if browser_url != expected_browser_url:
            raise UpdateMetadataError("release asset browser identity is inconsistent")
        commit_sha = self._resolve_tag_commit(tag)
        return UpdateCandidate(
            version=version,
            tag=tag,
            release_id=release_id,
            commit_sha=commit_sha,
            asset_id=asset_id,
            asset_name=self.policy.asset_name,
            asset_size=asset_size,
            asset_sha256=asset_sha256,
        )

    def _stage_candidate(self, candidate: UpdateCandidate, state_root: Path) -> StagedUpdate:
        self._ensure_running()
        stages = state_root / "staged"
        _ensure_private_directory(stages)
        final_name = (
            f"v{candidate.version}-r{candidate.release_id}-"
            f"a{candidate.asset_id}-{candidate.commit_sha[:16]}"
        )
        final_directory = stages / final_name
        if os.path.lexists(final_directory):
            return self._existing_stage(candidate, final_directory)
        temporary = Path(tempfile.mkdtemp(prefix=".incoming-", dir=stages))
        _ensure_private_directory(temporary)
        archive_path = temporary / candidate.asset_name
        manifest_path = temporary / STAGE_MANIFEST_FILE
        try:
            self._download_asset(candidate, archive_path)
            self._ensure_running()
            validate_zip_archive(archive_path, self.policy)
            self._ensure_running()
            _atomic_json(manifest_path, _stage_manifest(self.policy, candidate))
            _sync_directory(temporary)
            self._ensure_running()
            if os.path.lexists(final_directory):
                raise UpdatePolicyError("staged release target appeared unexpectedly")
            os.rename(temporary, final_directory)
            _sync_directory(stages)
        except Exception:
            shutil.rmtree(temporary, ignore_errors=True)
            raise
        return StagedUpdate(
            candidate,
            final_directory,
            final_directory / candidate.asset_name,
            final_directory / STAGE_MANIFEST_FILE,
        )

    def _existing_stage(
        self, candidate: UpdateCandidate, directory: Path
    ) -> StagedUpdate:
        try:
            metadata = os.lstat(directory)
            if (
                not stat.S_ISDIR(metadata.st_mode)
                or stat.S_ISLNK(metadata.st_mode)
                or _is_reparse(metadata)
                or (os.name != "nt" and stat.S_IMODE(metadata.st_mode) & 0o077)
            ):
                raise UpdatePolicyError("existing staged release is unsafe")
            names = {entry.name for entry in os.scandir(directory)}
        except UpdateError:
            raise
        except OSError as error:
            raise UpdatePolicyError("existing staged release is unreadable") from error
        expected_names = {candidate.asset_name, STAGE_MANIFEST_FILE}
        if names != expected_names:
            raise UpdatePolicyError("existing staged release contents are inconsistent")
        manifest_path = directory / STAGE_MANIFEST_FILE
        archive_path = directory / candidate.asset_name
        manifest_payload = _read_private_file(
            manifest_path, 64 * 1024, purpose="staged update manifest"
        )
        manifest = _strict_json(manifest_payload)
        if manifest != _stage_manifest(self.policy, candidate):
            raise UpdatePolicyError("existing staged release identity is inconsistent")
        size, digest = _hash_private_file(
            archive_path,
            candidate.asset_size,
            purpose="staged update archive",
        )
        if size != candidate.asset_size or digest != candidate.asset_sha256:
            raise UpdatePolicyError("existing staged release digest is inconsistent")
        validate_zip_archive(archive_path, self.policy)
        return StagedUpdate(candidate, directory, archive_path, manifest_path)

    def _download_asset(self, candidate: UpdateCandidate, path: Path) -> None:
        response, _final_url = self._request(
            self._asset_url(candidate.asset_id), download=True
        )
        descriptor: int | None = None
        try:
            content_type = (_header(response.headers, "Content-Type") or "").lower()
            if "json" in content_type:
                raise UpdateDownloadError("asset endpoint returned metadata, not bytes")
            announced = _strict_content_length(response.headers)
            if announced is not None and announced != candidate.asset_size:
                raise UpdateDownloadError("asset Content-Length changed")
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
            descriptor = os.open(path, flags, 0o600)
            digest = hashlib.sha256()
            received = 0
            reads = 0
            while reads < MAX_HTTP_READS:
                self._ensure_running()
                reads += 1
                chunk = response.read(
                    min(MAX_HTTP_CHUNK_BYTES, candidate.asset_size - received + 1)
                )
                self._ensure_running()
                if not isinstance(chunk, bytes):
                    raise UpdateDownloadError("asset response returned non-byte content")
                if not chunk:
                    break
                received += len(chunk)
                if received > candidate.asset_size:
                    raise UpdateDownloadError("asset exceeded its immutable size")
                digest.update(chunk)
                _write_all(descriptor, chunk)
            else:
                raise UpdateDownloadError("asset exceeded its read-operation bound")
            if received != candidate.asset_size:
                raise UpdateDownloadError("asset size changed during download")
            if digest.hexdigest() != candidate.asset_sha256:
                raise UpdateDownloadError("asset SHA-256 digest mismatch")
            os.fsync(descriptor)
        except UpdateError:
            raise
        except OSError:
            raise UpdateDownloadError("asset could not be staged") from None
        except Exception:
            raise UpdateDownloadError("asset download failed") from None
        finally:
            _close_response(response)
            if descriptor is not None:
                os.close(descriptor)
