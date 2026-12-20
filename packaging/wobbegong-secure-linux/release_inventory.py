"""Bind Linux staging to one build archive and its exact CycloneDX sidecar."""

from dataclasses import dataclass
import gzip
import hashlib
import io
import json
from pathlib import Path
import re
import tarfile
import zlib

from build import BINARIES
from package_manifest import (
    LINUX_ARCHIVE_FILES, MAX_INSTALL_ARCHIVE_BYTES, MAX_INSTALL_UNPACKED_BYTES,
    MAX_INVENTORY_BYTES, read_bounded, unique_fields,
)
from packaged_ui import UI_FILES


SCOPE = "Cargo build packages, shipped files, embedded UI, and direct native imports"
TARGET = "x86_64-unknown-linux-gnu"
BUILD_HOME_PATH = re.compile(rb"/(?:home|Users)/[^/\x00\r\n]+/")
PROGRAMS = {f"bin/{name}" for name in BINARIES}


@dataclass(frozen=True)
class BuildInventory:
    payload: dict[str, bytes]
    manifest: dict
    notices: bytes
    sbom_bytes: bytes
    archive_identity: dict
    scope: str


def _check(condition, message):
    if not condition:
        raise ValueError(message)


def _json(raw):
    value = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_fields)
    _check(isinstance(value, dict), "Expected a JSON object")
    # Check decoded strings too, including JSON-escaped slashes.
    _check(not BUILD_HOME_PATH.search(json.dumps(value, allow_nan=False).encode()),
           "Build metadata contains an absolute home path")
    return value


def _unpack(snapshot, prefix):
    # Bound decompression including tar extension headers. Only return bytes,
    # never unpack paths or follow links supplied by a build.
    with gzip.GzipFile(fileobj=io.BytesIO(snapshot)) as compressed:
        raw = compressed.read(MAX_INSTALL_UNPACKED_BYTES + 1)
    _check(len(raw) <= MAX_INSTALL_UNPACKED_BYTES, "Linux archive exceeds the unpacked size limit")
    allowed = {f"{prefix}/{name}": name for name in LINUX_ARCHIVE_FILES}
    files = {}
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:", ignore_zeros=True) as package:
        for member in package:
            name = allowed.get(member.name)
            _check(name and name not in files and member.isreg() and not member.issparse()
                   and 0 < member.size <= len(raw), "Unexpected or duplicate Linux archive member")
            files[name] = package.extractfile(member).read()
            _check(not BUILD_HOME_PATH.search(files[name]),
                   "Build contains an absolute home path. Remap build paths before publishing.")
    _check(files.keys() == LINUX_ARCHIVE_FILES, "Incomplete Linux archive")
    return files


def _manifest(files, commit):
    manifest = _json(files["build.json"])
    _check(manifest["source_commit"] == commit and manifest["architecture"] == "x86_64"
           and manifest.get("rust_target", TARGET) == TARGET
           and manifest["embedded_source_commit"] is True
           and manifest["experimental_remote"] is False and manifest["pinned_remote_relays"] is True
           and manifest["rustc"].startswith("rustc ")
           and not {"release_version", "package_release"}.intersection(manifest),
           "Unexpected Linux build metadata")
    glibc = manifest["elf_glibc_minimum"]
    _check(re.fullmatch(r"2\.[0-9]{1,3}(?:\.[0-9]{1,3})?", glibc)
           and tuple(map(int, glibc.split("."))) <= (2, 39, 0), "Expected glibc 2.39 or older")
    sums = "".join(f"{hashlib.sha256(files[name]).hexdigest()}  {name}\n" for name in sorted(PROGRAMS))
    _check(files["SHA256SUMS"] == sums.encode(), "Build executable checksums differ")
    _check(all(commit.encode() in files[name] for name in PROGRAMS),
           "Build executable is missing the source commit")
    return manifest


def _properties(entry):
    return unique_fields((row["name"], row["value"]) for row in entry["properties"])


def _digest(component):
    (item,) = component["hashes"]
    _check(item["alg"] == "SHA-256" and re.fullmatch("[0-9a-f]{64}", item["content"]),
           "Expected a single SHA-256 digest")
    return item["content"]


def _check_inventory(document, identity, commit, files):
    meta = document["metadata"]
    root = meta["component"]
    ref = "artifact:" + identity["name"]
    _check(document["bomFormat"] == "CycloneDX" and document["specVersion"] == "1.6"
           and type(document["version"]) is int and document["version"] == 1
           and meta["lifecycles"] == [{"phase": "build"}]
           and root["type"] == "file" and root["name"] == identity["name"]
           and root["bom-ref"] == ref and _digest(root) == identity["sha256"],
           "Inventory does not identify this build archive")
    props = _properties(meta)
    _check(props["wobbegong:source-commit"] == commit and props["wobbegong:tracked-source-modified"] == "false"
           and props["wobbegong:scope"] == SCOPE
           and document["compositions"] == [{"aggregate": "incomplete", "assemblies": [ref]}],
           "Inventory must describe a clean source commit with the original incomplete scope")

    packaged = {}
    embedded = {}
    for entry in root["components"]:
        name = entry["name"]
        role = _properties(entry)["wobbegong:file-role"]
        if role == "packaged-file":
            target, prefix = packaged, "payload:"
        elif role == "embedded-ui":
            target, prefix = embedded, "ui:"
        else:
            raise ValueError("Unknown inventory file role")
        _check(entry["type"] == "file" and entry["bom-ref"] == prefix + name and name not in target,
               "Duplicate or inconsistent inventory file")
        target[name] = _digest(entry)
    _check(packaged == {name: hashlib.sha256(data).hexdigest() for name, data in files.items()},
           "Inventory differs from the packaged files")
    # Mirror packaged_ui.ui_digest using the recorded hashes. The builder
    # independently checks the embedded bytes before producing the archive.
    _check(embedded.keys() == set(UI_FILES), "Unexpected embedded UI inventory")
    ui = hashlib.sha256()
    for name in UI_FILES:
        ui.update(name.encode("ascii") + b"\0" + bytes.fromhex(embedded[name]))
    _check(ui.hexdigest() == props["wobbegong:embedded-ui-sha256"], "Inconsistent embedded UI digest")

    libraries = unique_fields((item["bom-ref"], item) for item in document["components"])
    loaders = set()
    for key, item in libraries.items():
        _check(item["type"] == "library", "Unexpected dependency type")
        if key.startswith("cargo:"):
            _check(key == f"cargo:{item['name']}@{item['version']}"
                   and _properties(item)["wobbegong:cargo-targets"] == TARGET,
                   "Unexpected Cargo component or target")
            if "purl" in item:
                _digest(item)
        else:
            _check(key == f"loader:{TARGET}:{item['name']}", "Unexpected native import")
            loaders.add(key)
    _check(any(key.startswith("cargo:wbg-daemon@") for key in libraries), "Missing daemon component")
    imports = unique_fields((row["ref"], row["dependsOn"]) for row in document["dependencies"])
    _check(imports.keys() == {"payload:" + name for name in PROGRAMS}
           and all(isinstance(refs, list) and len(refs) == len(set(refs)) for refs in imports.values())
           and set().union(*imports.values()) == loaders, "Inconsistent native import inventory")


def read_build(archive: Path, sbom: Path, commit: str) -> BuildInventory:
    _check(re.fullmatch("[0-9a-f]{40}", commit), "Expected a full source commit")
    prefix = f"wobbegong-secure-private-{commit[:12]}-linux-x86_64"
    _check(archive.name == prefix + ".tar.gz" and sbom.name == archive.name + ".cdx.json",
           "Expected canonical Linux archive and inventory names")
    _check(not archive.is_symlink() and not sbom.is_symlink(), "Build inputs must not be links")
    # Stage only these snapshots, even if a source path is replaced later.
    snapshot = read_bounded(archive, MAX_INSTALL_ARCHIVE_BYTES, "Linux archive")
    inventory = read_bounded(sbom, MAX_INVENTORY_BYTES, "Linux inventory")
    identity = {"name": archive.name, "size": len(snapshot), "sha256": hashlib.sha256(snapshot).hexdigest()}
    try:
        files = _unpack(snapshot, prefix)
        manifest = _manifest(files, commit)
        _check_inventory(_json(inventory), identity, commit, files)
    except (KeyError, TypeError, AttributeError, RecursionError, tarfile.TarError,
            EOFError, gzip.BadGzipFile, zlib.error) as error:
        raise ValueError("Malformed Linux build archive or inventory") from error
    return BuildInventory({name: files[name] for name in sorted(PROGRAMS)}, manifest,
                          files["THIRD_PARTY_NOTICES.txt"], inventory, identity, SCOPE)
