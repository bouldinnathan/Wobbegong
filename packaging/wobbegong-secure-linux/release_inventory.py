"""Check Linux build archives and their exact CycloneDX sidecars."""

import argparse
from dataclasses import dataclass
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import tarfile
import tomllib
import zlib

from build import BINARIES, ROOT
from debian import check_abi
from package_manifest import (
    LINUX_ARCHIVE_FILES, MAX_INSTALL_ARCHIVE_BYTES, MAX_INSTALL_UNPACKED_BYTES,
    MAX_INVENTORY_BYTES, read_bounded, unique_fields,
)
from packaged_ui import UI_FILES, ui_digest, verify_embedded_ui
from package_sbom import CRATES_IO, normalize_spdx_expression, read_linux_abi, sbom_path


SCOPE = "Cargo build packages, shipped files, embedded UI, and direct native imports"
TARGET = "x86_64-unknown-linux-gnu"
BUILD_HOME_PATH = re.compile(rb"/(?:home|Users)/[^/\x00\r\n]+/")
PROGRAMS = {f"bin/{name}" for name in BINARIES}
PACKAGE_VERSION = re.compile(
    r"(?:0|[1-9][0-9]{0,5})(?:\.(?:0|[1-9][0-9]{0,5})){2}-[1-9][0-9]{0,5}"
)


@dataclass(frozen=True)
class BuildInventory:
    payload: dict[str, bytes]
    manifest: dict
    notices: bytes
    sbom_bytes: bytes
    archive_identity: dict
    scope: str
    notice_warnings: tuple[str, ...]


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


def _check_notices(raw, identity, commit, libraries):
    """Reconcile the generated crate index without interpreting license prose."""
    notices = raw.decode("utf-8")
    expected = ("THIRD-PARTY SOFTWARE NOTICES AND LICENSE INFORMATION\n"
                f"Artifact: {identity['name']}\nSource commit: {commit}\n")
    _check(notices.startswith(expected), "Third-party notices describe another build")
    parts = notices.split("\n" + "=" * 80 + "\n")
    headings = [i for i, part in enumerate(parts) if part.startswith("2. THIRD-PARTY RUST CRATES ")]
    _check(len(headings) == 1 and headings[0] + 3 < len(parts), "Expected one complete notice index")
    index = headings[0]
    rows = parts[index + 1].strip().split("\n\n") if parts[index + 1].strip() else []
    _check(parts[index] == f"2. THIRD-PARTY RUST CRATES ({len(rows)} packages)",
           "Unexpected notice count")
    text_ids = re.findall(r"^\[(TEXT-[0-9]{3,})\] Referenced by:$",
                          "\n".join(parts[index + 3:]), re.MULTILINE)
    _check(parts[index + 2] == f"3. FULL THIRD-PARTY LICENSE AND NOTICE TEXTS ({len(text_ids)} unique texts)"
           and len(set(text_ids)) == len(text_ids), "Duplicate or missing license text")
    warnings = []
    if "executed private-testing permission record" in parts[0]:
        warnings.append("This older notice header refers to private testing. Review the public package terms.")
    seen = set()
    referenced = set()
    for row in rows:
        lines = row.split("\n")
        crate = re.fullmatch(r"Crate: ([A-Za-z0-9_-]+) ([0-9][A-Za-z0-9.+-]*)", lines[0])
        _check(crate and len(lines) >= 4, "Malformed notice entry")
        name, version = crate.groups()
        key = f"cargo:{name}@{version}"
        _check(key in libraries and key not in seen, "Missing dependency or duplicate notice entry")
        seen.add(key)
        entry = libraries[key]
        declared = _properties(entry).get("wobbegong:cargo-declared-license")
        expression = normalize_spdx_expression(declared) if declared else "UNDECLARED"
        _check(lines[1] == "  Declared license: " + expression, "Conflicting license declaration")
        if "purl" in entry:
            _check(lines[2] == f"  Source: https://crates.io/crates/{name}/{version}",
                   "Registry notice source mismatch")
        else:
            _check(lines[2].startswith("  Source: vendored in repository (third_party/"),
                   "Vendored notice source mismatch")
        _check(all(line.startswith(("  Repository: ", "  Authors: ")) for line in lines[3:-1]),
               "Unexpected field in crate notice")
        if lines[-1] == "  License/Notice files: (none bundled in crate root; see declared license above)":
            warnings.append(f"No bundled license or notice text for {name} {version}.")
        else:
            refs = re.findall(r" -> \[(TEXT-[0-9]{3,})\]", lines[-1])
            _check(lines[-1].startswith("  License/Notice files: ") and refs,
                   "Missing license text reference")
            referenced.update(refs)
    _check(referenced == set(text_ids), "Dangling or unreferenced license text")
    _check(all(key in seen for key, item in libraries.items() if "purl" in item),
           "Missing registry dependency in notices")
    undeclared = sorted(key.removeprefix("cargo:") for key, item in libraries.items()
                        if key.startswith("cargo:") and "licenses" not in item)
    if undeclared:
        warnings.append("No Cargo license declaration for " + ", ".join(undeclared) + ".")
    return tuple(warnings)


def _source_blob(commit, path):
    # Git's raw blob preserves binary assets, line endings and final whitespace.
    try:
        return subprocess.check_output(
            ["git", "--no-replace-objects", "cat-file", "blob", f"{commit}:{path}"],
            cwd=ROOT, stderr=subprocess.DEVNULL, env={**os.environ, "GIT_NO_LAZY_FETCH": "1"},
        )
    except subprocess.CalledProcessError as error:
        raise ValueError(f"Cannot read {path} from the local source commit") from error


def check_public_layout(commit: str, package_dir: Path) -> None:
    # Native launch commands and package hooks come from templates and generators.
    # A newer checkout can require CLI commands absent from an older archive.
    _check(re.fullmatch("[0-9a-f]{40}", commit), "Expected a full source commit")
    for name in ("native_layout.py", "arch.py", "debian.py", "PKGBUILD.in", "install-release.sh",
                 "public.desktop.in", "public-router-settings.desktop.in",
                 "native-headless.service.in", "public-router.service.in"):
        path = package_dir / name
        message = (f"Cannot match {name} to the Linux build commit. "
                   "Use a matching packaging checkout or rebuild the archive.")
        try:
            expected = _source_blob(commit, f"packaging/wobbegong-secure-linux/{name}")
            matches = not path.is_symlink() and read_bounded(path, len(expected), name) == expected
        except (OSError, ValueError) as error:
            raise ValueError(message) from error
        _check(matches, message)


def _check_linux_abis(files, properties, imports, declared_glibc):
    floors = []
    for name in sorted(PROGRAMS):
        binary = files[name]
        # ELF64, little-endian, executable or PIE, EM_X86_64.
        _check(binary.startswith(b"\x7fELF\x02\x01\x01") and len(binary) >= 64
               and int.from_bytes(binary[16:18], "little") in (2, 3)
               and int.from_bytes(binary[18:20], "little") == 62,
               f"Expected an x86-64 Linux executable in {name}")
        # Inspect bytes under a fixed temporary name. Never run the payload
        # or resolve a loader or library named by the archive.
        try:
            abi = read_linux_abi(binary, "/usr/bin/readelf")
            minimum = abi.minimum_glibc()
            check_abi(name, abi, minimum)
        except (OSError, subprocess.CalledProcessError, SystemExit) as error:
            raise ValueError(f"Cannot verify the Linux ABI of {name} with binutils readelf") from error
        _check(minimum is not None, f"Missing glibc requirement for {name}")
        floors.append(minimum)
        expected = {f"loader:{TARGET}:{library}" for library in abi.imports}
        _check(set(imports["payload:" + name]) == expected, f"Native imports differ for {name}")
        metadata = {"wobbegong:elf-interpreter": Path(abi.interpreter).name}
        if abi.uses_relr:
            metadata["wobbegong:elf-dt-relr"] = "true"
        for library, labels in abi.symbol_versions.items():
            metadata[f"wobbegong:elf-symbol-versions:{library}"] = ",".join(labels)
        _check(properties[name] == metadata, f"ELF inventory differs for {name}")
    floor = max(floors)
    declared = tuple(map(int, declared_glibc.split(".")))
    _check(floor <= (2, 39, 0) and floor == (declared + (0,))[:3],
           "Executable glibc requirement exceeds 2.39 or differs from the build manifest")


def _check_daemon_version(document, package_version):
    # All three executables come from the local daemon crate. Only the
    # packaging revision may change without changing its Cargo version.
    version, _ = package_version.split("-")
    matches = [item for item in document["components"]
               if item["name"] == "wbg-daemon" or item["bom-ref"].startswith("cargo:wbg-daemon@")]
    _check(len(matches) == 1 and matches[0]["type"] == "library"
           and matches[0]["name"] == "wbg-daemon" and matches[0]["version"] == version
           and matches[0]["bom-ref"] == f"cargo:wbg-daemon@{version}"
           and not {"purl", "hashes"}.intersection(matches[0]),
           "Package version must match the local wbg-daemon version in the build inventory")


def check_release_metadata(build, inventory, commit, package_version):
    """Check signed asset metadata offline, without a source checkout of the build commit."""
    try:
        manifest = _json(build)
        _check(manifest["source_commit"] == commit and type(manifest["package_release"]) is int
               and f'{manifest["release_version"]}-{manifest["package_release"]}' == package_version,
               "Release identity differs from build.json")
        _check_daemon_version(_json(inventory), package_version)
    except (KeyError, TypeError, AttributeError, RecursionError) as error:
        raise ValueError("Malformed release metadata") from error


def _check_inventory(document, identity, commit, files, manifest, package_version):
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
    elf_properties = {}
    for entry in root["components"]:
        name = entry["name"]
        properties = _properties(entry)
        role = properties["wobbegong:file-role"]
        if role == "packaged-file":
            target, prefix = packaged, "payload:"
            if name in PROGRAMS:
                elf_properties[name] = {k: v for k, v in properties.items() if k.startswith("wobbegong:elf-")}
        elif role == "embedded-ui":
            target, prefix = embedded, "ui:"
        else:
            raise ValueError("Unknown inventory file role")
        _check(entry["type"] == "file" and entry["bom-ref"] == prefix + name and name not in target,
               "Duplicate or inconsistent inventory file")
        target[name] = _digest(entry)
    _check(packaged == {name: hashlib.sha256(data).hexdigest() for name, data in files.items()},
           "Inventory differs from the packaged files")
    assets = {name: _source_blob(commit, f"clients/wobbegong-secure/ui/{name}") for name in UI_FILES}
    _check(embedded == {name: hashlib.sha256(data).hexdigest() for name, data in assets.items()},
           "Embedded UI inventory differs from the source commit")
    _check(ui_digest(assets) == props["wobbegong:embedded-ui-sha256"], "Inconsistent embedded UI digest")
    try:
        verify_embedded_ui("bin/wobbegong", files["bin/wobbegong"], assets)
    except SystemExit as error:
        raise ValueError("Launcher is missing a UI asset from the source commit") from error

    libraries = unique_fields((item["bom-ref"], item) for item in document["components"])
    # Cargo.lock covers other targets as well. Check each observed component
    # against the source commit without claiming every locked crate was used.
    locked = tomllib.loads(_source_blob(commit, "Cargo.lock").decode("utf-8"))["package"]
    registry = unique_fields((f"cargo:{p['name']}@{p['version']}", p["checksum"])
                             for p in locked if p.get("source") == CRATES_IO.removesuffix("#"))
    local = {f"cargo:{p['name']}@{p['version']}" for p in locked if "source" not in p}
    loaders = set()
    for key, item in libraries.items():
        _check(item["type"] == "library", "Unexpected dependency type")
        if key.startswith("cargo:"):
            props = _properties(item)
            _check(key == f"cargo:{item['name']}@{item['version']}"
                   and re.fullmatch(r"cargo:[A-Za-z0-9_-]+@[0-9][A-Za-z0-9.+-]*", key)
                   and props["wobbegong:cargo-targets"] == TARGET,
                   "Unexpected Cargo component or target")
            declared = props.get("wobbegong:cargo-declared-license")
            expected = [{"expression": normalize_spdx_expression(declared)}] if declared else None
            _check(item.get("licenses") == expected, "Inconsistent SBOM license expression")
            _check(("purl" in item) == ("hashes" in item), "Incomplete registry dependency")
            if "purl" in item:
                _check(item["purl"] == f"pkg:cargo/{item['name']}@{item['version']}",
                       "Unexpected registry package identifier")
                _check(registry.get(key) == _digest(item), "Registry dependency differs from Cargo.lock")
            else:
                _check(key in local, "Local dependency differs from Cargo.lock")
        else:
            _check(key == f"loader:{TARGET}:{item['name']}" and _properties(item) == {
                "wobbegong:rust-target": TARGET, "wobbegong:library-evidence": "external loader import name",
            }, "Unexpected native import")
            loaders.add(key)
    _check_daemon_version(document, package_version)
    imports = unique_fields((row["ref"], row["dependsOn"]) for row in document["dependencies"])
    _check(imports.keys() == {"payload:" + name for name in PROGRAMS}
           and all(isinstance(refs, list) and len(refs) == len(set(refs)) for refs in imports.values())
           and set().union(*imports.values()) == loaders, "Inconsistent native import inventory")
    _check_linux_abis(files, elf_properties, imports, manifest["elf_glibc_minimum"])
    return _check_notices(files["THIRD_PARTY_NOTICES.txt"], identity, commit, libraries)


def read_build(archive: Path, sbom: Path, commit: str, package_version: str) -> BuildInventory:
    return _read_build_snapshot(archive, sbom, commit, package_version)[0]


def _read_build_snapshot(archive, sbom, commit, package_version):
    _check(re.fullmatch("[0-9a-f]{40}", commit), "Expected a full source commit")
    _check(PACKAGE_VERSION.fullmatch(package_version), "Expected a version and packaging revision")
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
        warnings = _check_inventory(_json(inventory), identity, commit, files, manifest, package_version)
    except (KeyError, TypeError, AttributeError, RecursionError, tarfile.TarError,
            EOFError, gzip.BadGzipFile, zlib.error) as error:
        raise ValueError("Malformed Linux build archive or inventory") from error
    build = BuildInventory({name: files[name] for name in sorted(PROGRAMS)}, manifest,
                           files["THIRD_PARTY_NOTICES.txt"], inventory, identity, SCOPE, warnings)
    return build, snapshot


def compare_builds(archive: Path, rebuilt_archive: Path, commit: str, package_version: str) -> None:
    """Compare the exact snapshots validated for staging, without reopening their paths."""
    try:
        first, second = sbom_path(archive), sbom_path(rebuilt_archive)
        aliased = archive.samefile(rebuilt_archive) or first.samefile(second)
    except (OSError, ValueError):
        raise ValueError("Provide two readable archives with adjacent .cdx.json inventories.") from None
    _check(not aliased, "Use separate files for both archives and both inventories.")

    def checked(path, sidecar, label):
        try:
            build, snapshot = _read_build_snapshot(path, sidecar, commit, package_version)
        except (OSError, ValueError, OverflowError):
            # Input paths, metadata and external tool output can contain private data.
            raise ValueError(f"Cannot validate the {label} archive and inventory. "
                             "Check the commit, version, local Git objects and readelf.") from None
        return snapshot, build.sbom_bytes

    original, inventory = checked(archive, first, "original")
    rebuilt, other_inventory = checked(rebuilt_archive, second, "rebuilt")
    if original != rebuilt:
        # Validation checked every fixed member name and digest against the archive.
        def members(data):
            entries = _json(data)["metadata"]["component"]["components"]
            return {entry["name"]: _digest(entry) for entry in entries
                    if entry["bom-ref"].startswith("payload:")}

        left, right = members(inventory), members(other_inventory)
        changed = sorted(name for name in LINUX_ARCHIVE_FILES if left[name] != right[name])
        if changed:
            raise ValueError("Archive contents differ in " + ", ".join(changed) + ".")
        raise ValueError("Archive bytes differ despite identical file contents. "
                         "Check packaging metadata and compression.")
    _check(inventory == other_inventory, "Archives match but the CycloneDX inventory bytes differ.")


def main():
    parser = argparse.ArgumentParser(description="Compare two Linux builds offline before signing.")
    parser.add_argument("--archive", required=True, type=Path)
    parser.add_argument("--rebuilt-archive", required=True, type=Path)
    parser.add_argument("--commit", required=True, help="Full source commit ID")
    parser.add_argument("--package-version", required=True, help="Version and revision, e.g. 0.1.4-2")
    args = parser.parse_args()
    try:
        compare_builds(**vars(args))
    except ValueError as error:
        parser.exit(1, f"{error}\n")
    print("The validated archives and dependency inventories match byte for byte.")


if __name__ == "__main__":
    main()
