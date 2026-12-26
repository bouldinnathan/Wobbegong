"""Record build inputs, packaged files, and native requirements for a Wobbegong artifact."""

from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import tomllib

from package_manifest import describe_artifact
from packaged_ui import ui_digest


CRATES_IO = "registry+https://github.com/rust-lang/crates.io-index#"
NATIVE_NAME = re.compile(r"[A-Za-z0-9_.+\-]+")
NOTICE_FILE_PREFIXES = (
    "LICENSE", "LICENCE", "COPYING", "NOTICE", "COPYRIGHT", "UNLICENSE", "PATENTS",
)
IGNORED_NOTICE_SUFFIXES = (".rs", ".py", ".sh", ".toml", ".json", ".lock", ".c", ".h")

# The registry archives omit their workspace's two license files. Both
# upstream revisions contain identical texts. Never infer a future version.
RC_ZIP_REVISIONS = {
    ("rc-zip", "5.4.1"): "373fa9bbbdef30d006e2b025e5be8c8ea1bc49dd",
    ("rc-zip-sync", "4.4.2"): "f46af6f1dec292ec9570fc74079ce0a9b99359f6",
}
RC_ZIP_LICENSES = {
    "LICENSE-APACHE": "3c160092b8035532532ee61cb3f8a4b8d4f3d31438db0992c0ec845bc2dd820f",
    "LICENSE-MIT": "21a2121221d2a35df2d8d333d00a61ed240446b6107092741ff996941acdc919",
}


def normalize_spdx_expression(expression):
    """Normalize legacy Cargo slash-separated expressions to SPDX OR syntax."""
    return re.sub(r"\s*/\s*", " OR ", expression.strip())


def _is_third_party_package(package_id, manifest_path, root):
    if package_id.startswith(CRATES_IO):
        return True
    try:
        resolved_manifest = manifest_path.resolve()
        third_party_dir = (root / "third_party").resolve()
        return resolved_manifest.is_relative_to(third_party_dir)
    except OSError:
        return False


def _discover_notice_files(crate_dir, declared_license_file=None):
    files = {}
    if isinstance(declared_license_file, str) and declared_license_file:
        candidate = (crate_dir / declared_license_file).resolve()
        try:
            if candidate.is_relative_to(crate_dir.resolve()) and candidate.is_file():
                files[Path(declared_license_file).as_posix()] = candidate
        except OSError:
            pass
    if crate_dir.is_dir():
        for entry in sorted(crate_dir.iterdir(), key=lambda path: path.name):
            if entry.is_symlink() or not entry.is_file():
                continue
            upper = entry.name.upper()
            if (any(upper.startswith(prefix) for prefix in NOTICE_FILE_PREFIXES)
                    and entry.suffix.lower() not in IGNORED_NOTICE_SUFFIXES):
                files.setdefault(entry.name, entry)
    return sorted(files.items())


def _upstream_zip_notices(package_id, package, crate_dir, root):
    name, version = package["name"], package["version"]
    if not package_id.startswith(CRATES_IO) or not isinstance(version, str):
        return []
    commit = RC_ZIP_REVISIONS.get((name, version))
    if commit is None:
        return []
    vcs_path = crate_dir / ".cargo_vcs_info.json"
    vcs = json.loads(vcs_path.read_text(encoding="utf-8"))
    if (package_id != f"{CRATES_IO}{name}@{version}"
            or package.get("repository") != "https://github.com/bearcove/rc-zip"
            or package.get("license") != "Apache-2.0 OR MIT"
            or vcs != {"git": {"sha1": commit}, "path_in_vcs": name}):
        raise ValueError(f"Review the upstream notice source for {name} {version}")
    files = []
    for filename, expected in RC_ZIP_LICENSES.items():
        path = root / "licensing" / "rc-zip" / filename
        if (path.is_symlink() or not path.is_file()
                or hashlib.sha256(path.read_bytes()).hexdigest() != expected):
            raise ValueError(f"Missing or changed upstream {filename} for {name} {version}")
        files.append((f"upstream {commit}/{filename}", path))
    return files


def render_third_party_notices(builds, *, root, artifact_name, revision, native_imports=None, payload=None):
    """Render a deterministic THIRD_PARTY_NOTICES.txt for all non-workspace Cargo packages."""
    workspace = tomllib.loads((root / "Cargo.toml").read_text(encoding="utf-8"))["workspace"]["package"]
    observed = {}
    for packages in builds.values():
        for package_id, manifest_path in packages.items():
            previous = observed.setdefault(package_id, manifest_path)
            if previous != manifest_path:
                raise ValueError("Cargo reported different manifests for one package")

    third_party = []
    for package_id, manifest_path in observed.items():
        if not _is_third_party_package(package_id, manifest_path, root):
            continue
        package = tomllib.loads(manifest_path.read_text(encoding="utf-8"))["package"]
        name = package["name"]
        version = package["version"]
        if version == {"workspace": True}:
            version = workspace["version"]
        license_expr = package.get("license")
        if license_expr == {"workspace": True}:
            license_expr = workspace.get("license")
        license_file = package.get("license-file")
        repository = package.get("repository") or package.get("homepage") or ""
        authors = package.get("authors") or []
        if package_id.startswith(CRATES_IO):
            source = f"https://crates.io/crates/{name}/{version}"
            local_rel = None
        else:
            local_rel = manifest_path.parent.resolve().relative_to(root.resolve()).as_posix()
            source = f"vendored in repository ({local_rel})"
        notice_files = _discover_notice_files(manifest_path.parent, license_file)
        notice_files.extend(_upstream_zip_notices(package_id, package, manifest_path.parent, root))
        third_party.append({
            "name": name,
            "version": version,
            "license": normalize_spdx_expression(license_expr) if isinstance(license_expr, str) and license_expr else "UNDECLARED",
            "source": source,
            "local_rel": local_rel,
            "repository": repository if isinstance(repository, str) else "",
            "authors": [str(a) for a in authors] if isinstance(authors, list) else [],
            "notice_files": notice_files,
        })

    third_party.sort(key=lambda item: (item["name"], item["version"], item["source"]))

    unique_texts = {}
    text_order = []
    text_refs = {}
    crate_file_refs = {}

    for item in third_party:
        key = (item["name"], item["version"], item["source"])
        refs = []
        for rel_name, path in item["notice_files"]:
            raw = path.read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n").rstrip()
            digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()
            if digest not in unique_texts:
                text_id = f"TEXT-{len(text_order) + 1:03d}"
                unique_texts[digest] = (text_id, raw)
                text_order.append(digest)
                text_refs[text_id] = []
            text_id, _ = unique_texts[digest]
            text_refs[text_id].append(f"{item['name']} {item['version']} ({rel_name})")
            refs.append(f"{rel_name} -> [{text_id}]")
        crate_file_refs[key] = refs

    lines = [
        f"THIRD-PARTY SOFTWARE NOTICES AND LICENSE INFORMATION",
        f"Artifact: {artifact_name}",
        f"Source commit: {revision}",
        "",
        "For Wobbegong itself, see the terms supplied with this distribution.",
        "LICENSE_POLICY.md in the source repository describes the separate private testing policy.",
        "The third-party components statically linked or vendored into this artifact",
        "retain their own licenses and notices as listed below.",
        "",
    ]

    mpl_crates = [item for item in third_party if "MPL-2.0" in item["license"].upper()]
    vodozemac_patched = [
        item for item in third_party
        if item["name"] == "vodozemac" and item["local_rel"] == "third_party/vodozemac-0.10.0"
    ]
    bundled_dlls = {Path(name).name.lower() for name in (payload or {}) if name.lower().endswith(".dll")}
    system_libs = sorted({
        lib
        for _, libs in (native_imports or {}).values()
        for lib in libs
        if lib.lower() not in bundled_dlls
    })

    if mpl_crates or vodozemac_patched or system_libs:
        lines.extend([
            "================================================================================",
            "1. SPECIAL LICENSE, SOURCE-AVAILABILITY, AND MODIFICATION NOTICES",
            "================================================================================",
            "",
        ])
        if mpl_crates:
            lines.append("MPL-2.0 Source Availability Notice (MPL-2.0 Sections 3.2 and 3.3):")
            lines.append(
                "This artifact includes Covered Software licensed under the Mozilla Public License 2.0."
            )
            lines.append(
                "In accordance with MPL-2.0 and Section 4 of licensing/PRIVATE_TESTING.md, private-testing"
            )
            lines.append(
                "restrictions do not limit your rights under the MPL-2.0 for the Covered Software below."
            )
            lines.append("Unmodified source code is available from the upstream locations listed below")
            lines.append("(and upon request from the package publisher):")
            for item in mpl_crates:
                repo_note = f" | repository: {item['repository']}" if item["repository"] else ""
                lines.append(f"  - {item['name']} {item['version']} ({item['license']}): {item['source']}{repo_note}")
            lines.append("")
        if vodozemac_patched:
            lines.append("Apache-2.0 Section 4(b) Modification Notice (vodozemac 0.10.0):")
            lines.append(
                "This artifact links a locally modified copy of vodozemac 0.10.0 (Apache-2.0,"
            )
            lines.append(
                "upstream https://crates.io/crates/vodozemac/0.10.0) from third_party/vodozemac-0.10.0."
            )
            lines.append(
                "Modified functions (documented in third_party/VODOZEMAC_PATCH.md): utilities::unpickle,"
            )
            lines.append(
                "Cipher::decrypt, and Olm root-ratchet kdf (backport of upstream PR 446 / RUSTSEC-2026-0451"
            )
            lines.append(
                "for plaintext/key zeroization on error and drop). Upstream copyright notices and the"
            )
            lines.append("Apache-2.0 license text are preserved below.")
            lines.append("")
        if system_libs:
            lines.append("Dynamically Linked Host System Libraries (not bundled in this archive):")
            lines.append(
                "The packaged binaries dynamically link the following OS-provided shared libraries:"
            )
            lines.append("  " + ", ".join(system_libs))
            lines.append("")

    lines.extend([
        "================================================================================",
        f"2. THIRD-PARTY RUST CRATES ({len(third_party)} packages)",
        "================================================================================",
        "",
    ])
    for item in third_party:
        key = (item["name"], item["version"], item["source"])
        lines.append(f"Crate: {item['name']} {item['version']}")
        lines.append(f"  Declared license: {item['license']}")
        lines.append(f"  Source: {item['source']}")
        if item["repository"]:
            lines.append(f"  Repository: {item['repository']}")
        if item["authors"]:
            lines.append(f"  Authors: {', '.join(item['authors'])}")
        refs = crate_file_refs[key]
        if refs:
            lines.append(f"  License/Notice files: {', '.join(refs)}")
        else:
            lines.append("  License/Notice files: (none bundled in crate root; see declared license above)")
        lines.append("")

    lines.extend([
        "================================================================================",
        f"3. FULL THIRD-PARTY LICENSE AND NOTICE TEXTS ({len(text_order)} unique texts)",
        "================================================================================",
        "",
    ])
    for digest in text_order:
        text_id, text_body = unique_texts[digest]
        lines.append(f"--------------------------------------------------------------------------------")
        lines.append(f"[{text_id}] Referenced by:")
        for ref in text_refs[text_id]:
            lines.append(f"  - {ref}")
        lines.append(f"--------------------------------------------------------------------------------")
        lines.append(text_body)
        lines.append("")

    return ("\n".join(lines).rstrip() + "\n").encode("utf-8")


@dataclass(frozen=True)
class LinuxAbi:
    interpreter: str | None
    imports: list[str]
    symbol_versions: dict[str, list[str]]
    uses_relr: bool = False

    def minimum_glibc(self):
        floors = []
        for labels in self.symbol_versions.values():
            for label in labels:
                if label == "GLIBC_ABI_DT_RELR":
                    # glibc introduced DT_RELR support in 2.36.
                    floors.append((2, 36, 0))
                elif label.startswith("GLIBC_"):
                    number = label.removeprefix("GLIBC_")
                    if not re.fullmatch(r"[0-9]+\.[0-9]+(?:\.[0-9]+)?", number):
                        raise ValueError(f"Unknown glibc ABI requirement {label}")
                    parts = tuple(map(int, number.split(".")))
                    floors.append((parts + (0,))[:3])
        if floors and self.uses_relr:
            floors.append((2, 36, 0))
        return max(floors, default=None)


def sbom_path(artifact):
    return artifact.with_name(artifact.name + ".cdx.json")


def cargo_build_packages(command, *, root, env):
    result = subprocess.run([*command, "--message-format=json"], cwd=root, env=env,
                            stdout=subprocess.PIPE, text=True)
    packages = {}
    succeeded = False
    for line in result.stdout.splitlines():
        if not line.startswith("{"):
            continue
        message = json.loads(line)
        match message.get("reason"):
            case "compiler-message":
                rendered = message["message"].get("rendered")
                if rendered:
                    print(rendered, file=sys.stderr, end="")
            case "compiler-artifact":
                packages[message["package_id"]] = Path(message["manifest_path"])
            case "build-finished":
                succeeded = message.get("success") is True
    result.check_returncode()
    if not succeeded or not packages:
        raise ValueError("Cargo did not report a complete successful build")
    return packages


def _read_binary(data, reader, magic, *options):
    if not data.startswith(magic):
        raise ValueError("Package binary has an unexpected native file format")
    with tempfile.TemporaryDirectory(prefix="wbg-package-imports-") as directory:
        binary = Path(directory) / "program"
        binary.write_bytes(data)
        return subprocess.check_output([reader, *options, binary], text=True,
                                       env={**os.environ, "LC_ALL": "C"})


def _native_names(names, expected):
    if len(names) != expected or any(not NATIVE_NAME.fullmatch(name) for name in names):
        raise ValueError("Could not safely identify all declared native imports")
    return sorted(set(names))


def _elf_imports(output):
    names = re.findall(r"\(NEEDED\)[^\n]*\[([^\]\n]+)\]", output)
    return _native_names(names, output.count("(NEEDED)"))


def read_native_imports(data, reader, *, coff=False):
    """Read declared PE or ELF dependencies from the bytes being packaged."""
    if coff:
        output = _read_binary(data, reader, b"MZ", "--coff-imports")
        names = re.findall(r"(?m)^(?:Delay)?Import \{\n\s+Name: ([^\r\n]+)$", output)
        expected = len(re.findall(r"(?m)^(?:Delay)?Import \{", output))
        return _native_names([name.lower() for name in names], expected)
    return _elf_imports(_read_binary(data, reader, b"\x7fELF", "--dynamic", "--wide"))


def read_linux_abi(data, reader):
    """Read GNU ELF version needs, including their owning shared libraries."""
    output = _read_binary(data, reader, b"\x7fELF", "--dynamic", "--program-headers", "--version-info", "--wide")
    imports = _elf_imports(output)
    interpreters = re.findall(r"\[Requesting program interpreter: ([^\]\n]+)\]", output)
    interpreter = next(iter(interpreters), None)
    if (len(interpreters) != len(re.findall(r"(?m)^[ \t]*INTERP[ \t]", output)) or len(interpreters) > 1
            or (interpreter and not NATIVE_NAME.fullmatch(Path(interpreter).name))):
        raise ValueError("Could not identify the ELF program interpreter")
    counts = re.findall(r"(?m)\(VERNEEDNUM\)[ \t]+([0-9]+)[ \t]*$", output)
    headers = list(re.finditer(
        r"(?m)^[ \t]*[0-9a-fA-Fx]+:[ \t]+Version: 1[ \t]+File: (\S+)[ \t]+Cnt: ([0-9]+)$", output,
    ))
    if (len(counts) != output.count("(VERNEEDNUM)") or len(counts) > 1
            or len(headers) != int(next(iter(counts), "0"))):
        raise ValueError("Could not identify all ELF version needs")
    versions = {}
    for index, header in enumerate(headers):
        library, count = header.groups()
        end = headers[index + 1].start() if index + 1 < len(headers) else len(output)
        labels = re.findall(r"(?m)^[ \t]*[0-9a-fA-Fx]+:[ \t]+Name: (\S+)[ \t]+Flags:", output[header.end():end])
        if (library not in imports or len(labels) != int(count)
                or any(not NATIVE_NAME.fullmatch(label) for label in labels)):
            raise ValueError("ELF version needs do not match the declared libraries")
        versions.setdefault(library, set()).update(labels)
    return LinuxAbi(interpreter, imports, {library: sorted(labels) for library, labels in sorted(versions.items())},
                    uses_relr="(RELR)" in output)


def file_component(ref, name, data, role):
    return {
        "bom-ref": ref, "type": "file", "name": name,
        "hashes": [{"alg": "SHA-256", "content": hashlib.sha256(data).hexdigest()}],
        "properties": [{"name": "wobbegong:file-role", "value": role}],
    }


def write_sbom(artifact, artifact_name, revision, builds, *, root, ui_assets, payload,
               native_imports, linux_abis=None, modified=False, dex_libraries=()):
    workspace = tomllib.loads((root / "Cargo.toml").read_text(encoding="utf-8"))["workspace"]["package"]
    lockfile = tomllib.loads((root / "Cargo.lock").read_text(encoding="utf-8"))
    registry_checksums = {
        (package["name"], package["version"]): package["checksum"]
        for package in lockfile["package"] if package.get("source") == CRATES_IO.removesuffix("#")
    }
    observed = {}
    for target, packages in builds.items():
        for package_id, manifest_path in packages.items():
            manifest, targets = observed.setdefault(package_id, (manifest_path, set()))
            if manifest != manifest_path:
                raise ValueError("Cargo reported different manifests for one package")
            targets.add(target)

    components = {}
    for package_id, (manifest_path, targets) in observed.items():
        package = tomllib.loads(manifest_path.read_text(encoding="utf-8"))["package"]
        name = package["name"]
        version = package["version"]
        license_text = package.get("license")
        if version == {"workspace": True}:
            version = workspace["version"]
        if license_text == {"workspace": True}:
            license_text = workspace.get("license")
        ref = f"cargo:{name}@{version}"
        if ref in components:
            raise ValueError(f"Cannot distinguish two Cargo sources for {name} {version}")
        component = {
            "bom-ref": ref, "type": "library", "name": name, "version": version,
            "properties": [{"name": "wobbegong:cargo-targets", "value": ",".join(sorted(targets))}],
        }
        if package_id.startswith(CRATES_IO):
            component["purl"] = f"pkg:cargo/{name}@{version}"
            checksum = registry_checksums.get((name, version))
            if checksum is None:
                raise ValueError(f"Missing crates.io checksum for {name} {version}")
            component["hashes"] = [{"alg": "SHA-256", "content": checksum}]
        if isinstance(license_text, str) and license_text:
            component["properties"].append({"name": "wobbegong:cargo-declared-license", "value": license_text})
            component["licenses"] = [{"expression": normalize_spdx_expression(license_text)}]
        components[ref] = component
    if not components:
        raise ValueError("Cannot write a package SBOM without observed Cargo packages")

    bundled_dlls = {Path(name).name.lower(): f"payload:{name}" for name in payload
                    if name.lower().endswith(".dll")}
    dependencies = []
    if dex_libraries:
        if "classes.dex" not in payload:
            raise ValueError("Android libraries require a packaged DEX file")
        for library in dex_libraries:
            ref = library["bom-ref"]
            if ref in components:
                raise ValueError("Duplicate Android library reference")
            components[ref] = library
        dependencies.append({"ref": "payload:classes.dex",
                             "dependsOn": sorted(library["bom-ref"] for library in dex_libraries)})
    for name, (target, imports) in sorted(native_imports.items()):
        if name not in payload:
            raise ValueError("Native import records must identify a packaged file")
        refs = []
        for library in imports:
            if bundled := bundled_dlls.get(library):
                refs.append(bundled)
                continue
            ref = f"loader:{target}:{library}"
            components[ref] = {
                "bom-ref": ref, "type": "library", "name": library,
                "properties": [
                    {"name": "wobbegong:rust-target", "value": target},
                    {"name": "wobbegong:library-evidence", "value": "external loader import name"},
                ],
            }
            refs.append(ref)
        dependencies.append({"ref": f"payload:{name}", "dependsOn": sorted(set(refs))})

    assembly = [file_component(f"payload:{name}", name, data, "packaged-file")
                for name, data in sorted(payload.items())]
    for entry in assembly:
        if linux_abis and (abi := linux_abis.get(entry["name"])) is not None:
            if abi.interpreter:
                entry["properties"].append({"name": "wobbegong:elf-interpreter", "value": Path(abi.interpreter).name})
            if abi.uses_relr:
                entry["properties"].append({"name": "wobbegong:elf-dt-relr", "value": "true"})
            for library, labels in abi.symbol_versions.items():
                entry["properties"].append({
                    "name": f"wobbegong:elf-symbol-versions:{library}", "value": ",".join(labels),
                })
    assembly.extend(file_component(f"ui:{name}", name, data, "embedded-ui")
                    for name, data in sorted(ui_assets.items()))

    artifact_ref = f"artifact:{artifact_name}"
    document = {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "metadata": {
            "lifecycles": [{"phase": "build"}],
            "component": {
                "bom-ref": artifact_ref, "type": "file", "name": artifact_name,
                "hashes": [{"alg": "SHA-256", "content": describe_artifact(artifact)["sha256"]}],
                "components": assembly,
            },
            "properties": [
                {"name": "wobbegong:source-commit", "value": revision},
                {"name": "wobbegong:tracked-source-modified", "value": str(modified).lower()},
                *([{"name": "wobbegong:embedded-ui-sha256", "value": ui_digest(ui_assets)}]
                  if ui_assets else []),
                {"name": "wobbegong:scope",
                 "value": "Cargo build packages, " + ("Android libraries, " if dex_libraries else "")
                          + "shipped files, "
                          + ("embedded UI, and " if ui_assets else "and ")
                          + "direct native imports"},
            ],
        },
        "components": [components[ref] for ref in sorted(components)],
        "dependencies": dependencies,
        "compositions": [{"aggregate": "incomplete", "assemblies": [artifact_ref]}],
    }
    # Stage the sidecar next to the package before publishing either filename.
    destination = artifact.with_name(artifact_name + ".cdx.json")
    with destination.open("x", encoding="utf-8", newline="\n") as stream:
        json.dump(document, stream, indent=2, sort_keys=True)
        stream.write("\n")
    return destination
