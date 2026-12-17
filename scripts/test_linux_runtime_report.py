"""Verify Linux loader and package-database report boundaries."""

import hashlib
import json
from pathlib import Path
import platform
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import linux_runtime_report as runtime
from package_sbom import LinuxAbi


@unittest.skipUnless(platform.system() == "Linux", "Linux runtime report")
class LinuxRuntimeReportTests(unittest.TestCase):
    def test_loader_rows_require_unique_file_resolutions(self):
        loader = "/lib64/ld-linux-x86-64.so.2"
        good = ("linux-vdso.so.1 (0x01)\n"
                "libc.so.6 => /usr/lib/libc.so.6 (0x02)\n"
                f"{loader} (0x03)\n")
        self.assertEqual(runtime.resolved_libraries(good), {
            "libc.so.6": Path("/usr/lib/libc.so.6"), Path(loader).name: Path(loader),
        })
        for row in ("libc.so.6 => not found", "libm.so.6 => libm.so.6 (0x04)",
                    "libc.so.6 => /other/copy/libc.so.6 (0x04)", "(0x04)"):
            with self.assertRaises(ValueError):
                runtime.resolved_libraries(good + row)

    def test_loader_accepts_leading_address_only_entry(self):
        loader = "/lib/ld-linux-aarch64.so.1"
        output = ("\t (0x0000e68b3f1d0000)\n"
                  "\tlinux-vdso.so.1 (0x0000e68b3f98c000)\n"
                  "\tlibc.so.6 => /usr/lib/aarch64-linux-gnu/libc.so.6 (0x0000e68b3eef0000)\n"
                  f"\t{loader} (0x0000e68b3f950000)\n")
        self.assertEqual(runtime.resolved_libraries(output), {
            "libc.so.6": Path("/usr/lib/aarch64-linux-gnu/libc.so.6"), Path(loader).name: Path(loader),
        })
        with self.assertRaises(ValueError):
            runtime.resolved_libraries(output.splitlines()[0])

    def test_dpkg_checks_merged_paths_and_installed_status(self):
        path = Path("/usr/lib/x86_64-linux-gnu/libc.so.6")
        cases = [None, f"libc6:amd64: {str(path).removeprefix('/usr')}\n", "libc6:amd64\t2.41-1\tinstalled"]
        with patch.object(runtime, "_query", side_effect=cases) as query:
            owner = runtime._dpkg_owner("dpkg-query", path)
        self.assertEqual(query.call_args_list[1].args[0][-1], str(path).removeprefix("/usr"))
        self.assertEqual(owner, {"manager": "dpkg", "name": "libc6:amd64", "version": "2.41-1"})
        with patch.object(runtime, "_query", side_effect=[f"libc6:amd64: {path}\n",
                          "libc6:amd64\t2.41-1\tconfig-files", None]):
            self.assertIsNone(runtime._dpkg_owner("dpkg-query", path))

    def test_report_binds_hashes_to_resolutions_without_host_paths(self):
        with tempfile.TemporaryDirectory(prefix="wbg-runtime-report-fixture-") as directory:
            root = Path(directory)
            binary = root / "wbg"
            binary.write_bytes(b"program fixture")
            library = root / "private lib" / "libc.so.6"
            library.parent.mkdir()
            library.write_bytes(b"library fixture")
            loader = "/lib64/ld-linux-x86-64.so.2"
            abi = LinuxAbi(loader, ["libc.so.6"], {"libc.so.6": ["GLIBC_2.34"]})
            replies = [subprocess.CompletedProcess([], 0, text) for text in (
                f"libc.so.6 => {library} (0x1234)\n", "glibc\n", "glibc 2.44-1\n",
            )]
            with (patch.object(runtime.shutil, "which", side_effect=lambda name: name),
                  patch.object(runtime.platform, "freedesktop_os_release", return_value={"ID": "manjaro", "ID_LIKE": "arch"}),
                  patch.object(runtime, "read_linux_abi", return_value=abi),
                  patch.object(runtime.subprocess, "run", side_effect=replies) as query):
                report = runtime.collect_linux_runtime({"wbg": binary}, "1" * 40)
            self.assertTrue(all(call.kwargs["env"] == {"LC_ALL": "C"} for call in query.call_args_list))
            self.assertNotIn(str(root), json.dumps(report))
            self.assertNotIn("0x1234", json.dumps(report))
            self.assertEqual(report["source_commit"], "1" * 40)
            self.assertEqual(report["programs"]["wbg"], {
                "sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
                "libraries": [{"name": "libc.so.6", "sha256": hashlib.sha256(library.read_bytes()).hexdigest(),
                               "package": {"manager": "pacman", "name": "glibc", "version": "2.44-1"}}],
            })


if __name__ == "__main__":
    unittest.main()
