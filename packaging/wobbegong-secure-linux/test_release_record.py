"""Check the signed Linux asset inventory with a disposable local publisher."""

import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from release_record import file_identity, verify_record, write_record
from test_portable_channels import gpg, signer


class ReleaseRecordTests(unittest.TestCase):
    def test_pinned_signature_covers_the_expected_release_and_exact_assets(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        keys, release = root / "keys", root / "release"
        keys.mkdir(0o700)
        release.mkdir()
        self.enterContext(patch.dict(os.environ, GNUPGHOME=str(keys)))
        self.addCleanup(subprocess.run, ["gpgconf", "--kill", "gpg-agent"], capture_output=True, timeout=5)
        fingerprint = signer("release-record")
        commit, version = "0123456789abcdef" * 2 + "01234567", "0.2.0-1"
        archive = f"wobbegong-secure-private-{commit[:12]}-linux-x86_64.tar.gz"
        for name in ("LICENSE.txt", "build.json", "install-linux.sh", archive + ".cdx.json",
                     f"wobbegong_{version}_amd64.deb"):
            (release / name).write_bytes(b"fixture")
        (release / "wobbegong.gpg").write_bytes(gpg("--export", fingerprint))
        package = release / f"wobbegong-{version}-x86_64.pkg.tar.zst"
        package.write_bytes(b"package")

        def sign(path):
            signature = path.with_name(path.name + ".sig")
            gpg("--local-user", fingerprint, "--detach-sign", "--output", signature, path)
            return signature

        package_sig = sign(package)
        rebuilt = root / archive
        inventory = root / (archive + ".cdx.json")
        rebuilt.write_bytes(b"archive")
        inventory.write_bytes(b"fixture")
        record = write_record(
            release, commit=commit, package_version=version, epoch=1700000000,
            archive=file_identity(rebuilt), scope="Local fixture",
        )
        self.assertEqual(record, release / "release.json")
        signature = sign(record)
        expected = dict(fingerprint=fingerprint, package_version=version, commit=commit)
        verify_record(release, **expected)
        verify_record(release, rebuilt_archive=rebuilt, **expected)
        for path in (rebuilt, inventory):
            with self.subTest(rebuilt=path.name):
                original = path.read_bytes()
                path.write_bytes(b"changed")
                with self.assertRaisesRegex(ValueError, "differs from the signed"):
                    verify_record(release, rebuilt_archive=rebuilt, **expected)
                path.write_bytes(original)
        inventory.unlink()
        with self.assertRaisesRegex(ValueError, "Missing regular release file"):
            verify_record(release, rebuilt_archive=rebuilt, **expected)
        wrong_pin = ("0" if fingerprint[0] != "0" else "1") + fingerprint[1:]
        for changed in ({"fingerprint": wrong_pin}, {"package_version": "0.2.1-1"},
                        {"commit": commit[:-1] + "8"}):
            with self.subTest(field=next(iter(changed))), self.assertRaises(ValueError):
                verify_record(release, **(expected | changed))

        # A same-sized edit and a real signature on different bytes must both fail.
        for path, replacement in ((release / "install-linux.sh", b"changed"),
                                  (signature, package_sig.read_bytes()), (release / "extra", b"extra")):
            with self.subTest(asset=path.name):
                original = path.read_bytes() if path.exists() else None
                path.write_bytes(replacement)
                with self.assertRaises(ValueError):
                    verify_record(release, **expected)
                if original is None:
                    path.unlink()
                else:
                    path.write_bytes(original)
        verify_record(release, **expected)


if __name__ == "__main__":
    unittest.main()
