"""Local trial packaging and updater checks. No device, keystore or network involved."""

from argparse import Namespace
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
import xml.etree.ElementTree as ET

import build


class TrialTests(unittest.TestCase):
    def test_explicit_trial_only(self):
        args = Namespace(trial_version=None, version_code=None, keystore=None,
                         key_alias=None, cert_sha256=None, abi=None)
        self.assertFalse(build.validate_trial(args))
        args.trial_version = "0.1.3"
        with self.assertRaises(ValueError):
            build.validate_trial(args)
        args.version_code, args.keystore = 2, Path("placeholder")
        args.key_alias, args.cert_sha256 = "trial", "ab" * 32
        self.assertTrue(build.validate_trial(args))
        for key, value in [("trial_version", "dirty"), ("version_code", 1),
                           ("version_code", 2_100_000_001), ("key_alias", "androiddebugkey"),
                           ("cert_sha256", "abc"), ("abi", ["arm64-v8a"])]:
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                build.validate_trial(Namespace(**{**vars(args), key: value}))

    def test_pinned_signer(self):
        expected = "ab" * 32
        report = f"Signer #1 certificate SHA-256 digest: {expected}\n"
        build.verify_signer(report, expected.upper())
        for invalid in ["", report.replace(expected, "cd" * 32),
                        report + report.replace("#1", "#2")]:
            with self.assertRaises(SystemExit):
                build.verify_signer(invalid, expected)

    def test_trial_isolates_debug_vault_and_scopes_install_permission(self):
        ns = build.ANDROID
        debug = ET.parse(build.APP / "AndroidManifest.xml").getroot()
        with tempfile.TemporaryDirectory() as directory:
            trial = ET.parse(build.trial_manifest(
                Path(directory) / "AndroidManifest.xml", "0.1.3", 2)).getroot()
        self.assertEqual(debug.get("package"), "org.wobbegong.android.test")
        self.assertEqual(trial.get("package"), "org.wobbegong.android.trial")
        self.assertEqual(trial.find("application/activity").get(ns + "name"),
                         "org.wobbegong.android.test.MainActivity")
        self.assertEqual(trial.get(ns + "versionCode"), "2")
        self.assertEqual(trial.get(ns + "versionName"), "0.1.3")
        self.assertEqual(debug.get(ns + "versionCode"), "1")
        permission = "android.permission.REQUEST_INSTALL_PACKAGES"
        self.assertIn(permission, [p.get(ns + "name") for p in trial.findall("uses-permission")])
        self.assertNotIn(permission, [p.get(ns + "name") for p in debug.findall("uses-permission")])
        receiver = trial.find("application/receiver")
        self.assertEqual(receiver.get(ns + "exported"), "false")

    def test_android_update_policy(self):
        sdk = os.environ.get("ANDROID_SDK_ROOT") or os.environ.get("ANDROID_HOME")
        jar = os.environ.get("ANDROID_JAR")
        if not jar and not sdk:
            self.skipTest("set ANDROID_HOME or ANDROID_JAR to compile the Android updater")
        jar = jar or str(Path(sdk) / "platforms" / f"android-{build.SDK_API}" / "android.jar")
        with tempfile.TemporaryDirectory() as directory:
            check = Path(directory) / "Check.java"
            check.write_text(JVM_CHECK, encoding="utf-8")
            subprocess.run(["javac", "--release", "8", "-classpath", jar, "-d", directory,
                            *sorted((build.APP / "src").rglob("*.java")), check], check=True)
            subprocess.run(["java", "-ea", "-classpath", os.pathsep.join([directory, jar]),
                            "org.wobbegong.android.test.Check"], check=True)


JVM_CHECK = """
package org.wobbegong.android.test;
import java.io.*;
import java.net.URL;
import org.wobbegong.android.test.AppUpdates.Policy;
public class Check {
    public static void main(String[] args) throws Exception {
        byte[] cert = {1, 2};
        assert Policy.matches("app", cert, "app", cert.clone());
        assert !Policy.matches("app", cert, "wrong", cert);
        assert !Policy.matches("app", cert, "app", new byte[] {3});
        assert !Policy.matches("app", null, "app", null);
        assert Policy.newer(2, 3);
        assert !Policy.newer(3, 3);
        assert !Policy.newer(3, 2);
        assert !Policy.newer(3, Long.MAX_VALUE);
        assert Policy.allowed(new URL("https://github.com/owner/repo"));
        assert Policy.allowed(new URL("https://release-assets.githubusercontent.com/file"));
        for (String bad : new String[] {"http://github.com/file", "https://github.com.evil.invalid/",
                                        "https://name@github.com/", "https://github.com:8080/"}) {
            assert !Policy.allowed(new URL(bad));
        }
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        Policy.copy(new ByteArrayInputStream(cert), out, cert.length);
        assert java.util.Arrays.equals(cert, out.toByteArray());
        for (long expected : new long[] {0, 1, 3}) {
            try {
                Policy.copy(new ByteArrayInputStream(cert), out, expected);
                throw new AssertionError("Accepted an incomplete or oversized update");
            } catch (IOException refused) {}
        }
        try {
            Policy.copy(new ByteArrayInputStream(new byte[0]), out, -1);
            throw new AssertionError("Accepted an empty update");
        } catch (IOException refused) {}
    }
}
"""


if __name__ == "__main__":
    unittest.main()
