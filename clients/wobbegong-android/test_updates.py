"""Local wrapper checks. Cache the pinned ZXing JAR for offline JVM tests."""

from argparse import Namespace
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import xml.etree.ElementTree as ET
import zipfile

import build


class TrialTests(unittest.TestCase):
    def test_direct_router_requires_explicit_lab_abis_and_a_private_pin(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "router.pin"
            address = "192.168.1.8:19410#"
            key = "B" * 42 + "A"
            pin = address + key
            path.write_text(pin + "\n")
            for abis in (["x86_64"], ["arm64-v8a"], list(build.ABIS), list(reversed(build.ABIS))):
                self.assertEqual(build.lab_router(path, abis, False), pin)
            for abis, trial in [(None, False), ([], False), (["arm64-v8a"], True), (["arm64-v8a"] * 2, False),
                                (list(build.ABIS), True), (["x86_64"], True), (["other"], False),
                                (["x86_64", "other"], False), (["x86_64", []], False)]:
                with self.subTest(abis=abis, trial=trial), self.assertRaises(ValueError):
                    build.lab_router(path, abis, trial)
            for invalid in ("localhost:1#" + key, "127.0.0.1:1#" + key, "203.0.113.7:1#" + key,
                            "10.0.0.1:0#" + key, "10.0.0.1:65536#" + key, pin + "\n" + pin,
                            address + "A" * 43, pin[:-1], pin[:-1] + "B"):
                path.write_text(invalid)
                for abis in (["x86_64"], ["arm64-v8a"], list(build.ABIS)):
                    with self.assertRaises(ValueError):
                        build.lab_router(path, abis, False)

    @patch.object(build, "need", side_effect=lambda path: path)
    @patch.object(build, "cargo_build_packages", return_value=[])
    @patch.dict(os.environ, {build.LAB_ROUTER_ENV: "ambient"})
    def test_regular_build_ignores_ambient_lab_configuration(self, cargo, _need):
        for abi in ("x86_64", "arm64-v8a"):
            for pin in ("explicit", None):
                build.build_engine(abi, Path(), Path(), 1, "digest", None, pin)
                args, kwargs = cargo.call_args
                self.assertEqual(kwargs["env"].get(build.LAB_ROUTER_ENV), pin)
                self.assertIn("android-inbox-lab" if pin else "android-app", args[0])
                self.assertNotIn("experimental-remote", args[0])

    def test_explicit_trial_only(self):
        args = Namespace(trial_version=None, version_code=None, keystore=None,
                         key_alias=None, cert_sha256=None, abi=None, previous_trial_apk=None)
        self.assertFalse(build.validate_trial(args))
        with self.assertRaises(ValueError):
            build.validate_trial(Namespace(**{**vars(args), "previous_trial_apk": Path("trial.apk")}))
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

    @patch.object(build.subprocess, "check_output")
    def test_previous_trial_requires_a_newer_code_and_matching_identity(self, verify):
        cert = "ab" * 32
        args = Namespace(cert_sha256=cert.upper(), version_code=5, previous_trial_apk=None)
        verify.return_value = f"Signer #1 certificate SHA-256 digest: {cert}\n"

        def fixture(path, **changes):
            info = dict(package_name=build.TRIAL_PACKAGE, signer_sha256=cert, version_code=4)
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr(build.BUILD_INVENTORY, json.dumps({**info, **changes}))

        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            local = output / build.TRIAL_NAME
            build.check_trial_upgrade(output, "apksigner", args)
            verify.assert_not_called()
            for change in ({"version_code": 5}, {"version_code": 6}, {"version_code": "4"},
                           {"package_name": "org.wobbegong.android.test"}, {"signer_sha256": "cd" * 32}):
                fixture(local, **change)
                with self.subTest(change=change), self.assertRaises(SystemExit):
                    build.check_trial_upgrade(output, "apksigner", args)
            fixture(local)
            build.check_trial_upgrade(output, "apksigner", args)
            self.assertEqual(verify.call_args.args[0], ["apksigner", "verify", "--verbose", "--print-certs", local])
            args.previous_trial_apk = output / "published.apk"
            fixture(args.previous_trial_apk, version_code=7)
            with self.assertRaisesRegex(SystemExit, "higher than"):
                build.check_trial_upgrade(output, "apksigner", args)
            args.version_code = 8
            build.check_trial_upgrade(output, "apksigner", args)
            verify.return_value = verify.return_value.replace(cert, "cd" * 32)
            with self.assertRaisesRegex(SystemExit, "signing certificate"):
                build.check_trial_upgrade(output, "apksigner", args)

    def test_missing_trial_baseline_is_not_a_fresh_build(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            local = output / build.TRIAL_NAME
            args = Namespace(previous_trial_apk=None)
            build.sbom_path(local).write_text("{}", encoding="utf-8")
            with self.assertRaisesRegex(SystemExit, "without its APK"):
                build.check_trial_upgrade(output, "apksigner", args)
            args.previous_trial_apk = output / "missing.apk"
            with self.assertRaisesRegex(SystemExit, "missing or unreadable"):
                build.check_trial_upgrade(output, "apksigner", args)

    def test_trial_isolates_debug_vault_and_scopes_install_permission(self):
        ns = build.ANDROID
        with tempfile.TemporaryDirectory() as directory:
            def development(revision, lab=False):
                path = Path(directory) / "development.xml"
                root = ET.parse(build.development_manifest(path, revision, lab=lab)).getroot()
                self.assertEqual(root.get(ns + "versionName"), ("lab-" if lab else "test-") + revision)
                self.assertEqual(root.get(ns + "versionCode"), "1")
                return root

            debug = development("123456789abc")
            emulator = development("123456789abc-dirty", lab=True)
            lab = development("123456789abc", lab=True)
            trial = ET.parse(build.trial_manifest(
                Path(directory) / "AndroidManifest.xml", "0.1.3", 2)).getroot()
        self.assertEqual(debug.get("package"), "org.wobbegong.android.test")
        self.assertEqual(emulator.get("package"), lab.get("package"))
        self.assertEqual(debug.find("application").get(ns + "label"), "Wobbegong Test")
        self.assertEqual(lab.get("package"), "org.wobbegong.android.lab")
        self.assertEqual(lab.find("application").get(ns + "label"), "Wobbegong Lab")
        self.assertEqual(lab.find("application/activity").get(ns + "name"),
                         "org.wobbegong.android.test.MainActivity")
        self.assertEqual(lab.find("application").get(ns + "allowBackup"), "false")
        self.assertIsNone(lab.find("application/receiver"))
        self.assertEqual(trial.get("package"), "org.wobbegong.android.trial")
        self.assertEqual(trial.find("application/activity").get(ns + "name"),
                         "org.wobbegong.android.test.MainActivity")
        for manifest in (debug, trial, lab):
            share, = [activity for activity in manifest.findall("application/activity")
                      if activity.get(ns + "name") == "org.wobbegong.android.test.ShareTextActivity"]
            self.assertEqual(share.get(ns + "noHistory"), "true")
            self.assertEqual(share.get(ns + "excludeFromRecents"), "true")
            intent, = share.findall("intent-filter")
            action, = intent.findall("action")
            data, = intent.findall("data")
            self.assertEqual(action.get(ns + "name"), "android.intent.action.SEND")
            self.assertEqual(data.attrib, {ns + "mimeType": "text/plain"})
        self.assertEqual(trial.find("application/service").get(ns + "name"),
                         "org.wobbegong.android.test.MailboxCheckService")
        self.assertEqual(trial.get(ns + "versionCode"), "2")
        self.assertEqual(trial.get(ns + "versionName"), "0.1.3")
        permission = "android.permission.REQUEST_INSTALL_PACKAGES"
        self.assertIn(permission, [p.get(ns + "name") for p in trial.findall("uses-permission")])
        self.assertNotIn(permission, [p.get(ns + "name") for p in debug.findall("uses-permission")])
        self.assertNotIn(permission, [p.get(ns + "name") for p in lab.findall("uses-permission")])
        receiver = trial.find("application/receiver")
        self.assertEqual(receiver.get(ns + "exported"), "false")

    def test_wrong_qr_dependency_is_never_staged(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(build, "ROOT", Path(directory)):
            cached = Path(directory) / "target/android-deps" / f"core-{build.QR_VERSION}.jar"
            cached.parent.mkdir(parents=True)
            cached.write_bytes(bytes(build.QR_SIZE))
            with self.assertRaisesRegex(ValueError, "SHA-256"):
                build.qr_core(Path(directory))
            self.assertFalse((Path(directory) / cached.name).exists())

    def test_android_update_policy(self):
        manifest = ET.parse(build.APP / "AndroidManifest.xml")
        permissions = {p.get(build.ANDROID + "name") for p in manifest.findall("uses-permission")}
        self.assertEqual(permissions, {"android.permission.INTERNET", "android.permission.ACCESS_NETWORK_STATE",
                                       "android.permission.POST_NOTIFICATIONS", "android.permission.CAMERA"})
        features = {p.get(build.ANDROID + "name"): p.get(build.ANDROID + "required")
                    for p in manifest.findall("uses-feature")}
        self.assertEqual(features["android.hardware.camera"], "false")
        self.assertEqual(features["android.hardware.camera.autofocus"], "false")
        service, = manifest.findall("application/service")
        self.assertEqual(service.get(build.ANDROID + "exported"), "false")
        self.assertEqual(service.get(build.ANDROID + "permission"), "android.permission.BIND_JOB_SERVICE")
        sdk = os.environ.get("ANDROID_SDK_ROOT") or os.environ.get("ANDROID_HOME")
        jar = os.environ.get("ANDROID_JAR")
        if not jar and not sdk:
            self.skipTest("set ANDROID_HOME or ANDROID_JAR to compile the Android updater")
        jar = jar or str(Path(sdk) / "platforms" / f"android-{build.SDK_API}" / "android.jar")
        with tempfile.TemporaryDirectory() as directory:
            check = Path(directory) / "Check.java"
            check.write_text(JVM_CHECK, encoding="utf-8")
            classpath = os.pathsep.join([jar, str(build.qr_core(Path(directory)))])
            subprocess.run(["javac", "--release", "8", "-classpath", classpath, "-d", directory,
                            *sorted((build.APP / "src").rglob("*.java")), check], check=True)
            subprocess.run(["java", "-ea", "-classpath", os.pathsep.join([directory, classpath]),
                            "org.wobbegong.android.test.Check"], check=True)


JVM_CHECK = r"""
package org.wobbegong.android.test;
import org.wobbegong.android.test.MailboxCheckService.Interruption;
import android.content.SharedPreferences;
import android.content.pm.PackageInstaller;
import java.io.*;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketAddress;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Locale;
import java.util.Objects;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import org.wobbegong.android.test.AppUpdates.Policy;
import org.wobbegong.android.test.DocumentExport.Source;
import org.wobbegong.android.test.DocumentPicker.DraftCheck;
import org.wobbegong.android.test.MainActivity.ClientForeground;
import org.wobbegong.android.test.MainActivity.TransferPolicy;
import org.wobbegong.android.test.MainActivity.TransferSample;
import org.wobbegong.android.test.MainActivity.NativeRequest;
import org.wobbegong.android.test.MainActivity.StartupRetry;
import org.wobbegong.android.test.ShareTextActivity.Draft;
public class Check {
    private static HttpURLConnection fakeRequest(Source source, OutputStream request) throws IOException {
        return new HttpURLConnection(new URL("http://127.0.0.1" + source.endpoint)) {
            public void connect() { throw new AssertionError("No network in this fixture"); }
            public void disconnect() {}
            public boolean usingProxy() { return false; }
            public OutputStream getOutputStream() { return request; }
        };
    }

    private static void documentExports() throws IOException {
        String base = "/android/video-export/";
        String dm = base + "dm-12-123456ab/";
        Source video = Source.parse(dm + "0/mp4/4");
        assert video.endpoint.equals("/media/video/dm-12-123456ab/0");
        assert video.mime.equals("video/mp4") && video.filename.equals("video.mp4");
        assert video.accepts("video/mp4", 4);
        assert !video.accepts("video/webm", 4) && !video.accepts("video/mp4", 3);
        Source channel = Source.parse(base + "chmsg-12-123456ab/9999/webm/67108864");
        assert channel.endpoint.equals("/media/video/chmsg-12-123456ab/9999");
        assert channel.accepts("video/webm", 67108864);
        Source ogg = Source.parse(dm + "1/ogg/1");
        assert ogg.accepts("video/ogg", 1) && ogg.filename.equals("video.ogv");
        for (String[] format : new String[][] {
                {"quicktime", "mov"}, {"x-m4v", "m4v"}, {"x-matroska", "mkv"}, {"matroska", "mkv"}}) {
            Source clip = Source.parse(dm + "0/" + format[0] + "/4");
            assert clip.endpoint.equals(video.endpoint) && clip.filename.equals("video." + format[1]);
            assert clip.accepts("video/" + format[0], 4) && !clip.accepts("video/" + format[0], 3);
            assert !clip.accepts("video/mp4", 4);
            assert Source.parse(dm + "0/" + format[1] + "/4") == null;
        }
        assert !Source.parse(dm + "0/x-matroska/4").accepts("video/matroska", 4);
        for (String bad : new String[] {"../0/mp4/4", "01/mp4/4", "10000/mp4/4", "0/avi/4",
                                       "0/mp4/0", "0/mp4/04", "0/mp4/67108865"}) {
            assert Source.parse(dm + bad) == null;
        }
        byte[] bytes = {0, -1, 42, 10};
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        video.copy(new ByteArrayInputStream(bytes), out, 4, () -> false);
        assert Arrays.equals(out.toByteArray(), bytes);
        try {
            video.copy(new ByteArrayInputStream(bytes, 0, 3), out, 4, () -> false);
            throw new AssertionError("Accepted a truncated video");
        } catch (IOException refused) {}
        out.reset();
        ByteArrayInputStream input = new ByteArrayInputStream(bytes);
        try {
            video.copy(input, out, 4, () -> input.available() == 0);
            throw new AssertionError("Ignored cancellation during a read");
        } catch (IOException refused) {}
        assert out.size() == 0;

        String image = "/android/image-export/dm-12-123456ab/";
        for (String type : new String[] {"gif", "jpeg", "png", "webp"}) {
            Source picture = Source.parse(image + "0/" + type + "/4");
            assert picture.endpoint.equals("/media/image/dm-12-123456ab/0/" + type + "/4");
            assert picture.filename.equals("image." + (type.equals("jpeg") ? "jpg" : type));
            assert picture.accepts("image/" + type, 4);
            assert !picture.accepts("image/" + type, 5) && !picture.accepts("image/svg+xml", 4);
            assert picture.sameItem(Source.parse(picture.path));
            assert !picture.sameItem(Source.parse(image + "1/" + type + "/4"));
            out.reset();
            picture.copy(new ByteArrayInputStream(bytes), out, 4, () -> false);
            assert Arrays.equals(out.toByteArray(), bytes);
        }
        assert Source.parse("/android/image-export/chmsg-12-123456ab/9999/png/67108864") != null;
        for (String bad : new String[] {"0/svg/4", "0/jpg/4", "0/mp4/4", "00/gif/1", "10000/gif/1",
                                       "0/gif/0", "0/gif/04", "0/gif/67108865", "0/gif/4?other"}) {
            assert Source.parse(image + bad) == null;
        }
        Source gif = Source.parse(image + "0/gif/4");
        assert !gif.accepts("image/png", 4) && !gif.sameItem(Source.parse(image + "0/gif/3"));
        HttpURLConnection get = fakeRequest(gif, out);
        gif.prepareRequest(get, "fixture-cookie");
        assert get.getRequestMethod().equals("GET") && !get.getDoOutput();
        assert !get.getInstanceFollowRedirects() && !get.getUseCaches();
        assert "fixture-cookie".equals(get.getRequestProperty("Cookie"));
        assert "1".equals(get.getRequestProperty("X-Wbg-Ui-Request"));
        assert "same-origin".equals(get.getRequestProperty("Sec-Fetch-Site"));
        assert "empty".equals(get.getRequestProperty("Sec-Fetch-Dest"));
        assert "image/gif".equals(get.getRequestProperty("Accept"));
        out.reset();
        ByteArrayInputStream original = new ByteArrayInputStream(bytes);
        try {
            gif.copy(original, out, 4, () -> original.available() == 0);
            throw new AssertionError("Saved an image after cancellation");
        } catch (IOException refused) {}
        assert out.size() == 0;

        Source archive = Source.parse("/android/archive-export/12/34");
        assert archive.endpoint.equals("/api/v1/archives/discord/12/34");
        assert archive.accepts("application/json", 2);
        archive.copy(new ByteArrayInputStream("{}".getBytes(StandardCharsets.UTF_8)), out, 2, () -> false);
        String wrapped = "{\"format\":\"wobbegong.discord-channel\",\"version\":1,\"archive\":{}}\n";
        assert Arrays.equals(out.toByteArray(), wrapped.getBytes(StandardCharsets.UTF_8));

        String space = "/android/space-post-export/space-0123abcd/";
        String selection = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        Source posts = Source.parse(space + selection);
        assert posts.sameItem(Source.parse(space + selection));
        assert !posts.sameItem(Source.parse(space + "1" + selection.substring(1)));
        assert !posts.sameItem(Source.parse(space.replace("0123abcd", "0123abce") + selection));
        assert !posts.sameItem(archive);
        for (String bad : new String[] {
                space.replace("abcd", "ABCd") + selection, space.replace("abcd", "abc") + selection,
                space.replace("abcd", "../x") + selection, space + selection.substring(1),
                space + selection + "0", space + selection.toUpperCase(Locale.ROOT),
                space + selection + "/more", space + selection + "?other", space + "%30" + selection.substring(1)}) {
            assert Source.parse(bad) == null;
        }
        assert posts.endpoint.equals("/api/v1/spaces/space-0123abcd/export-mine");
        assert posts.filename.equals("wobbegong-space-posts.json") && posts.mime.equals("application/json");
        assert posts.accepts("application/json; charset=utf-8", 52L * 1024 * 1024);
        assert !posts.accepts("application/json", 52L * 1024 * 1024 + 1);
        assert !archive.accepts("application/json", 32L * 1024 * 1024 + 1);
        assert !posts.accepts("text/html", 8) && !posts.accepts("application/json", -1);
        ByteArrayOutputStream request = new ByteArrayOutputStream();
        HttpURLConnection local = fakeRequest(posts, request);
        posts.prepareRequest(local, "fixture-cookie");
        assert !local.getInstanceFollowRedirects() && !local.getUseCaches();
        assert local.getRequestMethod().equals("POST") && local.getDoOutput();
        assert "application/json".equals(local.getRequestProperty("Content-Type"));
        assert "1".equals(local.getRequestProperty("X-Wbg-Ui-Request"));
        assert "fixture-cookie".equals(local.getRequestProperty("Cookie"));
        String consent = "{\"user_consented\":true,\"selection\":\"" + selection + "\"}";
        assert Arrays.equals(request.toByteArray(), consent.getBytes(StandardCharsets.US_ASCII));
        byte[] plain = "{\"format\":\"wobbegong-space-posts\",\"posts\":[]}".getBytes(StandardCharsets.UTF_8);
        out.reset();
        posts.copy(new ByteArrayInputStream(plain), out, plain.length, () -> false);
        assert Arrays.equals(out.toByteArray(), plain);
    }

    private static void wifiReplies() throws Exception {
        // A private IP can belong to another router after switching networks.
        for (String end : new String[] {"changed", "cancelled", "replaced", "empty"}) {
            StringBuilder events = new StringBuilder();
            WifiRouterScan.ScanResults results = new WifiRouterScan.ScanResults(
                (status, hints) -> events.append(status).append(hints.size()).append(' '),
                millis -> events.append("watch ").append(millis).append(' '),
                () -> events.append("release "));
            results.replaceSuggestions();
            assert events.length() == 0; // Never replace a pending search.
            if (end.equals("empty")) {
                results.publish(java.util.Collections.emptyList());
                assert events.toString().equals("release ok0 ");
                continue;
            }
            results.publish(java.util.Collections.singletonList("192.168.1.7:21122"));
            assert events.toString().equals("watch 30000 ok1 ");
            if (end.equals("replaced")) results.replaceSuggestions();
            else results.finish(end);
            results.finish("changed");
            results.publish(java.util.Collections.singletonList("192.168.1.7:21122"));
            String reason = end.equals("changed") ? "changed" : "cancelled";
            assert events.toString().equals("watch 30000 ok1 release " + reason + "0 ");
        }
        assert WifiRouterScan.eligible(true, false, false, true);
        assert !WifiRouterScan.eligible(false, false, false, true);
        assert !WifiRouterScan.eligible(true, true, false, true);
        assert !WifiRouterScan.eligible(true, false, true, true);
        assert !WifiRouterScan.eligible(true, false, false, false);
        InetAddress local = InetAddress.getByName("192.168.1.11");
        InetAddress router = InetAddress.getByName("192.168.1.7");
        assert WifiRouterScan.usable(local, 25);
        for (int prefixLength : new int[] {15, 31, 32, 33}) {
            assert !WifiRouterScan.usable(local, prefixLength);
        }
        assert !WifiRouterScan.usable(InetAddress.getByName("203.0.113.7"), 25);

        // lan_discovery.rs uses an eight-byte magic, a 16-byte challenge and a big-endian port.
        byte[] request = WifiRouterScan.query("0123456789abcdef".getBytes(StandardCharsets.US_ASCII));
        byte[] prefix = "WBGLAN010123456789abcdef".getBytes(StandardCharsets.US_ASCII);
        assert Arrays.equals(request, Arrays.copyOf(prefix, 26));
        assert WifiRouterScan.hint(request, request, 26, router, 19410, local, 25) == null;
        byte[] reply = Arrays.copyOf(request, 27); // One extra byte detects truncation.
        reply[24] = 0x52;
        reply[25] = (byte) 0x82;
        assert "192.168.1.7:21122".equals(WifiRouterScan.hint(request, reply, 26, router, 19410, local, 25));
        assert WifiRouterScan.hint(request, reply, 26, router, 21122, local, 25) == null;
        for (int length : new int[] {25, 27}) {
            assert WifiRouterScan.hint(request, reply, length, router, 19410, local, 25) == null;
        }
        for (String source : new String[] {"192.168.1.0", "192.168.1.11", "192.168.1.127",
                                            "192.168.1.130", "127.0.0.1", "203.0.113.1"}) {
            assert WifiRouterScan.hint(request, reply, 26, InetAddress.getByName(source), 19410, local, 25) == null;
        }
        for (int index : new int[] {0, 8, 23}) {
            byte[] mismatch = reply.clone();
            mismatch[index] ^= 1;
            assert WifiRouterScan.hint(request, mismatch, 26, router, 19410, local, 25) == null;
        }
    }

    private static void expectInstallHint(int status, String hint) {
        assert Policy.installFailure(status).toLowerCase(Locale.ROOT).contains(hint) : hint;
    }

    private static void updateRecovery() {
        expectInstallHint(PackageInstaller.STATUS_FAILURE_STORAGE, "space");
        expectInstallHint(PackageInstaller.STATUS_FAILURE_BLOCKED, "blocked");
        expectInstallHint(PackageInstaller.STATUS_FAILURE_CONFLICT, "conflict");
        assert Policy.installFailure(PackageInstaller.STATUS_FAILURE_CONFLICT).contains("Never uninstall");
        expectInstallHint(PackageInstaller.STATUS_FAILURE_INCOMPATIBLE, "compatible");
        expectInstallHint(PackageInstaller.STATUS_FAILURE_INVALID, "invalid");
        expectInstallHint(PackageInstaller.STATUS_FAILURE_ABORTED, "stopped");
        expectInstallHint(PackageInstaller.STATUS_FAILURE_TIMEOUT, "timed out");
        expectInstallHint(PackageInstaller.STATUS_PENDING_USER_ACTION, "confirmation");
        String unknown = Policy.installFailure(Integer.MAX_VALUE);
        assert !unknown.trim().isEmpty() && unknown.equals(Policy.installFailure(Integer.MIN_VALUE));
        for (int status : new int[] {404, 410}) {
            assert Policy.downloadFailure(status).toLowerCase(Locale.ROOT).contains("unavailable");
        }
        assert Policy.downloadFailure(429).toLowerCase(Locale.ROOT).contains("later");
        String fallback = Policy.downloadFailure(598);
        assert !fallback.trim().isEmpty() && fallback.equals(Policy.downloadFailure(599));
    }

    private static void foregroundHandoff() {
        StringBuilder events = new StringBuilder();
        Runnable start = () -> events.append("start ");
        Runnable lock = () -> events.append("lock ");
        ClientForeground legacy = new ClientForeground(28, start, lock);
        legacy.resume();
        assert legacy.active();
        legacy.pause();
        assert !legacy.active() && events.toString().equals("start lock ");

        for (int api : new int[] {29, 35}) {
            events.setLength(0);
            ClientForeground client = new ClientForeground(api, start, lock);
            client.resume();
            client.pause(); // A background launch may never become top-resumed.
            client.topChanged(true); // A late callback cannot reopen the vault.
            client.resume();
            assert !client.active() && events.length() == 0;
            client.topChanged(true);
            client.topChanged(true);
            assert client.active() && events.toString().equals("start ");
            String updates = "/android/version-updates";
            assert Policy.canOpen(true, client.active(), true, true, "GET", updates, null, null);
            client.topChanged(false); // Another activity takes over without a pause.
            assert !client.active() && events.toString().equals("start lock ");
            assert !Policy.canOpen(true, client.active(), true, true, "GET", updates, null, null);
            assert !new StartupRetry().take(client.active(), false, true, false);
            client.topChanged(true);
            assert client.active() && events.toString().equals("start lock start ");

            client.topChanged(false);
            events.append("file "); // Picker result arrives before the following pause.
            client.pause();
            client.resume();
            assert !client.active() && events.toString().endsWith("lock file ");
            client.topChanged(true);
            client.pause(); // Fall back to pause even without a top-loss callback.
            assert !client.active() && events.toString().endsWith("lock file start lock ");
        }
    }

    // Exercise the Android worker's handoff without a real router or Android network.
    private static byte[] frames(int... lengths) throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        DataOutputStream out = new DataOutputStream(bytes);
        for (int length : lengths) {
            out.writeInt(length);
            if (length > 0 && length <= 131072) {
                byte[] payload = new byte[length];
                Arrays.fill(payload, (byte) (length / 1024));
                out.write(payload);
            }
        }
        return bytes.toByteArray();
    }

    private static DataInputStream pipe(byte[] address, int port, byte[] requests) throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        DataOutputStream out = new DataOutputStream(bytes);
        out.writeBytes("WMB1");
        out.writeByte(address.length == 4 ? 4 : 6);
        out.write(address);
        out.writeShort(port);
        out.write(requests);
        out.writeBytes("waiting\n");
        return new DataInputStream(new ByteArrayInputStream(bytes.toByteArray()));
    }

    private static class JobSocket extends Socket {
        final ByteArrayOutputStream sent = new ByteArrayOutputStream();
        final ByteArrayInputStream replies;
        InetSocketAddress destination;
        int timeout;
        JobSocket(byte[] frames) { replies = new ByteArrayInputStream(frames); }
        @Override public void setSoTimeout(int ms) { timeout = ms; }
        @Override public void connect(SocketAddress address, int ms) throws IOException {
            assert destination == null && ms > 0 && ms <= 10000;
            destination = (InetSocketAddress) address;
            assert !destination.isUnresolved();
        }
        @Override public InputStream getInputStream() { return replies; }
        @Override public OutputStream getOutputStream() { return sent; }
    }

    private static void mailboxPipe(String target) throws Exception {
        // Low or unknown battery must use the constrained first window.
        // A later check cannot claim first-job priority even after charging.
        for (int sdk : new int[]{28, 30, 31, 35}) {
            assert !MailboxCheckService.expediteLinkedCheck(sdk, 20_000, () -> false);
            assert MailboxCheckService.expediteLinkedCheck(sdk, 20_000, () -> true) == (sdk >= 31);
            assert !MailboxCheckService.expediteLinkedCheck(sdk, 1_800_000, () -> true);
        }
        for (boolean wifi : new boolean[]{true, false}) {
            for (boolean charged : new boolean[]{true, false}) {
                String status = MailboxCheckService.readiness(wifi, charged);
                assert status.contains("No checks started.");
                assert status.contains("Charge your phone") == !charged;
                assert status.contains("Connect to unmetered Wi-Fi") == !wifi;
                assert status.contains("Receive only") == (wifi && charged);
            }
        }
        assert "--mailbox-pipe".equals(new MailboxProcess().childMode(false));
        assert "--mailbox-pipe".equals(new MailboxProcess(false).childMode(false));
        assert "--mailbox-target".equals(new MailboxProcess(true).childMode(true));
        byte[] digest = (target + "\n").getBytes(StandardCharsets.US_ASCII);
        byte[] requests = frames(1024, 65536);
        byte[] ticket = new byte[48];
        java.nio.ByteBuffer.wrap(ticket).putLong(100).putLong(1000).putLong(14);
        MailboxCheckService.LinkedGrant grant = new MailboxCheckService.LinkedGrant(ticket, 50, 150);
        assert grant.current(50, 51, 151);
        assert !grant.current(49, 51, 151);
        assert !grant.current(50, 900, 151);
        assert !grant.current(50, 51, 1000);
        assert !grant.current(50, 51, 149);
        // A scheduler deadline can relax system constraints, never consent.
        byte[] longTicket = ticket.clone();
        java.nio.ByteBuffer.wrap(longTicket).putLong(8, 1_000_150);
        MailboxCheckService.LinkedGrant scheduled = new MailboxCheckService.LinkedGrant(longTicket, 50, 150);
        assert scheduled.remaining(50, 150) == 1_000_000;
        assert scheduled.remaining(60_050, 60_150) == 940_000;
        assert scheduled.remaining(60_050, 90_150) == 910_000;
        assert scheduled.remaining(90_050, 60_150) == 910_000;
        assert scheduled.remaining(60_050, 149) == 0;
        assert scheduled.remaining(1_000_050, 150) == 0;
        assert !grant.authorize(50, 150);
        assert scheduled.delayBeforeCheck(50, 60_050, 60_150) == -1;
        assert scheduled.authorize(60_050, 60_150);
        assert !scheduled.authorize(60_051, 60_151);
        assert scheduled.delayBeforeCheck(50, 60_050, 60_150) == 20_000;
        assert scheduled.delayBeforeCheck(49, 60_050, 60_150) == -1;
        assert scheduled.blockedAt(50, 80_049, 80_149, () -> {throw new AssertionError();}) == Interruption.STOPPED;
        assert scheduled.blockedAt(50, 80_050, 80_150, () -> false) == Interruption.BATTERY;
        assert scheduled.blockedAt(50, 80_050, 80_150, () -> true) == null;
        assert scheduled.blockedAt(50, 920_050, 920_150, () -> true) == null;
        assert scheduled.blockedAt(50, 920_050, 920_150, () -> false) == Interruption.BATTERY;
        assert scheduled.blockedAt(50, 920_050, 1_000_150, () -> true) == Interruption.STOPPED;
        assert scheduled.blockedAt(50, 1_000_050, 920_150, () -> true) == Interruption.STOPPED;
        assert !scheduled.scheduleNext(80_050, 80_150);
        scheduled.clear();
        assert scheduled.remaining(920_050, 920_150) == 0;
        assert scheduled.blockedAt(50, 920_050, 920_150, () -> true) == Interruption.STOPPED;
        // The same JobScheduler ID is reused for later checks. A callback
        // from the first check must lose authority after it finishes.
        byte[] repeatTicket = ticket.clone();
        java.nio.ByteBuffer.wrap(repeatTicket).putLong(8, 5_000_150);
        MailboxCheckService.LinkedGrant repeat = new MailboxCheckService.LinkedGrant(repeatTicket, 50, 150);
        assert !repeat.matches(50, 0);
        assert repeat.authorize(50, 150);
        assert repeat.matches(50, 20_050);
        assert !repeat.scheduleNext(20_049, 20_149);
        assert repeat.scheduleNext(30_050, 30_150);
        assert !repeat.matches(50, 20_050);
        assert !repeat.matches(49, 1_830_050);
        assert repeat.matches(50, 1_830_050);
        assert repeat.blockedAt(50, 1_830_049, 1_830_149, () -> {throw new AssertionError();}) == Interruption.STOPPED;
        assert repeat.blockedAt(50, 1_830_050, 1_830_150, () -> false) == Interruption.BATTERY;
        assert repeat.blockedAt(50, 1_830_050, 1_830_150, () -> true) == null;
        // At the repeat job's deadline, Android may relax constraints.
        // The app still checks the battery and counts from actual completion.
        assert repeat.blockedAt(50, 2_730_050, 2_730_150, () -> false) == Interruption.BATTERY;
        assert repeat.blockedAt(50, 2_730_050, 5_000_150, () -> true) == Interruption.STOPPED;
        assert repeat.blockedAt(50, 2_730_050, 2_730_150, () -> true) == null;
        assert repeat.scheduleNext(2_730_051, 2_730_151);
        assert repeat.matches(50, 4_530_051);
        assert !repeat.scheduleNext(4_530_051, 4_530_151);
        repeat.clear();
        assert !repeat.matches(50, 4_530_051);
        MailboxProcess linked = new MailboxProcess(grant.ticket);
        assert "--linked-mailbox-pipe".equals(linked.childMode(false));
        grant.clear();
        assert !grant.current(50, 51, 151) && Arrays.equals(grant.ticket, new byte[48]);
        JobSocket linkedSocket = new JobSocket(frames(4096, 131072));
        ByteArrayOutputStream privatePipe = new ByteArrayOutputStream();
        linked.exchange(null, () -> {
            assert Arrays.equals(privatePipe.toByteArray(), ticket);
            return linkedSocket;
        }, pipe(new byte[]{10, 0, 0, 1}, 3000, requests), privatePipe);
        assert Arrays.equals(linkedSocket.sent.toByteArray(), requests);
        assert linkedSocket.isClosed();
        byte[] group = Arrays.copyOf(ticket, 96);
        java.nio.ByteBuffer.wrap(group, 48, 48).putLong(100).putLong(700).putLong(15);
        MailboxCheckService.LinkedGrant batch = new MailboxCheckService.LinkedGrant(group, 50, 150);
        assert batch.count() == 2 && batch.expires == 700 && batch.duration == 550;
        assert batch.remaining(599, 699) == 1 && batch.remaining(600, 699) == 0;
        assert batch.current(50, 599, 699) && !batch.current(50, 600, 699) && !batch.current(50, 599, 700);
        for (int i = 0; i < 2; i++) {
            final byte[] expected = Arrays.copyOfRange(group, i * 48, (i + 1) * 48);
            java.nio.ByteBuffer.wrap(expected).putLong(8, 700);
            ByteArrayOutputStream workerPipe = new ByteArrayOutputStream();
            JobSocket socket = new JobSocket(frames(4096, 131072));
            assert batch.worker(i, 51, 151).exchange(null, () -> {
                assert Arrays.equals(workerPipe.toByteArray(), expected);
                return socket;
            }, pipe(new byte[]{10, 0, 0, 1}, 3000, requests), workerPipe);
            assert socket.isClosed();
        }
        linkedResponseLoss(batch, requests, target);
        separateDeadlines(requests);
        batch.clear();
        assert Arrays.equals(batch.ticket, new byte[96]);
        try { batch.worker(0, 51, 151); throw new AssertionError(); } catch (IllegalStateException expected) {}
        for (byte[] invalid : new byte[][] {new byte[0], Arrays.copyOf(group, 95), Arrays.copyOf(group, 240),
                java.nio.ByteBuffer.wrap(group.clone()).putLong(48, 101).array(),
                java.nio.ByteBuffer.wrap(group.clone()).putLong(56, 150).array(),
                java.nio.ByteBuffer.wrap(group.clone()).putLong(64, 14).array(),
                java.nio.ByteBuffer.wrap(group.clone()).putLong(64, 0).array()}) {
            try {
                new MailboxCheckService.LinkedGrant(invalid, 50, 150);
                throw new AssertionError();
            } catch (IllegalArgumentException expected) {}
        }
        byte[] loopback = {127, 0, 0, 1};
        byte[] loopback6 = new byte[16];
        loopback6[15] = 1;
        byte[] ula = loopback6.clone();
        ula[0] = (byte) 0xfd;
        for (byte[] ip : new byte[][] {loopback, {10, 0, 0, 1}, {(byte) 172, 31, 1, 3},
                {(byte) 192, (byte) 168, 44, 1}, loopback6, ula}) {
            int firstReply = ip.length == 4 ? 4096 : 16384;
            JobSocket socket = new JobSocket(frames(firstReply, 131072, 16384));
            DataInputStream child = pipe(ip, 65535, requests);
            ByteArrayOutputStream input = new ByteArrayOutputStream();
            // Copy consent changes only the worker mode, never the Wi-Fi or two-round limit.
            MailboxProcess process = new MailboxProcess(ip == ula);
            assert (ip == ula ? "--mailbox-copy-pipe" : "--mailbox-pipe").equals(process.childMode(false));
            process.exchange(target, () -> {
                assert Arrays.equals(input.toByteArray(), digest);
                return socket;
            }, child, input);
            assert socket.isClosed() && socket.timeout > 0 && socket.timeout <= 10000;
            assert Arrays.equals(socket.destination.getAddress().getAddress(), ip);
            assert socket.destination.getPort() == 65535 && Arrays.equals(socket.sent.toByteArray(), requests);
            assert socket.replies.available() == 16384 + 4; // Exactly two replies.
            byte[] result = new byte[8];
            child.readFully(result);
            assert "waiting".equals(process.parseResult(false, result));
            assert Arrays.equals(Arrays.copyOfRange(input.toByteArray(), 65, input.size()), frames(firstReply, 131072));
        }
        byte[] mapped = new byte[16];
        mapped[10] = mapped[11] = (byte) 0xff;
        mapped[12] = 127;
        mapped[15] = 1;
        for (byte[] ip : new byte[][] {{8, 8, 8, 8}, {(byte) 169, (byte) 254, 0, 1},
                {(byte) 172, 32, 0, 1}, new byte[16], mapped, loopback}) {
            try {
                new MailboxProcess().exchange(target, () -> { throw new AssertionError("Unexpected socket"); },
                    pipe(ip, ip == loopback ? 0 : 19410, requests), new ByteArrayOutputStream());
                throw new AssertionError("Invalid mailbox destination");
            } catch (IOException refused) {}
        }
        for (String prefix : new String[] {"WMB2\4", "WMB1" + "4", "WMB1\5", "WMB1\6"}) {
            try {
                DataInputStream invalid = new DataInputStream(new ByteArrayInputStream(
                    (prefix + "123456").getBytes(StandardCharsets.US_ASCII)));
                new MailboxProcess().exchange(target, () -> { throw new AssertionError("Unexpected socket"); },
                    invalid, new ByteArrayOutputStream());
                throw new AssertionError("Invalid pipe header passed");
            } catch (IOException refused) {}
        }
        for (int length : new int[] {-1, 0, 1023, 2048, 131073, Integer.MAX_VALUE, 4096}) {
            byte[] bad = length == 4096 ? Arrays.copyOf(frames(length), 42) : frames(length);
            for (boolean inbound : new boolean[] {false, true}) {
                JobSocket socket = new JobSocket(inbound ? bad : requests);
                ByteArrayOutputStream input = new ByteArrayOutputStream();
                try {
                    new MailboxProcess().exchange(target, () -> socket,
                        pipe(loopback, 19410, inbound ? requests : bad), input);
                    throw new AssertionError("Invalid or incomplete frame passed");
                } catch (IOException refused) {}
                assert socket.isClosed() && Arrays.equals(input.toByteArray(), digest);
                assert socket.sent.size() == (inbound ? 4 + 1024 : 0);
            }
        }
        MailboxProcess cancelled = new MailboxProcess();
        CountDownLatch closed = new CountDownLatch(1);
        JobSocket socket = new JobSocket(requests) {
            @Override public void close() throws IOException { super.close(); closed.countDown(); }
            @Override public void connect(SocketAddress address, int ms) throws IOException {
                cancelled.cancel();
                try {
                    assert closed.await(1, TimeUnit.SECONDS) : "Cancellation must close the socket during connect";
                } catch (InterruptedException failure) { throw new AssertionError(failure); }
            }
        };
        try {
            cancelled.exchange(target, () -> socket, pipe(loopback, 19410, requests), new ByteArrayOutputStream());
            throw new AssertionError("Cancelled mailbox check returned");
        } catch (InterruptedIOException refused) {}
        assert socket.sent.size() == 0;
    }

    private static void separateDeadlines(byte[] requests) throws Exception {
        // The first and third grants expire before the next scheduled pass.
        long[] ends = {60_150, 4_000_150, 90_150, 6_000_150};
        byte[] group = new byte[48 * ends.length];
        for (int i = 0; i < ends.length; i++)
            java.nio.ByteBuffer.wrap(group, 48 * i, 48).putLong(100).putLong(ends[i]).putLong(i + 1);
        MailboxCheckService.LinkedGrant together = new MailboxCheckService.LinkedGrant(group, 50, 150);
        assert together.mixedDeadlines() && together.authorize(50, 150);
        assert !together.authorize(51, 151, true);
        assert !together.scheduleNext(20_050, 20_150);
        assert together.nextInbox(0, 60_050, 60_150) == 4;
        assert Arrays.equals(together.ticket, new byte[group.length]);
        MailboxCheckService.LinkedGrant late = new MailboxCheckService.LinkedGrant(group, 50, 150);
        assert !late.authorize(40_050, 40_150, true);
        assert late.deadline(1) == ends[0];
        late.clear();
        MailboxCheckService.LinkedGrant split = new MailboxCheckService.LinkedGrant(group, 50, 150);
        assert split.authorize(50, 150, true);
        assert Arrays.equals(split.ticket, group);
        assert !split.authorize(51, 151, true);
        assert split.remaining(50, 150) == 6_000_000;
        assert split.scheduleNext(20_050, 20_150);
        // Elapsed time alone can retire an inbox, as can wall time.
        assert split.retireExpired(60_050, 20_150) == 30_000;
        assert split.deadline(0) == 0 && split.deadline(2) == ends[2];
        assert split.nextInbox(0, 60_051, 90_150) == 1;
        assert split.nextInbox(2, 60_051, 90_150) == 3;
        for (int i : new int[]{0, 2}) {
            assert Arrays.equals(Arrays.copyOfRange(split.ticket, 48*i, 48*i+48), new byte[48]);
            try { split.worker(i, 51, 151); throw new AssertionError("Expired ticket returned"); }
            catch (IllegalStateException expired) {}
        }
        assert split.blockedAt(50, 1_820_050, 1_820_150, () -> true) == null;
        assert split.blockedAt(50, 1_820_050, 1_820_150, () -> false) == Interruption.BATTERY;
        ByteArrayOutputStream pipe = new ByteArrayOutputStream();
        assert split.worker(1, 1_820_050, 1_820_150).exchange(null, () -> {
            // At socket creation only the ticket has crossed the pipe.
            assert Arrays.equals(pipe.toByteArray(), Arrays.copyOfRange(group, 48, 96));
            return new JobSocket(frames(4096, 131072));
        }, pipe(new byte[]{10, 0, 0, 1}, 3000, requests), pipe);
        MailboxCheckService.LinkedPass alerts = new MailboxCheckService.LinkedPass(split);
        assert alerts.accept(1, "copied", ends[1]) && alerts.accept(3, "empty", ends[3]);
        assert alerts.alertDeadline() == ends[1];
        assert split.remainingUntil(alerts.alertDeadline(), 4_000_050, 4_000_150) == 0;
        assert split.nextInbox(0, 4_000_050, 4_000_150) == 3;
        assert split.retireExpired(6_000_050, 6_000_150) == 0;
        assert Arrays.equals(split.ticket, new byte[group.length]);
        assert !split.scheduleNext(6_000_050, 6_000_150);
        split.clear();

        // The timer may cancel an in-flight worker before its callback,
        // or the callback can see the deadline first after a device sleep.
        for (boolean timerFirst : new boolean[]{false, true}) {
            MailboxCheckService.LinkedGrant live = new MailboxCheckService.LinkedGrant(group, 50, 150);
            assert live.authorize(50, 150, true);
            MailboxCheckService.LinkedPass pass = new MailboxCheckService.LinkedPass(live);
            long deadline = live.deadline(0);
            // Moving the wall clock back cannot revive a retired ticket.
            if (timerFirst) live.retireExpired(20_050, 60_150);
            assert pass.completed(0, timerFirst ? null : "copied", deadline,
                timerFirst ? 20_051 : 60_050, 20_151);
            assert !pass.canRepeat() && pass.outcome() == null && pass.alertDeadline() == 0;
            assert live.deadline(0) == 0 && live.nextInbox(1, 60_051, 60_151) == 1;
            assert pass.completed(1, "empty", ends[1], 60_052, 60_152);
            assert pass.canRepeat() && pass.outcome() == null;
            assert pass.completed(2, "copied", ends[2], 60_053, 60_153);
            assert "copied".equals(pass.outcome()) && pass.alertDeadline() == ends[2];
            assert live.scheduleNext(60_054, 60_154);
            assert live.nextInbox(0, 1_860_054, 1_860_154) == 1;
            assert live.nextInbox(2, 1_860_054, 1_860_154) == 3;
            live.clear();
            assert !pass.completed(3, "copied", ends[3], 1_860_055, 1_860_155) && !pass.canRepeat();
        }
        MailboxCheckService.LinkedGrant active = new MailboxCheckService.LinkedGrant(group, 50, 150);
        assert active.authorize(50, 150, true);
        MailboxCheckService.LinkedPass failure = new MailboxCheckService.LinkedPass(active);
        assert !failure.completed(0, null, ends[0], 60_049, 60_149) && !failure.canRepeat();
        active.clear();
        MailboxCheckService.LinkedGrant lost = new MailboxCheckService.LinkedGrant(group, 50, 150);
        assert lost.authorize(50, 150, true);
        MailboxCheckService.LinkedPass loss = new MailboxCheckService.LinkedPass(lost);
        assert loss.completed(0, MailboxProcess.LINKED_RESPONSE_LOST, ends[0], 60_049, 60_149);
        assert loss.completed(1, "copied", ends[1], 60_051, 60_151);
        assert !loss.canRepeat() && !lost.scheduleNext(60_051, 60_151);
        assert MailboxCheckService.takeInterruption(60_052) == Interruption.RESPONSE_LOST;
        lost.clear();
        MailboxCheckService.LinkedGrant common = new MailboxCheckService.LinkedGrant(group, 50, 150);
        assert common.authorize(50, 150);
        MailboxCheckService.LinkedPass ended = new MailboxCheckService.LinkedPass(common);
        assert !ended.completed(0, null, ends[0], 60_050, 60_150) && !ended.canRepeat();
        common.clear();
    }

    private static void linkedResponseLoss(MailboxCheckService.LinkedGrant batch, byte[] requests,
                                           String target) throws Exception {
        byte[] ip = {10, 0, 0, 1};
        byte[] handshake = frames(4096);
        String lost = MailboxProcess.LINKED_RESPONSE_LOST;
        assert batch.worker(0, 51, 151).parseResult(false, (lost + "\n").getBytes(StandardCharsets.US_ASCII)) == null;
        for (IOException error : new IOException[] {new EOFException(), new java.net.SocketException(),
                new java.net.SocketTimeoutException()}) {
            JobSocket broken = new JobSocket(handshake) {
                @Override public InputStream getInputStream() {
                    return new SequenceInputStream(replies, new InputStream() {
                        @Override public int read() throws IOException { throw error; }
                    });
                }
            };
            ByteArrayOutputStream input = new ByteArrayOutputStream();
            assert !batch.worker(0, 51, 151).exchange(null, () -> broken, pipe(ip, 3000, requests), input);
            assert broken.isClosed() && Arrays.equals(broken.sent.toByteArray(), requests);
            assert input.size() == 48 + handshake.length;
        }
        byte[] truncated = Arrays.copyOf(frames(4096, 1024), handshake.length + 8);
        ByteArrayOutputStream partialPipe = new ByteArrayOutputStream();
        assert !batch.worker(0, 51, 151).exchange(null, () -> new JobSocket(truncated),
            pipe(ip, 3000, requests), partialPipe);
        assert partialPipe.size() == 48 + handshake.length; // Never hand off a partial frame.
        MailboxProcess cancelled = batch.worker(0, 51, 151);
        JobSocket stopped = new JobSocket(handshake) {
            @Override public InputStream getInputStream() {
                return new SequenceInputStream(replies, new InputStream() {
                    @Override public int read() {
                        cancelled.cancel();
                        return -1;
                    }
                });
            }
        };
        try {
            cancelled.exchange(null, () -> stopped, pipe(ip, 3000, requests), new ByteArrayOutputStream());
            throw new AssertionError("Cancellation mistaken for a lost response");
        } catch (InterruptedIOException refused) {}
        // A broken handshake, invalid frame size, child failure or ordinary
        // mailbox error must still abort rather than advancing to a sibling.
        for (byte[] replies : new byte[][] {new byte[0], frames(4096, 2048)}) {
            try {
                batch.worker(0, 51, 151).exchange(null, () -> new JobSocket(replies),
                    pipe(ip, 3000, requests), new ByteArrayOutputStream());
                throw new AssertionError("Invalid router exchange continued");
            } catch (IOException refused) {}
        }
        try {
            batch.worker(0, 51, 151).exchange(null, () -> new JobSocket(handshake),
                pipe(ip, 3000, frames(1024)), new ByteArrayOutputStream());
            throw new AssertionError("Missing child request continued");
        } catch (IOException refused) {}
        try {
            new MailboxProcess(true).exchange(target, () -> new JobSocket(handshake),
                pipe(ip, 3000, requests), new ByteArrayOutputStream());
            throw new AssertionError("Ordinary mailbox response loss continued");
        } catch (EOFException refused) {}
        for (String result : new String[] {"copied", "waiting", "empty"}) {
            for (boolean first : new boolean[] {true, false}) {
                MailboxCheckService.LinkedGrant original = new MailboxCheckService.LinkedGrant(batch.ticket, 50, 150);
                MailboxCheckService.LinkedPass partial = new MailboxCheckService.LinkedPass(original);
                assert partial.accept(0, first ? lost : result, 700) && partial.accept(1, first ? result : lost, 700);
                assert !partial.canRepeat();
                if ("empty".equals(result)) assert partial.outcome() == null;
                else assert result.equals(partial.outcome());
            }
        }
        MailboxCheckService.LinkedPass pass = new MailboxCheckService.LinkedPass(batch);
        assert pass.accept(0, "empty", 700) && pass.accept(1, "empty", 700) && pass.canRepeat();
        assert "empty".equals(pass.outcome());
        assert pass.accept(0, "copied", 700) && pass.canRepeat();
        assert !pass.accept(1, null, 700) && !pass.canRepeat() && "copied".equals(pass.outcome());
        continueOtherInboxes(lost);
    }

    private static void continueOtherInboxes(String lost) {
        byte[] group = new byte[96];
        java.nio.ByteBuffer.wrap(group).putLong(100).putLong(4_000_150).putLong(1);
        java.nio.ByteBuffer.wrap(group, 48, 48).putLong(100).putLong(6_000_150).putLong(2);
        MailboxCheckService.LinkedGrant defaults = new MailboxCheckService.LinkedGrant(group, 50, 150);
        assert defaults.authorize(50, 150, true);
        assert !defaults.authorize(51, 151, true, true);
        MailboxCheckService.LinkedPass stopped = new MailboxCheckService.LinkedPass(defaults);
        assert stopped.accept(0, lost, defaults.deadline(0));
        assert stopped.accept(1, "copied", defaults.deadline(1));
        assert "copied".equals(stopped.outcome()) && !stopped.canRepeat();
        assert !defaults.scheduleNext(20_050, 20_150);
        defaults.clear();
        assert MailboxCheckService.takeInterruption(20_050) == Interruption.RESPONSE_LOST;
        assert MailboxCheckService.takeInterruption(20_051) == null;
        for (int dropped : new int[]{0, 1}) {
            int other = 1 - dropped;
            MailboxCheckService.LinkedGrant grant = new MailboxCheckService.LinkedGrant(group, 50, 150);
            assert grant.authorize(50, 150, true, true);
            MailboxCheckService.LinkedPass first = new MailboxCheckService.LinkedPass(grant);
            for (int i = 0; i < 2; i++)
                assert first.accept(i, i == dropped ? lost : "empty", grant.deadline(i));
            assert first.outcome() == null && first.canRepeat();
            assert Arrays.equals(Arrays.copyOfRange(grant.ticket, 48*dropped, 48*dropped+48), new byte[48]);
            try { grant.worker(dropped, 51, 151); throw new AssertionError("Dropped inbox returned"); }
            catch (IllegalStateException droppedKey) {}
            assert grant.scheduleNext(20_050, 20_150);
            assert grant.nextInbox(0, 1_820_050, 1_820_150) == other;
            assert grant.nextInbox(other + 1, 1_820_050, 1_820_150) == 2;
            MailboxCheckService.LinkedPass later = new MailboxCheckService.LinkedPass(grant);
            assert later.accept(other, "empty", grant.deadline(other));
            assert later.outcome() == null && later.canRepeat();
            assert grant.scheduleNext(1_820_050, 1_820_150);
            MailboxCheckService.LinkedPass alert = new MailboxCheckService.LinkedPass(grant);
            assert alert.accept(other, "copied", grant.deadline(other));
            assert "copied".equals(alert.outcome()) && alert.alertDeadline() == grant.deadline(other);
            assert grant.scheduleNext(3_620_050, 3_620_150) == (other == 1);
            grant.clear();
        }
        MailboxCheckService.LinkedGrant aborted = new MailboxCheckService.LinkedGrant(group, 50, 150);
        assert aborted.authorize(50, 150, true, true);
        MailboxCheckService.LinkedPass fatal = new MailboxCheckService.LinkedPass(aborted);
        assert fatal.accept(0, "copied", aborted.deadline(0));
        assert !fatal.accept(1, null, aborted.deadline(1)) && !fatal.canRepeat();
        assert "copied".equals(fatal.outcome()) && fatal.alertDeadline() == aborted.deadline(0);
        aborted.clear();
        MailboxCheckService.LinkedGrant grant = new MailboxCheckService.LinkedGrant(group, 50, 150);
        assert grant.authorize(50, 150, false, true);
        assert grant.deadline(1) == 4_000_150;
        MailboxCheckService.LinkedPass none = new MailboxCheckService.LinkedPass(grant);
        assert none.accept(0, lost, grant.deadline(0)) && none.accept(1, lost, grant.deadline(1));
        assert !none.canRepeat() && !grant.scheduleNext(20_050, 20_150);
        assert Arrays.equals(grant.ticket, new byte[96]);
        assert MailboxCheckService.takeInterruption(4_000_050) == null;

        // Job cancellation leaves a short-lived anonymous warning, never
        // a valid worker key. Both elapsed and wall-clock bounds apply.
        MailboxCheckService.LinkedGrant cancelled = new MailboxCheckService.LinkedGrant(group, 50, 150);
        cancelled.recordInterruption(51, 151, Interruption.STOPPED);
        assert MailboxCheckService.takeInterruption(52) == null;
        assert cancelled.authorize(52, 152);
        cancelled.recordInterruption(20_052, 20_152, Interruption.STOPPED);
        cancelled.clear();
        assert Arrays.equals(cancelled.ticket, new byte[96]);
        assert MailboxCheckService.takeInterruption(20_053) == Interruption.STOPPED;
        cancelled.recordInterruption(20_054, 20_154, Interruption.STOPPED);
        assert MailboxCheckService.takeInterruption(20_055) == null;
        MailboxCheckService.LinkedGrant ending = new MailboxCheckService.LinkedGrant(group, 50, 150);
        assert ending.authorize(52, 152);
        ending.recordInterruption(20_052, 4_000_148, Interruption.STOPPED);
        assert MailboxCheckService.takeInterruption(20_054) == null;
        ending.recordInterruption(4_000_050, 20_152, Interruption.STOPPED);
        assert MailboxCheckService.takeInterruption(4_000_051) == null;
        ending.clear();
        assert MailboxCheckService.systemInterruption(
            android.app.job.JobParameters.STOP_REASON_CONSTRAINT_CONNECTIVITY) == Interruption.WIFI;
        assert MailboxCheckService.systemInterruption(
            android.app.job.JobParameters.STOP_REASON_CONSTRAINT_BATTERY_NOT_LOW) == Interruption.BATTERY;
        assert MailboxCheckService.systemInterruption(
            android.app.job.JobParameters.STOP_REASON_TIMEOUT) == Interruption.STOPPED;
        // A stopped repeat check gives one local explanation, never an
        // extension of the grant, even after an earlier response was lost.
        for (Interruption cause : new Interruption[]{Interruption.WIFI, Interruption.BATTERY,
                Interruption.NOTIFICATIONS}) {
            MailboxCheckService.LinkedGrant denied = new MailboxCheckService.LinkedGrant(group, 50, 150);
            assert denied.authorize(50, 150, true, true);
            denied.dropInbox(0);
            assert denied.scheduleNext(20_050, 20_150);
            denied.recordInterruption(1_820_050, 1_820_150, cause);
            denied.clear();
            assert MailboxCheckService.takeInterruption(1_820_051) == cause;
            assert MailboxCheckService.takeInterruption(1_820_052) == null;
            assert !denied.scheduleNext(1_820_053, 1_820_153);
        }
    }

    private static void pickerDrafts() {
        DraftCheck check = new DraftCheck();
        Object paused = check.begin();
        check.cancel();
        Object current = check.begin();
        assert check.finish(paused, true, "true") == DraftCheck.Action.IGNORE && check.busy();
        assert check.finish(current, true, "true") == DraftCheck.Action.OPEN && !check.busy();
        assert check.finish(current, true, "true") == DraftCheck.Action.IGNORE;
        assert check.finish(check.begin(), false, "true") == DraftCheck.Action.IGNORE;
        for (String reply : new String[] {"false", null, "null", "1", "\"true\""}) {
            Object pending = check.begin();
            assert check.finish(pending, true, reply) == DraftCheck.Action.WARN;
            assert check.finish(pending, true, "true") == DraftCheck.Action.IGNORE;
        }
    }

    private static void shareDraft() {
        String limit = new String(new char[4096]).replace('\0', 'x');
        assert Draft.from(limit, 0) != null;
        for (String bad : new String[] {null, "", " \r\n", "\u200b", "x\ry", "x\0y", "x\u202e",
                                        "\ud800", limit + "x"}) {
            assert Draft.from(bad, 0) == null;
        }
        Draft draft = Draft.from("a'\"\r\n\ud83d\udc1f", 0);
        String first = draft.begin(1);
        assert first.matches("[0-9a-f]{32}") && draft.begin(2) == null;
        assert draft.afterCheck(first, false, 3) == null;
        draft.declined(first);
        String next = draft.begin(4);
        assert !first.equals(next) && draft.afterCheck(first, true, 5) == null;
        assert "a'\"\n\ud83d\udc1f".equals(draft.afterCheck(next, true, 6));
        assert draft.afterCheck(next, true, 7) == null;
        draft.clear();
        assert draft.begin(8) == null && draft.afterCheck(next, true, 9) == null;
        Draft late = Draft.from("test", 0);
        assert late.afterCheck(late.begin(119999), true, 120000) == null;
    }

    private static void rejectCopy(LinkScanner.CopyScan scan, String text) {
        try {
            scan.accept(text);
            throw new AssertionError("Unexpected copy frame accepted");
        } catch (IllegalArgumentException expected) { }
    }

    private static String decodeTestQr(String code) throws Exception {
        int size = 720;
        com.google.zxing.common.BitMatrix qr = new com.google.zxing.qrcode.QRCodeWriter()
            .encode(code, com.google.zxing.BarcodeFormat.QR_CODE, size, size,
                java.util.Collections.singletonMap(com.google.zxing.EncodeHintType.ERROR_CORRECTION,
                    com.google.zxing.qrcode.decoder.ErrorCorrectionLevel.M));
        byte[] frame = new byte[size * size];
        for (int i = 0; i < frame.length; i++) frame[i] = (byte)(qr.get(i % size, i / size) ? 0 : 255);
        String result = LinkScanner.decode(frame, size, size);
        assert code.equals(result);
        return result;
    }

    private static void linkScanner() throws Exception {
        String body = String.join("", java.util.Collections.nCopies(171, "a"));
        String account = "WBG0:" + body.substring(0, 42) + "A";
        assert !LinkScanner.matches(account, NativeRequest.ACCOUNT);
        String contactCode = "WBG-INBOX-CONTACT-1:" + account;
        String group = "WBG-INBOX-CONTACTS-1:" + account;
        String pair = group + "," + account.replace('a', 'b');
        String four = pair + "," + account.replace('a', 'c') + "," + account.replace('a', 'd');
        String find = "WBG-FIND-CONTACTS-1:" + account;
        String findFour = four.replace("WBG-INBOX-CONTACTS-1:", "WBG-FIND-CONTACTS-1:");
        for (String code : new String[]{decodeTestQr(pair), decodeTestQr(four), decodeTestQr(find), decodeTestQr(findFour)})
            for (NativeRequest action : NativeRequest.values())
                assert LinkScanner.matches(code, action) == (action == NativeRequest.CONTACT);
        for (String bad : new String[]{find + "," + account, find + "\n", findFour + "," + account.replace('a', 'e'),
                group, pair + "," + account, pair + "\n", pair + ",10.0.2.2:123",
                four + "," + account.replace('a', 'e'), pair.substring(0, pair.length() - 1) + "B"})
            assert !LinkScanner.matches(bad, NativeRequest.CONTACT);
        for (NativeRequest action : NativeRequest.values())
            assert LinkScanner.matches(contactCode, action) == (action == NativeRequest.CONTACT);
        assert !LinkScanner.matches(account, NativeRequest.CONTACT);
        assert !LinkScanner.matches(contactCode + "\n", NativeRequest.CONTACT);
        assert !LinkScanner.matches(contactCode.substring(0, contactCode.length() - 1) + "B", NativeRequest.CONTACT);
        assert !LinkScanner.matches("WBG-LINK-ACCOUNT-1:" + account.replace('A', 'B'), NativeRequest.ACCOUNT);
        String pin = "#" + body.substring(0, 42) + "A";
        for (String address : new String[]{"192.168.1.8:65535", "10.0.2.2:123", "172.31.0.1:1", "127.0.0.1:123"}) {
            String invitation = decodeTestQr(address + pin);
            for (NativeRequest action : NativeRequest.values())
                assert LinkScanner.matches(invitation, action) == (action == NativeRequest.ROUTER);
        }
        for (String address : new String[]{"10.0.0.1:0", "10.0.0.1:65536", "10.0.256.2:12", "8.8.8.8:1",
                "127.0.0.2:1", "172.32.1.1:1", "10.02.0.4:1", "localhost:1", "https://10.0.0.1:2"})
            assert !LinkScanner.matches(address + pin, NativeRequest.ROUTER);
        for (String malformed : new String[]{pin + "\n", pin + "?key", pin.replace('A', 'B'), pin.replace('a', 'A')})
            assert !LinkScanner.matches("10.0.2.2:123" + malformed, NativeRequest.ROUTER);
        String request = "WBG-REQUEST-1:" + body + "0123456789Q";
        assert !LinkScanner.matches(request.replace('Q', 'B'), NativeRequest.DEVICE_REQUEST);
        assert !LinkScanner.matches(body.substring(0, 64), NativeRequest.DEVICE_ID);
        String update = (body + body).substring(0, 224);
        String continuation = (body + body).substring(0, 266);
        assert !LinkScanner.matches("WBG-SHARED-CHATS-1:" + update, NativeRequest.UPDATE_REQUEST);
        assert !LinkScanner.matches("WBG-CATCHUP-1:" + continuation + "B", NativeRequest.UPDATE_REQUEST);
        for (String code : new String[]{"WBG-HISTORY-2:" + update, "WBG-CATCHUP-1:" + continuation + "0",
                "WBG-SHARED-CHATS-1:" + update}) {
            String result = decodeTestQr(code);
            for (NativeRequest action : NativeRequest.values())
                assert LinkScanner.matches(result, action) ==
                    ((action == NativeRequest.UPDATE_REQUEST && !code.startsWith("WBG-SHARED-CHATS-1:"))
                    || (action == NativeRequest.SHARE_REQUEST && !code.startsWith("WBG-HISTORY-2:")));
            assert !LinkScanner.matches(result + "a", NativeRequest.UPDATE_REQUEST);
            assert !LinkScanner.matches(result + "a", NativeRequest.SHARE_REQUEST);
        }
        for (NativeRequest kind : new NativeRequest[]{NativeRequest.APPROVAL, NativeRequest.REVOCATION,
                NativeRequest.ACCOUNT, NativeRequest.DEVICE_REQUEST, NativeRequest.DEVICE_ID}) {
            String code = kind == NativeRequest.DEVICE_REQUEST ? request :
                kind == NativeRequest.DEVICE_ID ? "WBG-LINK-DEVICE-1:" + body.substring(0, 64) :
                kind == NativeRequest.ACCOUNT ? "WBG-LINK-ACCOUNT-1:" + account :
                kind == NativeRequest.REVOCATION ? "WBG-REVOKED-1:" + body : "WBG-APPROVAL-2:" + body + "." + body.substring(0, 43);
            String result = decodeTestQr(code);
            rejectCopy(LinkScanner.CopyScan.forRequest(NativeRequest.COPY), result);
            for (NativeRequest action : NativeRequest.values())
                assert LinkScanner.matches(result, action) == (action == kind);
            assert !LinkScanner.matches(result + "\n", kind);
            assert !LinkScanner.matches(result.replace('a', '/'), kind);
            assert !LinkScanner.matches(result.substring(0, result.length() - 1), kind);
            assert !LinkScanner.matches("https://example.org", kind);
            assert !LinkScanner.matches(null, kind);
            assert LinkScanner.decode(new byte[500 * 500], 500, 499) == null;
        }
        String prefix = "WBG-HISTORY-COPY-2:";
        byte[] wire = new byte[4096];
        new java.util.Random(327).nextBytes(wire);
        java.util.Base64.Encoder encoder = java.util.Base64.getUrlEncoder().withoutPadding();
        String single = prefix + encoder.encodeToString(Arrays.copyOf(wire, 1024));
        LinkScanner.CopyScan scan = LinkScanner.CopyScan.forRequest(NativeRequest.COPY);
        assert single.equals(scan.accept(decodeTestQr(single)));
        for (NativeRequest action : NativeRequest.values()) assert !LinkScanner.matches(single, action);
        rejectCopy(scan, single + "a");
        String payload = encoder.encodeToString(wire);
        String full = prefix + payload;
        byte[] hash = java.security.MessageDigest.getInstance("SHA-256").digest(full.getBytes(StandardCharsets.US_ASCII));
        String id = String.format(Locale.ROOT, "%064x", new java.math.BigInteger(1, hash));
        String[] parts = new String[4];
        for (int i = 0; i < 4; i++) {
            parts[i] = decodeTestQr("WBG-HISTORY-PART-1:" + id + ":" + (i+1) + ":" +
                payload.substring(1366*i, Math.min(1366*(i+1), payload.length())));
        }
        assert scan.accept(parts[2]) == null && scan.missing() == 1;
        scan.clear();
        assert scan.accept(parts[0]) == null && scan.accept(parts[0]) == null && scan.missing() == 2;
        assert scan.accept(parts[3]) == null && scan.accept(parts[1]) == null && scan.missing() == 3;
        assert full.equals(scan.accept(parts[2]));
        scan.clear();
        LinkScanner.CopyScan inbox = LinkScanner.CopyScan.forRequest(NativeRequest.INBOX_REQUEST);
        String inboxPrefix = "WBG-INBOX-REQUEST-1:";
        String small = inboxPrefix + encoder.encodeToString(Arrays.copyOf(wire, 1024));
        assert small.equals(inbox.accept(decodeTestQr(small)));
        rejectCopy(inbox, single);
        rejectCopy(scan, small);
        rejectCopy(inbox, parts[0]);
        String requestCode = inboxPrefix + payload;
        byte[] requestHash = java.security.MessageDigest.getInstance("SHA-256")
            .digest(requestCode.getBytes(StandardCharsets.US_ASCII));
        String digest = String.format(Locale.ROOT, "%064x", new java.math.BigInteger(1, requestHash));
        String[] requestParts = new String[4];
        for (int i = 0; i < 4; i++) {
            requestParts[i] = decodeTestQr("WBG-INBOX-PART-1:" + digest + ":" + (i+1) + ":" +
                payload.substring(1366*i, Math.min(1366*(i+1), payload.length())));
        }
        rejectCopy(scan, requestParts[0]);
        assert inbox.accept(requestParts[2]) == null;
        rejectCopy(inbox, requestParts[1].replace(digest, id));
        inbox.clear();
        for (int index : new int[]{3, 1, 1, 2}) assert inbox.accept(requestParts[index]) == null;
        assert requestCode.equals(inbox.accept(requestParts[0]));
        inbox.clear();
        LinkScanner.CopyScan grant = LinkScanner.CopyScan.forRequest(NativeRequest.INBOX_APPROVAL);
        String grantPrefix = "WBG-INBOX-APPROVAL-1:";
        String shortGrant = grantPrefix + encoder.encodeToString(Arrays.copyOf(wire, 1024));
        assert shortGrant.equals(grant.accept(decodeTestQr(shortGrant)));
        rejectCopy(inbox, shortGrant);
        rejectCopy(grant, small);
        rejectCopy(grant, requestParts[0]);
        String grantCode = grantPrefix + payload;
        byte[] grantHash = java.security.MessageDigest.getInstance("SHA-256")
            .digest(grantCode.getBytes(StandardCharsets.US_ASCII));
        String grantId = String.format(Locale.ROOT, "%064x", new java.math.BigInteger(1, grantHash));
        String[] grantParts = new String[4];
        for (int i = 0; i < 4; i++) {
            grantParts[i] = decodeTestQr("WBG-INBOX-APPROVAL-PART-1:" + grantId + ":" + (i+1) + ":" +
                payload.substring(1366*i, Math.min(1366*(i+1), payload.length())));
        }
        rejectCopy(inbox, grantParts[0]);
        rejectCopy(grant, grantParts[0].replace("PART-1:", "PART-2:"));
        assert grant.accept(grantParts[2]) == null;
        rejectCopy(grant, grantParts[0].replace(grantId, digest));
        grant.clear();
        for (int index : new int[]{2, 2, 3, 0}) assert grant.accept(grantParts[index]) == null;
        assert grantCode.equals(grant.accept(grantParts[1]));
        grant.clear();
        LinkScanner.CopyScan confirmation = LinkScanner.CopyScan.forRequest(NativeRequest.INBOX_CONFIRMATION);
        String confirmationPrefix = "WBG-INBOX-CONFIRMATION-1:";
        String shortConfirmation = confirmationPrefix + encoder.encodeToString(Arrays.copyOf(wire, 1024));
        assert shortConfirmation.equals(confirmation.accept(decodeTestQr(shortConfirmation)));
        rejectCopy(grant, shortConfirmation);
        rejectCopy(confirmation, shortGrant);
        rejectCopy(confirmation, requestParts[0]);
        String confirmationCode = confirmationPrefix + payload;
        byte[] confirmationHash = java.security.MessageDigest.getInstance("SHA-256")
            .digest(confirmationCode.getBytes(StandardCharsets.US_ASCII));
        String confirmationId = String.format(Locale.ROOT, "%064x", new java.math.BigInteger(1, confirmationHash));
        String[] confirmationParts = new String[4];
        for (int i = 0; i < 4; i++) {
            confirmationParts[i] = decodeTestQr("WBG-INBOX-CONFIRMATION-PART-1:" + confirmationId + ":" + (i+1) + ":" +
                payload.substring(1366*i, Math.min(1366*(i+1), payload.length())));
        }
        assert confirmation.accept(confirmationParts[2]) == null;
        rejectCopy(confirmation, grantParts[0]);
        confirmation.clear();
        for (int index : new int[]{3, 1, 3, 0}) assert confirmation.accept(confirmationParts[index]) == null;
        assert confirmationCode.equals(confirmation.accept(confirmationParts[2]));
        confirmation.clear();
        LinkScanner.CopyScan stop = LinkScanner.CopyScan.forRequest(NativeRequest.INBOX_STOP);
        String stopPrefix = "WBG-INBOX-STOP-1:";
        String shortStop = stopPrefix + encoder.encodeToString(Arrays.copyOf(wire, 1024));
        assert shortStop.equals(stop.accept(decodeTestQr(shortStop)));
        rejectCopy(confirmation, shortStop);
        rejectCopy(stop, shortConfirmation);
        rejectCopy(stop, grantParts[0]);
        String stopCode = stopPrefix + payload;
        byte[] stopHash = java.security.MessageDigest.getInstance("SHA-256")
            .digest(stopCode.getBytes(StandardCharsets.US_ASCII));
        String stopId = String.format(Locale.ROOT, "%064x", new java.math.BigInteger(1, stopHash));
        for (int index : new int[]{3, 0, 3, 2, 1}) {
            String part = decodeTestQr("WBG-INBOX-STOP-PART-1:" + stopId + ":" + (index+1) + ":" +
                payload.substring(1366*index, Math.min(1366*(index+1), payload.length())));
            rejectCopy(confirmation, part);
            assert Objects.equals(stop.accept(part), index == 1 ? stopCode : null);
        }
        stop.clear();
        NativeRequest[] offline = {NativeRequest.OFFLINE_REQUEST, NativeRequest.OFFLINE_APPROVAL, NativeRequest.OFFLINE_TEXT};
        for (NativeRequest action : offline) {
            String label = "WBG-" + action.name().replace('_', '-') + "-";
            LinkScanner.CopyScan camera = LinkScanner.CopyScan.forRequest(action);
            String shortCode = label + "1:" + encoder.encodeToString(Arrays.copyOf(wire, 1024));
            assert shortCode.equals(camera.accept(decodeTestQr(shortCode)));
            for (NativeRequest other : offline) if (action != other)
                rejectCopy(LinkScanner.CopyScan.forRequest(other), shortCode);
            rejectCopy(camera, single);
            rejectCopy(camera, small);
            rejectCopy(camera, requestParts[0]);
            rejectCopy(inbox, shortCode);
            rejectCopy(scan, shortCode);
            String sealed = label + "1:" + payload;
            String tag = String.format(Locale.ROOT, "%064x", new java.math.BigInteger(1,
                java.security.MessageDigest.getInstance("SHA-256").digest(sealed.getBytes(StandardCharsets.US_ASCII))));
            String[] frames = new String[4];
            for (int i = 0; i < 4; i++)
                frames[i] = decodeTestQr(label + "PART-1:" + tag + ":" + (i+1) + ":" +
                    payload.substring(1366*i, Math.min(1366*(i+1), payload.length())));
            assert camera.accept(frames[2]) == null;
            rejectCopy(camera, frames[1].replace(tag, digest));
            camera.clear();
            for (int part : new int[]{2, 0, 2, 3}) assert camera.accept(frames[part]) == null;
            assert sealed.equals(camera.accept(frames[1]));
        }
        assert scan.accept(parts[0]) == null;
        rejectCopy(scan, single);
        rejectCopy(scan, parts[1].replace(id, new StringBuilder(id).reverse().toString()));
        rejectCopy(scan, parts[1].replace(":2:", ":1:"));
        rejectCopy(scan, parts[3] + "a");
        assert scan.accept(parts[1]) == null && scan.accept(parts[2]) == null;
        rejectCopy(scan, parts[3].replace(":4:", ":4:X").substring(0, parts[3].length()));
        scan.clear();
        assert scan.missing() == 1;
        wire = new byte[16384];
        new java.util.Random(328).nextBytes(wire);
        payload = encoder.encodeToString(wire);
        full = prefix + payload;
        hash = java.security.MessageDigest.getInstance("SHA-256").digest(full.getBytes(StandardCharsets.US_ASCII));
        String largeId = String.format(Locale.ROOT, "%064x", new java.math.BigInteger(1, hash));
        String[] larger = new String[16];
        for (int i = 0; i < larger.length; i++) {
            larger[i] = decodeTestQr("WBG-HISTORY-PART-2:" + largeId + ":" + (i+1) + ":" +
                payload.substring(1366*i, Math.min(1366*(i+1), payload.length())));
        }
        rejectCopy(scan, larger[15].replace(":16:", ":17:"));
        rejectCopy(scan, larger[0].replace(":1:", ":01:"));
        rejectCopy(scan, parts[0].replace(":1:", ":5:"));
        rejectCopy(scan, larger[15] + "A");
        assert scan.accept(larger[15]) == null && scan.count() == 16;
        rejectCopy(scan, parts[0].replace(id, largeId));
        rejectCopy(scan, larger[2].replace(largeId, id));
        scan.clear();
        assert scan.count() == 0;
        for (int i = 14; i >= 0; i--) {
            assert scan.accept(larger[i]) == null;
            assert scan.accept(larger[i]) == null;
        }
        assert scan.missing() == 16;
        assert full.equals(scan.accept(larger[15]));
        scan.clear();
        assert scan.accept(parts[0]) == null && scan.count() == 4;
    }

    public static void main(String[] args) throws Exception {
        linkScanner();
        foregroundHandoff();
        pickerDrafts();
        shareDraft();
        documentExports();
        wifiReplies();
        updateRecovery();
        StartupRetry retry = new StartupRetry();
        assert !retry.take(false, false, true, false);  // Paused.
        assert !retry.take(true, true, true, false);    // Closing.
        assert !retry.take(true, false, false, false);  // Old failure screen.
        assert !retry.take(true, false, true, true);    // Another session or file picker.
        assert retry.take(true, false, true, false);
        assert !retry.take(true, false, true, false);   // Duplicate tap.
        assert new StartupRetry().take(true, false, true, false);
        assert TransferPolicy.power(true, 60, false, 1) == TransferPolicy.READY;
        assert TransferPolicy.power(true, 100, false, 0) == TransferPolicy.READY;
        assert TransferPolicy.power(false, 100, false, 0) == TransferPolicy.CHARGING;
        assert TransferPolicy.power(true, 80, true, 0) == TransferPolicy.SAVER;
        assert TransferPolicy.power(true, 59, false, 0) == TransferPolicy.BATTERY;
        for (int percent : new int[] {Integer.MIN_VALUE, 101}) {
            assert TransferPolicy.power(true, percent, false, 0) == TransferPolicy.UNKNOWN;
        }
        assert TransferPolicy.power(true, 80, false, -1) == TransferPolicy.UNKNOWN;
        for (int thermal : new int[] {2, 6}) {
            assert TransferPolicy.power(true, 80, false, thermal) == TransferPolicy.HOT;
        }
        assert TransferPolicy.network(true, true, true, false, false) == TransferPolicy.READY;
        assert TransferPolicy.network(false, true, true, false, false) == TransferPolicy.UNVALIDATED;
        assert TransferPolicy.network(true, false, true, false, false) == TransferPolicy.METERED;
        assert TransferPolicy.network(true, true, false, false, false) == TransferPolicy.ROAMING;
        assert TransferPolicy.network(true, true, true, true, false) == TransferPolicy.CELLULAR;
        assert TransferPolicy.network(true, true, true, false, true) == TransferPolicy.VPN;
        assert TransferSample.current(null, 1) == TransferPolicy.UNKNOWN;
        for (TransferPolicy reason : TransferPolicy.values()) {
            assert !reason.message.isEmpty();
            assert reason.signal() == (reason == TransferPolicy.READY ? '1' : '0');
            TransferSample sample = new TransferSample(reason, 100);
            assert TransferSample.current(sample, 99) == TransferPolicy.UNKNOWN;
            assert TransferSample.current(sample, 100) == reason;
            assert TransferSample.current(sample, 15099) == reason;
            assert TransferSample.current(sample, 15100) == TransferPolicy.UNKNOWN;
        }
        String target = new String(new char[64]).replace('\0', 'a');
        mailboxPipe(target);
        assert MailboxProcess.validTarget(target);
        assert !MailboxProcess.validTarget(target.toUpperCase(java.util.Locale.ROOT));
        assert !MailboxProcess.validTarget(target + "a");
        MailboxProcess notifyOnly = new MailboxProcess();
        MailboxProcess saveMail = new MailboxProcess(true);
        assert target.equals(notifyOnly.parseResult(true, (target + "\n").getBytes("UTF-8")));
        for (String outcome : new String[] {"empty", "waiting"}) {
            byte[] wire = (outcome + "\n").getBytes(StandardCharsets.US_ASCII);
            assert outcome.equals(notifyOnly.parseResult(false, wire));
            assert outcome.equals(saveMail.parseResult(false, wire));
        }
        byte[] copied = "copied\n".getBytes(StandardCharsets.US_ASCII);
        assert "copied".equals(saveMail.parseResult(false, copied));
        assert notifyOnly.parseResult(false, copied) == null && saveMail.parseResult(true, copied) == null;
        for (String bad : new String[] {"", "empty", "empty\nwaiting\n", "copied\nextra\n", "unknown\n", target + "\n"}) {
            assert notifyOnly.parseResult(false, bad.getBytes("UTF-8")) == null;
            assert saveMail.parseResult(false, bad.getBytes("UTF-8")) == null;
        }
        assert MailboxCheckService.hasActivity("copied") && MailboxCheckService.hasActivity("waiting");
        assert !MailboxCheckService.hasActivity("empty") && !MailboxCheckService.hasActivity(null);
        assert MailboxCheckService.summary("copied", true).contains("sealed copy");
        assert MailboxCheckService.summary("copied", false).contains("unavailable");
        assert MailboxCheckService.summary("waiting", true).contains("No copy was confirmed");
        assert MailboxCheckService.summary("waiting", false).contains("saves no copies");
        assert MailboxCheckService.summary("empty", true).contains("no waiting activity");
        assert MailboxCheckService.summary("unavailable", true).contains("unavailable");
        assert !MailboxCheckService.summary(target, true).contains(target);
        assert MailboxCheckService.current(10, 11, 23, 23);
        assert !MailboxCheckService.current(10, 11, 23, 24);
        assert !MailboxCheckService.current(10, 11, 0, 0);
        assert !MailboxCheckService.current(10, 9, 23, 23);
        assert !MailboxCheckService.current(10, 10 + MailboxCheckService.LIFETIME, 23, 23);
        assert !NativeRequest.LINKED_ALERTS.supportsSession(false, 35);
        assert !NativeRequest.LINKED_ALERTS.supportsSession(true, 27);
        assert NativeRequest.LINKED_ALERTS.supportsSession(true, 28);
        assert NativeRequest.PREPARE_CAMERA.supportsSession(false, 26);
        String browserUrl = "https://example.org/watch?id=12#time";
        assert MainActivity.BrowserLink.allowed(true, true, true, false, "GET", null, browserUrl);
        assert !MainActivity.BrowserLink.allowed(false, true, true, false, "GET", null, browserUrl);
        assert !MainActivity.BrowserLink.allowed(true, false, true, false, "GET", null, browserUrl);
        assert !MainActivity.BrowserLink.allowed(true, true, false, false, "GET", null, browserUrl);
        assert !MainActivity.BrowserLink.allowed(true, true, true, true, "GET", null, browserUrl);
        for (String bad : new String[]{"javascript:alert(1)", "https://user@example.org/",
                "http://127.0.0.1/", "https://private.local/", "intent://example.org/"}) {
            assert !MainActivity.BrowserLink.allowed(true, true, true, false, "GET", null, bad);
        }
        assert NativeRequest.PREPARE_CAMERA.allowed(true, true, true, false, "GET", "/android/prepare-camera", null, null);
        assert !NativeRequest.PREPARE_CAMERA.allowed(true, true, true, false, "GET", NativeRequest.APPROVAL.path, null, null);
        assert !NativeRequest.APPROVAL.allowed(true, true, true, false, "GET", NativeRequest.PREPARE_CAMERA.path, null, null);
        assert !NativeRequest.LINKED_ALERTS.allowed(true, true, true, false, "GET", NativeRequest.MAILBOX.path, null, null);
        for (NativeRequest request : NativeRequest.values()) {
            String path = request.path;
            assert request.allowed(true, true, true, false, "GET", path, null, null);
            assert !request.allowed(false, true, true, false, "GET", path, null, null);
            assert !request.allowed(true, false, true, false, "GET", path, null, null);
            assert !request.allowed(true, true, false, false, "GET", path, null, null);
            assert !request.allowed(true, true, true, true, "GET", path, null, null);
            assert !request.allowed(true, true, true, false, "POST", path, null, null);
            assert !request.allowed(true, true, true, false, "GET", path + "/", null, null);
            assert !request.allowed(true, true, true, false, "GET", path, "", null);
            assert !request.allowed(true, true, true, false, "GET", path, null, "");
        }
        assert !NativeRequest.RESTART.allowed(true, true, true, false, "GET", "/android/transfer-status", null, null);
        assert !NativeRequest.TRANSFERS.allowed(true, true, true, false, "GET", "/android/restart-network", null, null);
        String updates = "/android/version-updates";
        assert Policy.canOpen(true, true, true, true, "GET", updates, null, null);
        assert !Policy.canOpen(false, true, true, true, "GET", updates, null, null);
        assert !Policy.canOpen(true, false, true, true, "GET", updates, null, null);
        assert !Policy.canOpen(true, true, false, true, "GET", updates, null, null);
        assert !Policy.canOpen(true, true, true, false, "GET", updates, null, null);
        assert !Policy.canOpen(true, true, true, true, "POST", updates, null, null);
        assert !Policy.canOpen(true, true, true, true, "GET", updates + "/other", null, null);
        assert !Policy.canOpen(true, true, true, true, "GET", "/android/%76ersion-updates", null, null);
        for (String suffix : new String[] {"", "extra"}) {
            assert !Policy.canOpen(true, true, true, true, "GET", updates, suffix, null);
            assert !Policy.canOpen(true, true, true, true, "GET", updates, null, suffix);
        }
        byte[] cert = {1, 2};
        assert Policy.matches("app", cert, "app", cert.clone());
        assert !Policy.matches("app", cert, "wrong", cert);
        assert !Policy.matches("app", cert, "app", new byte[] {3});
        assert !Policy.matches("app", null, "app", null);
        assert Policy.newer(2, 3);
        assert !Policy.newer(3, 3);
        assert !Policy.newer(3, 2);
        assert !Policy.newer(3, Long.MAX_VALUE);
        // An old Manual choice resets once. New choices survive later upgrades.
        for (Boolean saved : new Boolean[] {null, false, true}) {
            SharedPreferences prefs = (SharedPreferences) java.lang.reflect.Proxy.newProxyInstance(
                Check.class.getClassLoader(), new Class<?>[] {SharedPreferences.class}, (proxy, method, values) -> {
                    assert "getBoolean".equals(method.getName());
                    if ("ask-first".equals(values[0])) return false;
                    assert "ask-first-v2".equals(values[0]);
                    return saved == null ? values[1] : saved;
                });
            assert Policy.askFirst(prefs) == (saved == null || saved);
        }
        // Resuming the trial cannot turn a 15-minute check into one per tap.
        assert Policy.remaining(1_000_000, 0) == 0;
        assert Policy.remaining(1_000_000, 1_000_000) == 900_000;
        assert Policy.remaining(1_000_000, 100_001) == 1;
        assert Policy.remaining(1_000_000, 100_000) == 0;
        assert Policy.remaining(1_000_000, 1_000_001) == 0;
        // Missing, weak or unchanged validators must not trigger a full APK download.
        assert Policy.changed("\"0xA0\"", null);
        assert Policy.changed("\"0xA1\"", "\"0xA0\"");
        assert !Policy.changed("\"0xA1\"", "\"0xA1\"");
        for (String tag : new String[] {null, "", "\"\"", "untagged", "W/\"weak\"",
                "\"two\",\"tags\"", "\"line\nbreak\"", "\"" + new String(new char[129]).replace('\0', 'a') + "\""}) {
            assert !Policy.changed(tag, null);
        }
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
