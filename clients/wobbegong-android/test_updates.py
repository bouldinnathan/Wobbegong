"""Local trial packaging, updater, export and Wi-Fi checks. No device, keystore or network involved."""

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
        debug = ET.parse(build.APP / "AndroidManifest.xml").getroot()
        with tempfile.TemporaryDirectory() as directory:
            trial = ET.parse(build.trial_manifest(
                Path(directory) / "AndroidManifest.xml", "0.1.3", 2)).getroot()
        self.assertEqual(debug.get("package"), "org.wobbegong.android.test")
        self.assertEqual(trial.get("package"), "org.wobbegong.android.trial")
        self.assertEqual(trial.find("application/activity").get(ns + "name"),
                         "org.wobbegong.android.test.MainActivity")
        for manifest in (debug, trial):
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
        self.assertEqual(debug.get(ns + "versionCode"), "1")
        permission = "android.permission.REQUEST_INSTALL_PACKAGES"
        self.assertIn(permission, [p.get(ns + "name") for p in trial.findall("uses-permission")])
        self.assertNotIn(permission, [p.get(ns + "name") for p in debug.findall("uses-permission")])
        receiver = trial.find("application/receiver")
        self.assertEqual(receiver.get(ns + "exported"), "false")

    def test_android_update_policy(self):
        manifest = ET.parse(build.APP / "AndroidManifest.xml")
        permissions = {p.get(build.ANDROID + "name") for p in manifest.findall("uses-permission")}
        self.assertEqual(permissions, {"android.permission.INTERNET", "android.permission.ACCESS_NETWORK_STATE",
                                       "android.permission.POST_NOTIFICATIONS"})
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
            subprocess.run(["javac", "--release", "8", "-classpath", jar, "-d", directory,
                            *sorted((build.APP / "src").rglob("*.java")), check], check=True)
            subprocess.run(["java", "-ea", "-classpath", os.pathsep.join([directory, jar]),
                            "org.wobbegong.android.test.Check"], check=True)


JVM_CHECK = r"""
package org.wobbegong.android.test;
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
        assert "--mailbox-pipe".equals(new MailboxProcess().childMode(false));
        assert "--mailbox-pipe".equals(new MailboxProcess(false).childMode(false));
        assert "--mailbox-target".equals(new MailboxProcess(true).childMode(true));
        byte[] digest = (target + "\n").getBytes(StandardCharsets.US_ASCII);
        byte[] requests = frames(1024, 65536);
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

    public static void main(String[] args) throws Exception {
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
        for (NativeRequest request : NativeRequest.values()) {
            String path = request == NativeRequest.RESTART ? "/android/restart-network" :
                request == NativeRequest.MAILBOX ? "/android/mailbox-notifications" : "/android/transfer-status";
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
