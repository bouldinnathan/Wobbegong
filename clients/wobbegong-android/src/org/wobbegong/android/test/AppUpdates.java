package org.wobbegong.android.test;

import android.app.Activity;
import android.app.AlertDialog;
import android.app.PendingIntent;
import android.content.BroadcastReceiver;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageInfo;
import android.content.pm.PackageInstaller;
import android.content.pm.PackageManager;
import android.content.pm.ShortcutInfo;
import android.content.pm.ShortcutManager;
import android.content.pm.Signature;
import android.graphics.drawable.Icon;
import android.net.ConnectivityManager;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.provider.Settings;
import android.view.Gravity;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Switch;
import android.widget.TextView;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.ref.WeakReference;
import java.net.URL;
import java.util.Arrays;
import java.util.Collections;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import javax.net.ssl.HttpsURLConnection;

/** Signed Android Trial updates. No WebView, vault access or background network checks. */
public final class AppUpdates extends Activity {
    private static final String SOURCE =
        "https://github.com/bouldinnathan/Wobbegong/releases/download/android-trial/wobbegong-android.apk";
    private static final int MAX_BYTES = 128 * 1024 * 1024;
    private static final long INTERVAL = 15 * 60_000L;
    // Reset the previous trial's Manual choice once. Honor choices made after the switch.
    private static final String ASK_FIRST = "ask-first-v2";
    private static final String KEEP_DATA = " Keep Wobbegong Trial and its data on this device.";
    private static WeakReference<AppUpdates> current = new WeakReference<>(null);
    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private PackageInfo installed;
    private File candidate;
    private volatile int sessionId = -1;
    private boolean visible;
    private boolean awaitingPermission;

    static boolean available(Activity activity) {
        if (!"org.wobbegong.android.trial".equals(activity.getPackageName())) return false;
        try {
            ComponentName target = new ComponentName(activity, AppUpdates.class);
            return activity.getPackageManager().getActivityInfo(target, 0).enabled;
        } catch (PackageManager.NameNotFoundException | RuntimeException unavailable) {
            return false;
        }
    }

    private static SharedPreferences preferences(Context context) {
        return context.getSharedPreferences("trial-updates", MODE_PRIVATE);
    }

    // Only the signed trial has an update channel. Never schedule a service
    // or wake the app, and never hand a background download to the installer.
    static final class ForegroundChecks implements Runnable {
        private final Activity owner;
        private final Handler handler;
        private final SharedPreferences settings;
        private Thread worker;
        private AlertDialog notice;

        ForegroundChecks(Activity owner, Handler handler) {
            this.owner = owner;
            this.handler = handler;
            settings = preferences(owner);
        }

        void stop() {
            handler.removeCallbacks(this);
            if (worker != null) worker.interrupt();
            worker = null;
            if (notice != null) notice.dismiss();
            notice = null;
        }

        @Override public void run() {
            handler.removeCallbacks(this);
            if (!Policy.askFirst(settings) || owner.isFinishing() || owner.isDestroyed()) return;
            long now = System.currentTimeMillis();
            long delay = Policy.remaining(now, settings.getLong("attempt", 0));
            handler.postDelayed(this, delay == 0 ? INTERVAL : delay);
            if (delay > 0 || worker != null || !unmetered()) return;
            settings.edit().putLong("attempt", now).apply();
            worker = new Thread(this::check, "trial-update");
            worker.start();
        }

        private boolean unmetered() {
            try {
                ConnectivityManager manager = owner.getSystemService(ConnectivityManager.class);
                return manager != null && manager.getActiveNetwork() != null && !manager.isActiveNetworkMetered();
            } catch (RuntimeException unavailable) {
                return false;
            }
        }

        private void check() {
            Thread task = Thread.currentThread();
            File file = null;
            try {
                // A tag only avoids redundant downloads. It cannot authenticate an update.
                HttpsURLConnection headers = request(true);
                String tag;
                try {
                    if (headers.getResponseCode() != 200) return;
                    tag = headers.getHeaderField("ETag");
                } finally {
                    headers.disconnect();
                }
                if (!Policy.changed(tag, settings.getString("verified-tag", null)) ||
                        task.isInterrupted() || !unmetered()) return;
                file = File.createTempFile("trial-update-", ".apk", owner.getCacheDir());
                if (download(file, tag) != 200 || task.isInterrupted()) return;
                PackageManager manager = owner.getPackageManager();
                PackageInfo installed = manager.getPackageInfo(owner.getPackageName(), signatureFlags());
                PackageInfo update = verify(manager, installed, file);
                handler.post(() -> {
                    if (worker != task || owner.isFinishing() || owner.isDestroyed()
                            || !Policy.askFirst(settings)) return;
                    settings.edit().putString("verified-tag", tag).apply();
                    if (update.applicationInfo.minSdkVersion > Build.VERSION.SDK_INT ||
                            !Policy.newer(code(installed), code(update))) return;
                    if (notice != null) notice.dismiss();
                    notice = new AlertDialog.Builder(owner)
                        .setTitle("Signed Wobbegong update available")
                        .setMessage("Build " + code(update) + " is available. Save any drafts, then open "
                            + "Settings → Version & updates to download it again and review installation.")
                        .setPositiveButton("OK", null)
                        .show();
                });
            } catch (IOException | PackageManager.NameNotFoundException | RuntimeException unavailable) {
                // No update claim on a failed check. Manual checks show the exact recovery options.
            } finally {
                if (file != null) file.delete();
                handler.post(() -> { if (worker == task) worker = null; });
            }
        }
    }

    static void registerShortcut(Activity activity) {
        try {
            ComponentName target = new ComponentName(activity, AppUpdates.class);
            ShortcutManager manager = activity.getSystemService(ShortcutManager.class);
            if (manager == null || manager.isRateLimitingActive()) return;
            for (ShortcutInfo item : manager.getDynamicShortcuts()) {
                if ("updates".equals(item.getId())) return;
            }
            ShortcutInfo shortcut = new ShortcutInfo.Builder(activity, "updates")
                .setShortLabel("Version & updates")
                .setIcon(Icon.createWithResource(activity, android.R.drawable.stat_sys_download))
                .setIntent(new Intent(Intent.ACTION_VIEW).setComponent(target))
                .build();
            manager.addDynamicShortcuts(Collections.singletonList(shortcut));
        } catch (RuntimeException unavailable) {
            // A disabled launcher shortcut must not prevent access to the vault.
        }
    }

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        current = new WeakReference<>(this);
        try {
            installed = getPackageManager().getPackageInfo(getPackageName(), signatureFlags());
        } catch (PackageManager.NameNotFoundException failure) {
            finish();
            return;
        }
        // A previous download or install may have been interrupted by process death.
        File[] old = getCacheDir().listFiles((dir, name) ->
            name.startsWith("trial-update-") && name.endsWith(".apk"));
        if (old != null) for (File file : old) file.delete();
        showCheck("Check the Wobbegong trial on GitHub. This downloads the APK to verify "
            + "its signature and version. You choose whether to install it.");
    }

    @Override
    protected void onResume() {
        super.onResume();
        visible = true;
        if (awaitingPermission) {
            awaitingPermission = false;
            offerInstall();
        }
    }

    @Override
    protected void onPause() {
        visible = false;
        super.onPause();
    }

    @Override
    protected void onDestroy() {
        if (current.get() == this) current.clear();
        worker.shutdownNow();
        discard();
        super.onDestroy();
    }

    private void discard() {
        if (candidate != null) candidate.delete();
        candidate = null;
    }

    private void show(String message, String button, Runnable action) {
        if (isFinishing() || isDestroyed()) return;
        ScrollView scroll = new ScrollView(this);
        LinearLayout pane = new LinearLayout(this);
        pane.setOrientation(LinearLayout.VERTICAL);
        pane.setGravity(Gravity.CENTER_HORIZONTAL);
        int gap = Math.round(24 * getResources().getDisplayMetrics().density);
        pane.setPadding(gap, gap, gap, gap);
        TextView header = new TextView(this);
        header.setTextSize(22);
        header.setText("Wobbegong " + installed.versionName + " · build " + code(installed));
        pane.addView(header);
        SharedPreferences prefs = preferences(this);
        Switch schedule = new Switch(this);
        schedule.setFilterTouchesWhenObscured(true);
        schedule.setChecked(Policy.askFirst(prefs));
        schedule.setText(schedule.isChecked() ? "Ask first" : "Manual");
        schedule.setOnCheckedChangeListener((toggle, enabled) -> {
            toggle.setText(enabled ? "Ask first" : "Manual");
            prefs.edit().putBoolean(ASK_FIRST, enabled).apply();
        });
        pane.addView(schedule);
        TextView explanation = new TextView(this);
        explanation.setText("Ask first checks GitHub every 15 minutes while the main screen is active "
            + "on an unmetered network. Switch to Manual to check only when you tap. GitHub sees your IP. "
            + "The first check and changed builds can download up to 128 MiB to verify the signature. "
            + "Without a change marker, check manually. Android always asks before installing.");
        pane.addView(explanation);
        TextView detail = new TextView(this);
        detail.setPadding(0, gap, 0, gap);
        detail.setTextSize(17);
        detail.setText(message);
        pane.addView(detail);
        if (action != null) {
            Button next = new Button(this);
            next.setText(button);
            next.setOnClickListener(view -> { next.setEnabled(false); action.run(); });
            pane.addView(next);
        }
        Button close = new Button(this);
        close.setText("Close");
        close.setOnClickListener(view -> finish());
        pane.addView(close);
        scroll.addView(pane);
        setContentView(scroll);
    }

    private void showCheck(String message) {
        discard();
        show(message, "Check for updates", () -> {
            show("Downloading and checking the update…", null, null);
            worker.execute(this::check);
        });
    }

    private void check() {
        File file = null;
        try {
            file = File.createTempFile("trial-update-", ".apk", getCacheDir());
            int status = download(file, null);
            if (status != 200) {
                runOnUiThread(() -> showCheck(Policy.downloadFailure(status)));
                return;
            }
            PackageInfo update = verify(getPackageManager(), installed, file);
            if (update.applicationInfo.minSdkVersion > Build.VERSION.SDK_INT) {
                runOnUiThread(() -> showCheck(Policy.installFailure(PackageInstaller.STATUS_FAILURE_INCOMPATIBLE)));
                return;
            }
            if (!Policy.newer(code(installed), code(update))) {
                runOnUiThread(() -> showCheck("No newer signed trial is available."));
                return;
            }
            File verified = file;
            file = null;
            runOnUiThread(() -> {
                if (isDestroyed() || isFinishing()) {
                    verified.delete();
                    return;
                }
                candidate = verified;
                show("Verified Wobbegong " + update.versionName + " · build " + code(update)
                    + ". Android will ask before replacing this app. Your vault stays on this device.",
                    "Continue", this::offerInstall);
            });
        } catch (SecurityException invalid) {
            runOnUiThread(() -> showCheck("Could not verify this APK against the installed app and signer. "
                + "Ask the publisher for a verified build. Never uninstall the app or clear its data to retry."));
        } catch (java.net.SocketTimeoutException timedOut) {
            runOnUiThread(() -> showCheck("The download timed out. Check your connection and try again." + KEEP_DATA));
        } catch (IOException | RuntimeException failed) {
            runOnUiThread(() -> showCheck(Policy.downloadFailure(-1)));
        } finally {
            if (file != null) file.delete();
        }
    }

    private void offerInstall() {
        if (!getPackageManager().canRequestPackageInstalls()) {
            show("To update in place, allow this app to request installs in Android settings. "
                + "You can turn this permission off again afterward.", "Open settings", () -> {
                try {
                    awaitingPermission = true;
                    startActivity(new Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                        Uri.parse("package:" + getPackageName())));
                } catch (RuntimeException unavailable) {
                    awaitingPermission = false;
                    showCheck("Install settings are unavailable. Check the rules for this Android profile." + KEEP_DATA);
                }
            });
            return;
        }
        show("The signed trial is ready. Android will ask you to confirm.", "Install update", () -> {
            File verified = candidate;
            show("Waiting for Android to install the update…", null, null);
            worker.execute(() -> install(verified));
        });
    }

    private void install(File file) {
        PackageInstaller installer = getPackageManager().getPackageInstaller();
        try {
            for (PackageInstaller.SessionInfo prior : installer.getMySessions()) {
                if (getPackageName().equals(prior.getAppPackageName())) {
                    abandon(installer, prior.getSessionId());
                }
            }
            PackageInstaller.SessionParams params = new PackageInstaller.SessionParams(
                PackageInstaller.SessionParams.MODE_FULL_INSTALL);
            params.setAppPackageName(getPackageName());
            params.setSize(file.length());
            if (Build.VERSION.SDK_INT >= 31) {
                params.setRequireUserAction(PackageInstaller.SessionParams.USER_ACTION_REQUIRED);
            }
            sessionId = installer.createSession(params);
            try (PackageInstaller.Session session = installer.openSession(sessionId)) {
                try (InputStream in = new FileInputStream(file);
                     OutputStream out = session.openWrite("base.apk", 0, file.length())) {
                    Policy.copy(in, out, file.length());
                    session.fsync(out);
                }
                // Android fills the status extras. Only a private, explicit receiver accepts them.
                Intent result = new Intent(this, Result.class);
                int flags = PendingIntent.FLAG_CANCEL_CURRENT;
                if (Build.VERSION.SDK_INT >= 31) flags |= PendingIntent.FLAG_MUTABLE;
                PendingIntent callback = PendingIntent.getBroadcast(this, sessionId, result, flags);
                session.commit(callback.getIntentSender());
            }
        } catch (IOException | RuntimeException failed) {
            abandon(installer, sessionId);
            sessionId = -1;
            runOnUiThread(() -> showCheck("Android could not prepare the update. Check free space and "
                + "whether this profile permits app installs." + KEEP_DATA));
        } finally {
            file.delete();
        }
    }

    private static void abandon(PackageInstaller installer, int id) {
        if (id < 0) return;
        try {
            installer.abandonSession(id);
        } catch (RuntimeException ended) {
            // A session can disappear between delivery of the callback and cancellation.
        }
    }

    public static final class Result extends BroadcastReceiver {
        @Override
        public void onReceive(Context context, Intent intent) {
            int id = intent.getIntExtra(PackageInstaller.EXTRA_SESSION_ID, -1);
            int status = intent.getIntExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_FAILURE);
            AppUpdates owner = current.get();
            if (id < 0 || owner == null || id != owner.sessionId) {
                if (status == PackageInstaller.STATUS_PENDING_USER_ACTION) {
                    abandon(context.getPackageManager().getPackageInstaller(), id);
                }
                return;
            }
            if (status == PackageInstaller.STATUS_PENDING_USER_ACTION) {
                try {
                    Intent confirm = intent.getParcelableExtra(Intent.EXTRA_INTENT);
                    if (owner.visible && confirm != null) {
                        owner.startActivity(confirm);
                        return;
                    }
                } catch (RuntimeException unavailable) {
                    // Restart the user-initiated flow if confirmation cannot be displayed.
                }
                abandon(context.getPackageManager().getPackageInstaller(), id);
            }
            owner.sessionId = -1;
            if (status == PackageInstaller.STATUS_SUCCESS) owner.finish();
            else owner.showCheck(Policy.installFailure(status));
        }
    }

    private static PackageInfo verify(PackageManager manager, PackageInfo installed, File file) {
        PackageInfo update = manager.getPackageArchiveInfo(file.getPath(), signatureFlags());
        if (update == null || update.applicationInfo == null ||
                !Policy.matches(installed.packageName, signer(installed), update.packageName, signer(update))) {
            throw new SecurityException();
        }
        return update;
    }

    private static int signatureFlags() {
        return Build.VERSION.SDK_INT >= 28 ? PackageManager.GET_SIGNING_CERTIFICATES
                                           : PackageManager.GET_SIGNATURES;
    }

    private static long code(PackageInfo info) {
        return Build.VERSION.SDK_INT >= 28 ? info.getLongVersionCode() : info.versionCode;
    }

    private static byte[] signer(PackageInfo info) {
        Signature[] signatures = info.signatures;
        if (Build.VERSION.SDK_INT >= 28) {
            if (info.signingInfo == null) return null;
            signatures = info.signingInfo.getApkContentsSigners();
        }
        if (signatures == null || signatures.length != 1) return null;
        return signatures[0].toByteArray();
    }

    static final class Policy {
        // Only show fixed guidance. Installer messages and HTTP bodies can
        // include package names, local paths or temporary download URLs.
        static String installFailure(int status) {
            switch (status) {
                case PackageInstaller.STATUS_PENDING_USER_ACTION:
                    return "Android could not show confirmation. Keep this screen open while retrying." + KEEP_DATA;
                case PackageInstaller.STATUS_FAILURE_ABORTED:
                    return "Installation stopped before it finished. Check again when ready." + KEEP_DATA;
                case PackageInstaller.STATUS_FAILURE_TIMEOUT:
                    return "Installation timed out. Keep the update screen open and confirm when Android asks." + KEEP_DATA;
                case PackageInstaller.STATUS_FAILURE_BLOCKED:
                    return "Android blocked installation. Check this profile’s install permissions or ask its administrator." + KEEP_DATA;
                case PackageInstaller.STATUS_FAILURE_STORAGE:
                    return "Android could not store the update. Free up space outside Wobbegong and try again." + KEEP_DATA;
                case PackageInstaller.STATUS_FAILURE_CONFLICT:
                    return "Android reported a package conflict. Ask the publisher to check the app and signing certificate. "
                        + "Never uninstall the app or clear its data to get around a conflict.";
                case PackageInstaller.STATUS_FAILURE_INCOMPATIBLE:
                    return "This build is incompatible with the device or Android version. Ask the publisher for a compatible APK." + KEEP_DATA;
                case PackageInstaller.STATUS_FAILURE_INVALID:
                    return "Android rejected an invalid APK. Confirm the package and signing certificate with the publisher before retrying." + KEEP_DATA;
                default:
                    return "Android could not install the update. Reopen Version & updates to check your installed build." + KEEP_DATA;
            }
        }

        static String downloadFailure(int status) {
            if (status == 404 || status == 410) {
                return "The trial APK is unavailable on GitHub. Check with the publisher before trying again." + KEEP_DATA;
            }
            if (status == 429 || status == 403 || status >= 500) {
                return "GitHub could not serve the update. Try again later." + KEEP_DATA;
            }
            return "The download did not finish. Check your connection and free space, then try again." + KEEP_DATA;
        }

        static boolean canOpen(boolean trial, boolean currentPage, boolean mainFrame,
                               boolean gesture, String method, String encodedPath,
                               String query, String fragment) {
            return trial && currentPage && mainFrame && gesture && "GET".equals(method)
                && "/android/version-updates".equals(encodedPath) && query == null && fragment == null;
        }

        static boolean newer(long installed, long candidate) {
            return candidate > installed && candidate <= 2_100_000_000L;
        }

        static boolean askFirst(SharedPreferences settings) {
            return settings.getBoolean(ASK_FIRST, true);
        }

        static long remaining(long now, long last) {
            return last <= 0 || now < last ? 0 : Math.max(0, INTERVAL - (now - last));
        }

        static boolean changed(String tag, String verified) {
            return tag != null && tag.matches("\"[!#-~]{1,128}\"") && !tag.equals(verified);
        }

        static boolean matches(String app, byte[] signer, String candidate, byte[] other) {
            return app.equals(candidate) && signer != null && signer.length != 0
                && Arrays.equals(signer, other);
        }

        static boolean allowed(URL url) {
            String host = url.getHost();
            return "https".equals(url.getProtocol()) && url.getUserInfo() == null
                && (url.getPort() == -1 || url.getPort() == 443)
                && ("github.com".equals(host) || "release-assets.githubusercontent.com".equals(host)
                    || "objects.githubusercontent.com".equals(host));
        }

        static void copy(InputStream in, OutputStream out, long expected) throws IOException {
            byte[] buffer = new byte[64 * 1024];
            long total = 0;
            long start = System.nanoTime();
            int count;
            while ((count = in.read(buffer)) != -1) {
                total += count;
                if (total > MAX_BYTES || (expected >= 0 && total > expected)
                        || Thread.currentThread().isInterrupted()
                        || System.nanoTime() - start > 180_000_000_000L) throw new IOException();
                out.write(buffer, 0, count);
            }
            if (total == 0 || (expected >= 0 && total != expected)) throw new IOException();
        }
    }

    private static HttpsURLConnection request(boolean headersOnly) throws IOException {
        URL url = new URL(SOURCE);
        for (int redirects = 0; redirects <= 4; redirects++) {
            if (!Policy.allowed(url) || Thread.currentThread().isInterrupted()) throw new IOException();
            HttpsURLConnection connection = (HttpsURLConnection) url.openConnection();
            try {
                if (headersOnly) connection.setRequestMethod("HEAD");
                connection.setInstanceFollowRedirects(false);
                connection.setConnectTimeout(10_000);
                connection.setReadTimeout(20_000);
                connection.setUseCaches(false);
                connection.setRequestProperty("Accept-Encoding", "identity");
                int status = connection.getResponseCode();
                if (status == 301 || status == 302 || status == 303 || status == 307 || status == 308) {
                    String location = connection.getHeaderField("Location");
                    if (location == null) throw new IOException();
                    url = new URL(url, location);
                    connection.disconnect();
                    continue;
                }
                return connection;
            } catch (IOException | RuntimeException failure) {
                connection.disconnect();
                throw failure;
            }
        }
        throw new IOException();
    }

    private static int download(File file, String expectedTag) throws IOException {
        HttpsURLConnection connection = request(false);
        try {
            int status = connection.getResponseCode();
            if (status != 200) return status;
            if (expectedTag != null && !expectedTag.equals(connection.getHeaderField("ETag"))) {
                throw new IOException();
            }
            long expected = connection.getContentLengthLong();
            if (expected == 0 || expected > MAX_BYTES) throw new IOException();
            try (InputStream in = connection.getInputStream();
                 OutputStream out = new FileOutputStream(file)) {
                Policy.copy(in, out, expected);
            }
            return status;
        } finally {
            connection.disconnect();
        }
    }

}
