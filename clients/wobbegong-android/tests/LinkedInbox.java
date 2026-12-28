package org.wobbegong.inboxtest;

import android.app.Activity;
import android.app.AlertDialog;
import android.app.Instrumentation;
import android.app.Notification;
import android.app.NotificationManager;
import android.app.job.JobInfo;
import android.app.job.JobScheduler;
import android.content.DialogInterface;
import android.content.Intent;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.net.ConnectivityManager;
import android.net.LocalSocket;
import android.net.LocalSocketAddress;
import android.net.NetworkCapabilities;
import android.os.Bundle;
import android.os.SystemClock;
import android.service.notification.StatusBarNotification;
import android.util.Base64;
import android.view.MotionEvent;
import android.view.View;
import android.view.ViewGroup;
import android.webkit.WebView;
import android.widget.Button;

import org.json.JSONArray;
import org.json.JSONObject;
import org.json.JSONTokener;

import java.io.BufferedReader;
import java.io.File;
import java.io.InputStreamReader;
import java.io.PrintWriter;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.stream.Collectors;

/** Separate test APK. Drive only the fixture steps bundled here, without WebView debugging. */
public final class LinkedInbox extends Instrumentation {
    // Test and Lab share Java classes, but Android gives them separate app data.
    private static final String MAIN = "org.wobbegong.android.test.MainActivity";
    private static final String SHARE = "org.wobbegong.android.test.ShareTextActivity";
    private Activity activity;
    private volatile Activity resumedMain;
    private String channel;
    private String mode;

    @Override public void callActivityOnResume(Activity instance) {
        super.callActivityOnResume(instance);
        if (instance.getClass().getName().equals(MAIN))
            resumedMain = instance;
    }

    @Override public void onCreate(Bundle args) {
        super.onCreate(args);
        channel = args.getString("channel");
        mode = args.getString("mode", "");
        start();
    }

    private static WebView find(View view) {
        if (view instanceof WebView) return (WebView) view;
        if (view instanceof ViewGroup) {
            ViewGroup group = (ViewGroup) view;
            for (int i = 0; i < group.getChildCount(); i++) {
                WebView found = find(group.getChildAt(i));
                if (found != null) return found;
            }
        }
        return null;
    }

    private String evaluate(String expression) throws Exception {
        return evaluate(expression, SystemClock.elapsedRealtime() + 5000);
    }

    private String evaluate(String expression, long deadline) throws Exception {
        ArrayBlockingQueue<String> replies = new ArrayBlockingQueue<>(1);
        runOnMainSync(() -> {
            WebView view = find(activity.getWindow().getDecorView());
            if (view == null) replies.offer("absent");
            else view.evaluateJavascript(expression, value -> replies.offer(value == null ? "null" : value));
        });
        String result = replies.poll(Math.max(0L, deadline - SystemClock.elapsedRealtime()), TimeUnit.MILLISECONDS);
        if (result == null) throw new java.util.concurrent.TimeoutException();
        return result;
    }

    private void awaitWebViewClosed() throws Exception {
        // A WebView being destroyed on pause may never return a JS callback.
        // Inspect the view tree on the UI thread without submitting more JS.
        long deadline = SystemClock.elapsedRealtime() + 8000;
        for (;;) {
            FutureTask<Boolean> closed = new FutureTask<>(() -> find(activity.getWindow().getDecorView()) == null);
            runOnMainSync(closed);
            if (closed.get()) return;
            if (SystemClock.elapsedRealtime() >= deadline) throw new java.util.concurrent.TimeoutException();
            SystemClock.sleep(150);
        }
    }

    private void launch() throws Exception {
        String app = getTargetContext().getPackageName();
        activity = startActivitySync(new Intent(Intent.ACTION_MAIN)
            .setClassName(app, MAIN)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TASK));
        awaitSignIn();
    }

    // Exercise the exported receiver and its one-use handoff. Keep the
    // fixture text off the ADB command line and out of the driver report.
    private void launchSharedReply() throws Exception {
        String app = getTargetContext().getPackageName();
        ActivityMonitor monitor = addMonitor(MAIN, null, false);
        getTargetContext().startActivity(new Intent(Intent.ACTION_SEND)
            .setClassName(app, SHARE)
            .setType("text/plain").putExtra(Intent.EXTRA_TEXT,
                "shared_followup".equals(mode) ? "Original follow-up draft" : "From the second device")
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
        activity = waitForMonitorWithTimeout(monitor, 15000);
        if (activity == null) throw new java.util.concurrent.TimeoutException();
        awaitSignIn();
    }

    private void addSharedReply() throws Exception {
        FutureTask<Boolean> add = new FutureTask<>(() -> {
            ArrayList<View> matches = new ArrayList<>();
            activity.getWindow().getDecorView().findViewsWithText(matches, "Add to draft", View.FIND_VIEWS_WITH_TEXT);
            for (View view : matches) {
                if (view instanceof Button && view.isShown() && view.isEnabled()) return view.performClick();
            }
            return false;
        });
        runOnMainSync(add);
        if (!add.get()) throw new IllegalStateException();
    }

    private void awaitSignIn() throws Exception {
        // Allow the app's 15-second engine and 45-second WebView deadlines.
        long deadline = SystemClock.elapsedRealtime() + 62000;
        // A cold renderer may still be starting after Android displays the
        // activity. Only this read-only probe may use the full launch budget.
        // Only an original account has an enabled vault unlock form.
        String ready = "['link-new', 'gate-unlock-passphrase'].some(id => {"
            + "const e = document.getElementById(id); return e && !e.disabled && e.getClientRects().length; })";
        // A new Android user can receive a configuration change during
        // startup. The destroyed WebView may never call back. Follow its
        // replacement only for this read-only probe, never replay a step.
        while (SystemClock.elapsedRealtime() < deadline) {
            Activity current = resumedMain;
            if (current != null && !current.isDestroyed()) activity = current;
            try {
                if (!activity.isDestroyed() && "true".equals(evaluate(ready,
                        Math.min(deadline, SystemClock.elapsedRealtime() + 5000)))
                        && !activity.isDestroyed() && activity == resumedMain) return;
            } catch (java.util.concurrent.TimeoutException pending) {
                // Keep the original absolute deadline even across relaunches.
            }
            SystemClock.sleep(150);
        }
        throw new java.util.concurrent.TimeoutException();
    }

    private static Object read(Object source, String name) throws Exception {
        Field field = source.getClass().getDeclaredField(name);
        field.setAccessible(true);
        return field.get(source);
    }

    private static final int MAILBOX = 19411;
    private static final String ALERT_TEXT = "Activity may be waiting. Open Wobbegong to check.";

    // Android can freeze this process while the shade is open. The host
    // taps the posted notification after the offline check and monitor setup.
    private void awaitAlertTap(PrintWriter output, boolean beforeDisconnect) throws Exception {
        ActivityMonitor monitor = addMonitor(MAIN, null, false);
        try {
            output.println(beforeDisconnect ? "{\"ok\":true}" : "{\"tap\":true}");
            activity = monitor.waitForActivityWithTimeout(30000);
            if (activity == null) throw new java.util.concurrent.TimeoutException();
        } finally {
            removeMonitor(monitor);
        }
        awaitSignIn();
    }

    private void awaitWifi(boolean connected) throws Exception {
        ConnectivityManager manager = getTargetContext().getSystemService(ConnectivityManager.class);
        long deadline = SystemClock.elapsedRealtime() + 25000;
        while (SystemClock.elapsedRealtime() < deadline) {
            android.net.Network active = manager.getActiveNetwork();
            if (!connected && active == null) return;
            if (connected && active != null) {
                NetworkCapabilities caps = manager.getNetworkCapabilities(active);
                if (caps != null && caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
                        && !caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)
                        && !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
                        && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)) return;
            }
            SystemClock.sleep(200);
        }
        throw new java.util.concurrent.TimeoutException();
    }

    private JobInfo pendingCheck() {
        return getTargetContext().getSystemService(JobScheduler.class).getPendingJob(MAILBOX);
    }

    private Notification alert() {
        NotificationManager manager = getTargetContext().getSystemService(NotificationManager.class);
        for (StatusBarNotification item : manager.getActiveNotifications()) {
            if (item.getId() == MAILBOX) return item.getNotification();
        }
        return null;
    }

    private int sealedCopies() {
        int count = 0;
        for (int i = 1; i <= 4; i++) {
            String suffix = i == 1 ? "" : "-" + i;
            File file = new File(getTargetContext().getNoBackupFilesDir(), "vault/linked-mailbox" + suffix + ".pending");
            if (file.isFile() && file.length() > 0) count++;
        }
        return count;
    }

    private void checkReadiness() throws Exception {
        if (alert() != null || pendingCheck() != null || sealedCopies() != 0) throw new IllegalStateException();
        awaitWifi(true);
        tapButton("link-check-alerts");
        long deadline = SystemClock.elapsedRealtime() + 5000;
        for (;;) {
            FutureTask<Boolean> close = new FutureTask<>(() -> {
                AlertDialog dialog = (AlertDialog)read(read(activity, "mailboxSettings"), "dialog");
                if (dialog == null || !dialog.isShowing()) return false;
                android.widget.TextView message = dialog.findViewById(android.R.id.message);
                String text = message.getText().toString();
                if (!text.contains("Mailbox notifications are allowed") ||
                        !text.contains("This Wi-Fi meets the requirements") ||
                        !text.contains("The battery check passed") || !text.contains("No checks started"))
                    throw new IllegalStateException();
                return dialog.getButton(DialogInterface.BUTTON_NEGATIVE).performClick();
            });
            runOnMainSync(close);
            if (close.get()) break;
            if (SystemClock.elapsedRealtime() >= deadline) throw new java.util.concurrent.TimeoutException();
            SystemClock.sleep(120);
        }
        if (!"true".equals(evaluate("(() => {const p=document.getElementById('link-password');"
                + "p.focus(); return p.value==='' && p.getClientRects().length>0 && "
                + "!document.getElementById('link-account-id').textContent;})()"))
                || alert() != null || pendingCheck() != null || sealedCopies() != 0)
            throw new IllegalStateException();
    }

    private void authorizeChecks(boolean multiple, boolean secondOnly, boolean lowBattery) throws Exception {
        if (alert() != null || pendingCheck() != null || sealedCopies() != 0) throw new IllegalStateException();
        long deadline = SystemClock.elapsedRealtime() + 4000;
        for (;;) {
            FutureTask<Boolean> approve = new FutureTask<>(() -> {
                AlertDialog dialog = (AlertDialog)read(read(activity, "mailboxSettings"), "dialog");
                if (dialog == null || !dialog.isShowing()) return false;
                if (lowBattery) {
                    Intent battery = activity.registerReceiver(null, new android.content.IntentFilter(Intent.ACTION_BATTERY_CHANGED));
                    if (battery == null || !battery.getBooleanExtra(android.os.BatteryManager.EXTRA_BATTERY_LOW, false))
                        throw new IllegalStateException();
                }
                if (secondOnly) {
                    android.widget.TextView message = dialog.findViewById(android.R.id.message);
                    if (message == null || !message.getText().toString().contains("sealed copies for this inbox "))
                        throw new IllegalStateException();
                }
                ArrayList<View> options = new ArrayList<>();
                dialog.getWindow().getDecorView().findViewsWithText(options,
                    "If a router response is lost", View.FIND_VIEWS_WITH_TEXT);
                if (multiple && !secondOnly) {
                    if (options.size() != 1 || !(options.get(0) instanceof android.widget.CheckBox))
                        throw new IllegalStateException();
                    android.widget.CheckBox keep = (android.widget.CheckBox)options.get(0);
                    if (keep.isChecked() || !keep.isShown() || !keep.isEnabled()) throw new IllegalStateException();
                    keep.performClick();
                    if (!keep.isChecked()) throw new IllegalStateException();
                } else if (!options.isEmpty()) throw new IllegalStateException();
                android.widget.Button button = dialog.getButton(DialogInterface.BUTTON_POSITIVE);
                if (!"Close and check".contentEquals(button.getText())) throw new IllegalStateException();
                return button.performClick();
            });
            runOnMainSync(approve);
            if (approve.get()) break;
            if (SystemClock.elapsedRealtime() > deadline) throw new java.util.concurrent.TimeoutException();
            SystemClock.sleep(100);
        }
        deadline = SystemClock.elapsedRealtime() + 10000;
        while (!activity.isDestroyed() || pendingCheck() == null) {
            if (SystemClock.elapsedRealtime() > deadline) throw new java.util.concurrent.TimeoutException();
            SystemClock.sleep(100);
        }
        JobInfo job = pendingCheck();
        Bundle extras = job.getTransientExtras();
        boolean expedited = android.os.Build.VERSION.SDK_INT >= 31 && job.isExpedited();
        if (job.isPersisted() || job.isPeriodic() || (lowBattery && expedited)
                || job.getNetworkType() != JobInfo.NETWORK_TYPE_UNMETERED
                || (!expedited && (!job.isRequireBatteryNotLow()
                    || job.getMinLatencyMillis() != 20_000L || job.getMaxExecutionDelayMillis() != 920_000L))
                || !job.getExtras().isEmpty() || extras.size() != 4
                || !extras.getBoolean("linked_inbox") || extras.getLong("start") <= 0
                || extras.getLong("check_at") - extras.getLong("start") < 20_000L
                || extras.getLong("network") == 0 || alert() != null) throw new IllegalStateException();
    }

    private void awaitSealedCopy(int expected, boolean fullWindow) throws Exception {
        // Day-long grants can cover the 20-second delay, 15-minute job
        // window and a little time for the worker to finish.
        long deadline = SystemClock.elapsedRealtime() + (fullWindow ? 960_000L : 120_000L);
        Notification notice;
        while ((notice = alert()) == null) {
            if (SystemClock.elapsedRealtime() > deadline) throw new java.util.concurrent.TimeoutException();
            SystemClock.sleep(250);
        }
        if (("collect".equals(mode) ? activity != null : !activity.isDestroyed()) || sealedCopies() != expected
                || notice.visibility != Notification.VISIBILITY_SECRET
                || !"Wobbegong".contentEquals(notice.extras.getCharSequence(Notification.EXTRA_TITLE))
                || notice.contentIntent == null || !ALERT_TEXT.contentEquals(
                    notice.extras.getCharSequence(Notification.EXTRA_TEXT))) throw new IllegalStateException();
    }

    private static final class WindowNotFocusedException extends Exception {}
    private static final class TapOutsideWebViewException extends Exception {}

    private void tapButton(String id) throws Exception {
        String button = "document.getElementById(" + JSONObject.quote(id) + ")";
        // The history shortcut focuses the router field. Move focus off the
        // keyboard and wait for a stable hit target before the real tap.
        evaluate(button + ".focus({preventScroll:true})");
        String hit = "(() => {const b=" + button + ";b.scrollIntoView({block:'center',behavior:'instant'});"
            + "const r=b.getBoundingClientRect(), x=r.left+r.width/2, y=r.top+r.height/2;"
            + "return document.elementFromPoint(x,y)===b ? [x/innerWidth,y/innerWidth] : [];})()";
        long deadline = SystemClock.uptimeMillis() + 5000;
        String position = evaluate(hit);
        for (;;) {
            SystemClock.sleep(200);
            String next = evaluate(hit);
            if (!"[]".equals(next) && next.equals(position)) break;
            if (SystemClock.uptimeMillis() >= deadline) throw new IllegalStateException();
            position = next;
        }
        JSONArray pos = new JSONArray(position);
        // A system dialog can leave the DOM responsive while taking
        // input focus. Never send a screen tap to the covering window.
        int[] view = new int[4];
        runOnMainSync(() -> {
            WebView web = find(activity.getWindow().getDecorView());
            if (web == null || !web.isShown() || !web.hasWindowFocus()) return;
            int[] origin = new int[2];
            web.getLocationOnScreen(origin);
            view[0] = origin[0];
            view[1] = origin[1];
            view[2] = web.getWidth();
            view[3] = web.getHeight();
        });
        if (view[2] <= 0 || view[3] <= 0) throw new WindowNotFocusedException();
        float x = view[0] + (float)pos.getDouble(0) * view[2];
        float y = view[1] + (float)pos.getDouble(1) * view[2];
        if (!(x >= view[0] && x < view[0] + view[2] && y >= view[1] && y < view[1] + view[3]))
            throw new TapOutsideWebViewException();
        long start = SystemClock.uptimeMillis();
        for (int action : new int[]{MotionEvent.ACTION_DOWN, MotionEvent.ACTION_UP}) {
            MotionEvent event = MotionEvent.obtain(start, SystemClock.uptimeMillis(), action, x, y, 0);
            try { sendPointerSync(event); } finally { event.recycle(); }
        }
    }

    private static final class ScannerNotOpenedException extends Exception {}
    private static final class CameraFrameTimeoutException extends Exception {}

    private Object openCamera(String kind) throws Exception {
        tapButton("mesh-router".equals(kind) ? "mesh-scan-router" : "link-scan-" + kind);
        long start = SystemClock.uptimeMillis();
        // A cold software camera can need more than ten seconds for
        // its first frame. Leave time within the app's 45-second scan.
        boolean opened = false;
        while (SystemClock.uptimeMillis() - start < 30000) {
            FutureTask<Object> lookup = new FutureTask<>(() -> read(activity, "scanner"));
            runOnMainSync(lookup);
            Object scanner = lookup.get();
            if (scanner != null && !(boolean)read(scanner, "closed")) {
                opened = true;
                if ((long)read(scanner, "nextFrame") > 0) return scanner;
            }
            SystemClock.sleep(120);
        }
        if (!opened) throw new ScannerNotOpenedException();
        throw new CameraFrameTimeoutException();
    }

    // The emulator's camera sees a virtual room. Exercise its real preview, then
    // use the desktop's PNG for the same decoder and result handler in the app.
    private void scan(JSONObject data) throws Exception {
        String ownerScan = null;
        switch (data.getString("step")) {
            case "ownerrequest": ownerScan = "device-request"; break;
            case "ownerdevice": ownerScan = "device-id"; break;
            case "ownerrecover": ownerScan = "find"; break;
            case "owneracceptid": ownerScan = "inbox-device"; break;
            case "ownerupdate": ownerScan = "update-request"; break;
            case "ownerhistoryqr": ownerScan = "share-request"; break;
            case "ownerrouter": ownerScan = "mesh-router"; break;
            case "paircontact":
            case "pairrecover": ownerScan = "contact"; break;
            case "pairfound":
            case "save_pair":
            case "groups_scan": ownerScan = "search"; break;
            case "groups_quiet": ownerScan = "router"; break;
        }
        if (ownerScan != null) {
            Object scanner = openCamera(ownerScan);
            scanFrame(scanner, data.getString("qr"), data.getString("expected"));
            if (!(boolean)read(scanner, "closed")) throw new IllegalStateException();
            data.remove("qr");
            data.put("scanned", true);
            return;
        }
        boolean notice = "revoke".equals(data.getString("step"));
        boolean account = "confirm".equals(data.getString("step"));
        boolean router = "pairrequest".equals(data.getString("step"))
                || "pairreceive".equals(data.getString("step"))
                || "partial_history".equals(data.getString("step"))
                || "fetch_group".equals(data.getString("step"))
                || ("schedule".equals(data.getString("step")) && data.optBoolean("afterReply"));
        boolean inbox = "ownerinboxqr".equals(data.getString("step"));
        boolean grant = "owneraccept".equals(data.getString("step")) || "ownerrenew".equals(data.getString("step"));
        boolean confirmation = "finish".equals(data.getString("step"));
        boolean stop = "wrong_stop".equals(data.getString("step")) || "scan_stop".equals(data.getString("step"));
        boolean copy = confirmation || stop || inbox || grant || "history".equals(data.getString("step")) || "share".equals(data.getString("step"))
                || "paircopy".equals(data.getString("step"));
        Object scanner = openCamera(confirmation ? "inbox-confirmation" : stop ? "inbox-stop"
            : grant ? "inbox-approval" : inbox ? "inbox-request" : router ? "router" : copy ? "copy"
            : account ? "account" : notice ? "revocation" : "approval");
        JSONArray frames = copy ? data.getJSONArray("qr") : new JSONArray().put(data.getString("qr"));
        data.remove("qr");
        if (frames.length() != 1 && (!copy || (frames.length() != 4 && frames.length() != 16)))
            throw new IllegalArgumentException();
        for (int i = 0; i < frames.length(); i++) {
            String expected = copy ? null : router ? data.getString("router")
                : account ? "WBG-LINK-ACCOUNT-1:" + data.getString("account")
                : data.getString(notice ? "notice" : "approval");
            scanFrame(scanner, frames.getString(i), expected);
            if ((boolean)read(scanner, "closed") != (i + 1 == frames.length())) throw new IllegalStateException();
        }
        data.put("scanned", true);
    }

    private void scanFrame(Object scanner, String image, String expected) throws Exception {
        byte[] png = Base64.decode(image, Base64.DEFAULT);
        Bitmap bitmap = BitmapFactory.decodeByteArray(png, 0, png.length);
        int w = bitmap.getWidth(), h = bitmap.getHeight();
        // Keep the camera deadline intact. Read the supplied black-and-white
        // fixture in one call instead of crossing JNI for every pixel.
        int[] colors = new int[w * h];
        bitmap.getPixels(colors, 0, w, 0, 0, w, h);
        byte[] pixels = new byte[w * h];
        for (int i = 0; i < pixels.length; i++) pixels[i] = (byte)colors[i];
        bitmap.recycle();
        Method decode = scanner.getClass().getDeclaredMethod("decode", byte[].class, int.class, int.class);
        decode.setAccessible(true);
        String code = (String)decode.invoke(null, pixels, w, h);
        if (code == null || (expected != null && !expected.equals(code))) throw new IllegalArgumentException();
        Method accept = scanner.getClass().getDeclaredMethod("onCode", String.class);
        accept.setAccessible(true);
        FutureTask<Object> deliver = new FutureTask<>(() -> {
            if ((boolean)read(scanner, "closed")) throw new CameraFrameTimeoutException();
            return accept.invoke(scanner, code);
        });
        runOnMainSync(deliver);
        deliver.get();
    }

    // Only the disposable instrumentation APK can request this. The host
    // force-stopped the previous process and no activity has started yet.
    private void copyProfile(File source, File destination) throws Exception {
        if (Files.isSymbolicLink(source.toPath())) throw new IllegalStateException();
        if (source.isFile()) {
            Files.copy(source.toPath(), destination.toPath());
            android.system.Os.chmod(destination.getPath(), 0600);
            return;
        }
        if (!source.isDirectory() || !destination.mkdir()) throw new IllegalStateException();
        android.system.Os.chmod(destination.getPath(), 0700);
        File[] files = source.listFiles();
        if (files == null) throw new IllegalStateException();
        for (File file : files) copyProfile(file, new File(destination, file.getName()));
    }

    private void stoppedDatabase(boolean restore, boolean profile) throws Exception {
        File dir = new File(getTargetContext().getNoBackupFilesDir(), "vault/device-link");
        File db = new File(dir, "vault.db");
        File backup = new File(dir, "test-before-withdrawal");
        if (!db.isFile() || db.length() == 0) throw new IllegalStateException();
        for (String suffix : new String[]{"-wal", "-shm", "-journal"}) {
            if (new File(dir, "vault.db" + suffix).exists()) throw new IllegalStateException();
        }
        File[] notices = dir.listFiles((parent, name) -> name.matches("withdrawal-[0-9a-f]{32}\\.local"));
        if (notices == null || notices.length != (restore ? 1 : 0)) throw new IllegalStateException();
        if (profile) {
            // Keep both generations inside this test installation. Swap the
            // whole vault so no later withdrawal survives in the active one.
            File root = getTargetContext().getNoBackupFilesDir();
            File vault = new File(root, "vault");
            File saved = new File(root, "test-profile-before");
            File retired = new File(root, "test-profile-after");
            if (!restore) {
                copyProfile(vault, saved);
                return;
            }
            if (retired.exists() || !new File(saved, "device-link/vault.db").isFile())
                throw new IllegalStateException();
            Files.move(vault.toPath(), retired.toPath(), StandardCopyOption.ATOMIC_MOVE);
            Files.move(saved.toPath(), vault.toPath(), StandardCopyOption.ATOMIC_MOVE);
            return;
        }
        if (restore) {
            if (!backup.isFile() || backup.length() == 0) throw new IllegalStateException();
            Files.move(backup.toPath(), db.toPath(), StandardCopyOption.ATOMIC_MOVE,
                       StandardCopyOption.REPLACE_EXISTING);
        } else {
            Files.copy(db.toPath(), backup.toPath());
            android.system.Os.chmod(backup.getPath(), 0600);
        }
    }

    @Override public void onStart() {
        Bundle outcome = new Bundle();
        String phase = "launch";
        String timeoutReason = null;
        try (LocalSocket socket = new LocalSocket();
             BufferedReader script = new BufferedReader(new InputStreamReader(
                 getContext().getAssets().open("steps.js"), StandardCharsets.UTF_8))) {
            String steps = script.lines().collect(Collectors.joining("\n"));
            socket.connect(new LocalSocketAddress(channel, LocalSocketAddress.Namespace.ABSTRACT));
            socket.setSoTimeout(90000);
            BufferedReader input = new BufferedReader(new InputStreamReader(socket.getInputStream(), StandardCharsets.UTF_8));
            PrintWriter output = new PrintWriter(socket.getOutputStream(), true);
            boolean collecting = "collect".equals(mode);
            boolean openedFromAlert = false;
            if ("snapshot".equals(mode) || "restore".equals(mode)
                    || "profile_snapshot".equals(mode) || "profile_restore".equals(mode)) {
                phase = mode;
                stoppedDatabase(mode.endsWith("restore"), mode.startsWith("profile_"));
                output.println("{\"database\":\"" + mode + "\"}");
                phase = "launch";
            }
            if ("shared_reply".equals(mode) || "shared_followup".equals(mode)) launchSharedReply();
            else if (!collecting) launch();
            Object preview = null;
            for (;;) {
                String line = input.readLine();
                if (line == null) throw new IllegalStateException();
                JSONObject data = new JSONObject(line);
                phase = data.getString("step");
                timeoutReason = null;
                if ("interrupted".equals(phase)) {
                    if (!collecting || alert() != null || sealedCopies() != 0) throw new IllegalStateException();
                    awaitWifi(true);
                    launch();
                    if (pendingCheck() != null || alert() != null || sealedCopies() != 0)
                        throw new IllegalStateException();
                    collecting = false;
                }
                if (collecting && !"alert".equals(phase)) throw new IllegalStateException();
                if ("review_history".equals(phase) && data.optBoolean("atSignIn")) {
                    phase = "readiness";
                    checkReadiness();
                    phase = "review_history";
                }
                if ("schedule".equals(phase) || "reconnect".equals(phase)
                        || ("pairreuse".equals(phase) && data.optBoolean("schedule"))) awaitWifi(true);
                if ("alert".equals(phase)) {
                    if (collecting && alert() == null) throw new IllegalStateException();
                    awaitSealedCopy(data.getInt("copies"), data.optBoolean("fullWindow"));
                    if (data.optBoolean("repeated")) {
                        // Two completed checks must have queued the next ordinary job.
                        JobInfo next = pendingCheck();
                        if (next == null || next.isPeriodic() || next.isPersisted()
                                || next.getMinLatencyMillis() != 1_800_000L
                                || next.getMaxExecutionDelayMillis() != 2_700_000L
                                || !next.isRequireBatteryNotLow()
                                || next.getNetworkType() != JobInfo.NETWORK_TYPE_UNMETERED
                                || (android.os.Build.VERSION.SDK_INT >= 31 && next.isExpedited()))
                            throw new IllegalStateException();
                        Bundle grant = next.getTransientExtras();
                        if (!grant.getBoolean("linked_inbox") || grant.getLong("start") <= 0
                                || grant.getLong("check_at") - grant.getLong("start") < 3_620_000L)
                            throw new IllegalStateException();
                    }
                    // Android can freeze the detached process before it can
                    // launch itself. Arm the monitor before the host goes
                    // offline so the notification tap can wake the process.
                    if (data.optBoolean("tapAfterAlert")) {
                        if (!collecting) throw new IllegalStateException();
                        phase = "alerttap";
                        awaitAlertTap(output, true);
                        openedFromAlert = true;
                    } else output.println("{\"ok\":true}");
                    collecting = false;
                    continue;
                }
                if ("saved".equals(phase)) {
                    awaitWifi(false);
                    if (openedFromAlert) {
                        openedFromAlert = false;
                    } else if (data.optBoolean("sibling") && data.optBoolean("detached")) {
                        phase = "alerttap";
                        awaitAlertTap(output, false);
                        phase = "saved";
                    } else launch();
                    if (pendingCheck() != null || alert() != null) throw new IllegalStateException();
                }
                if ("preview".equals(phase)) {
                    preview = openCamera("revocation");
                    output.println("{\"ok\":true}");
                    continue;
                }
                if (("reply".equals(phase) && "shared_reply".equals(mode))
                        || ("shared_followup".equals(phase) && "shared_followup".equals(mode))) {
                    addSharedReply();
                    data.put("shared", true);
                }
                boolean pairPin = data.optBoolean("labPair")
                        && ("pairrequest".equals(phase) || "pairreceive".equals(phase));
                if (pairPin && data.has("qr")) throw new IllegalArgumentException();
                if (data.has("qr")) {
                    timeoutReason = "ScanWebViewTimeout";
                    scan(data);
                    timeoutReason = null;
                }
                if ("labrouter".equals(phase) || "privatepin".equals(phase) || pairPin
                        || ("schedule".equals(phase) && data.optBoolean("draftPin")))
                    tapButton("device-text-use-lab-router");
                // A camera handoff opens the form before scanning. Keep the
                // same WebView for its callback and the subsequent review.
                boolean reopenRenewal = "prepare_finish".equals(phase)
                        || ("finish".equals(phase) && !data.optBoolean("scanned"));
                if ("resume".equals(phase) || "batch".equals(phase) || "revoked".equals(phase)
                        || "offline".equals(phase) || "codes".equals(phase) || reopenRenewal) {
                    awaitWebViewClosed();
                    if (preview != null) {
                        if (!(boolean)read(preview, "closed")) throw new IllegalStateException();
                        ((Thread)read(preview, "worker")).join(3000);
                        if (((Thread)read(preview, "worker")).isAlive()) throw new IllegalStateException();
                        preview = null;
                    }
                    launch();
                }
                // JSON is passed as a string. The peer cannot provide executable code.
                // The reopened history step includes a cold unlock, a two-chat
                // sync and a local router removal under one driver deadline.
                long deadline = SystemClock.elapsedRealtime() + ("review_history".equals(phase) ? 65000 : 40000);
                // A busy WebView can delay callbacks even after the first
                // unlock. Submit once and share the step's absolute deadline
                // with every result poll. A slow callback gets no extra time.
                String run = "(" + steps + ")(JSON.parse(" + JSONObject.quote(data.toString()) + "))";
                timeoutReason = "StepSubmissionTimeout";
                evaluate(run, deadline);
                timeoutReason = "StepResultTimeout";
                for (;;) {
                    String value = evaluate("(() => { const r = window.inboxTestResult;"
                        + "delete window.inboxTestResult; return r || null; })()", deadline);
                    if (!"null".equals(value) && !"absent".equals(value)) {
                        timeoutReason = null;
                        JSONObject result = (JSONObject) new JSONTokener(value).nextValue();
                        if (result.optBoolean("ok") && "schedule".equals(phase))
                            authorizeChecks(!data.isNull("other"), data.optBoolean("secondOnly"), data.optBoolean("lowBattery"));
                        if (result.optBoolean("ok") && "pairready".equals(phase) && data.optBoolean("schedule"))
                            authorizeChecks(false, true, false);
                        if (result.optBoolean("ok") && "saved".equals(phase) && sealedCopies() != 0)
                            throw new IllegalStateException();
                        output.println(result.toString());
                        if (!result.optBoolean("ok")) throw new IllegalStateException();
                        break;
                    }
                    if (SystemClock.elapsedRealtime() > deadline) throw new java.util.concurrent.TimeoutException();
                    SystemClock.sleep(120);
                }
                if (("schedule".equals(phase) && "detach".equals(mode))
                        || "revoked".equals(phase) || "recovery_done".equals(phase)
                        || "manual_done".equals(phase) || "expiry_done".equals(phase)
                        || "fetch_pair".equals(phase) || "receive_renewed".equals(phase)
                        || "history_renew".equals(phase) || "ownerrevoke".equals(phase)
                        || "ownerpeerstop".equals(phase)
                        || ("ownerwithdraw".equals(phase) && data.optBoolean("pairedProfiles"))
                        || "relink_done".equals(phase) || "restored_lock".equals(phase)
                        || "siblings_done".equals(phase) || "sharing_renewed".equals(phase)) break;
            }
            outcome.putString("inbox", "passed");
            finish(Activity.RESULT_OK, outcome);
        } catch (Exception error) {
            // Only a bounded stage and exception type may reach the instrumentation report.
            outcome.putString("inbox", phase.matches("[a-z]{1,16}") ? phase : "invalid");
            outcome.putString("reason", timeoutReason != null && error instanceof java.util.concurrent.TimeoutException
                ? timeoutReason : error.getClass().getSimpleName());
            finish(Activity.RESULT_CANCELED, outcome);
        }
    }
}
