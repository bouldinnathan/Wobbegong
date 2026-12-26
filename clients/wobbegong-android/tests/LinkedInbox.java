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
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.stream.Collectors;

/** Separate test APK. Drive only the fixture steps bundled here, without WebView debugging. */
public final class LinkedInbox extends Instrumentation {
    private Activity activity;
    private String channel;
    private String mode;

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
            .setClassName(app, app + ".MainActivity")
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TASK));
        awaitSignIn();
    }

    private void awaitSignIn() throws Exception {
        long deadline = SystemClock.elapsedRealtime() + 25000;
        // A cold renderer may still be starting after Android displays the
        // activity. Only this read-only probe may use the full launch budget.
        while (!"true".equals(evaluate("!!document.getElementById('link-new')?.getClientRects().length", deadline))) {
            if (SystemClock.elapsedRealtime() >= deadline) throw new java.util.concurrent.TimeoutException();
            SystemClock.sleep(150);
        }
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
    private void awaitAlertTap(PrintWriter output) throws Exception {
        ActivityMonitor monitor = addMonitor(getTargetContext().getPackageName() + ".MainActivity", null, false);
        try {
            output.println("{\"tap\":true}");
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

    private void authorizeChecks(boolean secondOnly) throws Exception {
        if (alert() != null || pendingCheck() != null || sealedCopies() != 0) throw new IllegalStateException();
        long deadline = SystemClock.elapsedRealtime() + 4000;
        for (;;) {
            FutureTask<Boolean> approve = new FutureTask<>(() -> {
                AlertDialog dialog = (AlertDialog)read(read(activity, "mailboxSettings"), "dialog");
                if (dialog == null || !dialog.isShowing()) return false;
                if (secondOnly) {
                    android.widget.TextView message = dialog.findViewById(android.R.id.message);
                    if (message == null || !message.getText().toString().contains("sealed copies for this inbox "))
                        throw new IllegalStateException();
                }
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
        if (job.isPersisted() || job.isPeriodic()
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

    private Object openCamera(String kind) throws Exception {
        String button = "document.getElementById('link-scan-" + kind + "')";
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
        int[] view = new int[3];
        runOnMainSync(() -> {
            WebView web = find(activity.getWindow().getDecorView());
            web.getLocationOnScreen(view);
            view[2] = web.getWidth();
        });
        float x = view[0] + (float)pos.getDouble(0) * view[2];
        float y = view[1] + (float)pos.getDouble(1) * view[2];
        long start = SystemClock.uptimeMillis();
        for (int action : new int[]{MotionEvent.ACTION_DOWN, MotionEvent.ACTION_UP}) {
            MotionEvent event = MotionEvent.obtain(start, SystemClock.uptimeMillis(), action, x, y, 0);
            try { sendPointerSync(event); } finally { event.recycle(); }
        }
        while (SystemClock.uptimeMillis() - start < 10000) {
            FutureTask<Object> lookup = new FutureTask<>(() -> read(activity, "scanner"));
            runOnMainSync(lookup);
            Object scanner = lookup.get();
            if (scanner != null && !(boolean)read(scanner, "closed") && (long)read(scanner, "nextFrame") > 0)
                return scanner;
            SystemClock.sleep(120);
        }
        throw new java.util.concurrent.TimeoutException();
    }

    // The emulator's camera sees a virtual room. Exercise its real preview, then
    // use the desktop's PNG for the same decoder and result handler in the app.
    private void scan(JSONObject data) throws Exception {
        boolean notice = "revoke".equals(data.getString("step"));
        boolean account = "confirm".equals(data.getString("step"));
        boolean router = "partial_history".equals(data.getString("step"))
                || ("schedule".equals(data.getString("step")) && data.optBoolean("afterReply"));
        boolean copy = "history".equals(data.getString("step")) || "share".equals(data.getString("step"));
        Object scanner = openCamera(router ? "router" : copy ? "copy" : account ? "account" : notice ? "revocation" : "approval");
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
        byte[] pixels = new byte[w * h];
        for (int i = 0; i < pixels.length; i++) pixels[i] = (byte)bitmap.getPixel(i % w, i / w);
        bitmap.recycle();
        Method decode = scanner.getClass().getDeclaredMethod("decode", byte[].class, int.class, int.class);
        decode.setAccessible(true);
        String code = (String)decode.invoke(null, pixels, w, h);
        if (code == null || (expected != null && !expected.equals(code))) throw new IllegalArgumentException();
        Method accept = scanner.getClass().getDeclaredMethod("onCode", String.class);
        accept.setAccessible(true);
        FutureTask<Object> deliver = new FutureTask<>(() -> accept.invoke(scanner, code));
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
        try (LocalSocket socket = new LocalSocket();
             BufferedReader script = new BufferedReader(new InputStreamReader(
                 getContext().getAssets().open("steps.js"), StandardCharsets.UTF_8))) {
            String steps = script.lines().collect(Collectors.joining("\n"));
            socket.connect(new LocalSocketAddress(channel, LocalSocketAddress.Namespace.ABSTRACT));
            socket.setSoTimeout(90000);
            BufferedReader input = new BufferedReader(new InputStreamReader(socket.getInputStream(), StandardCharsets.UTF_8));
            PrintWriter output = new PrintWriter(socket.getOutputStream(), true);
            boolean collecting = "collect".equals(mode);
            if ("snapshot".equals(mode) || "restore".equals(mode)
                    || "profile_snapshot".equals(mode) || "profile_restore".equals(mode)) {
                phase = mode;
                stoppedDatabase(mode.endsWith("restore"), mode.startsWith("profile_"));
                output.println("{\"database\":\"" + mode + "\"}");
                phase = "launch";
            }
            if (!collecting) launch();
            Object preview = null;
            for (;;) {
                String line = input.readLine();
                if (line == null) throw new IllegalStateException();
                JSONObject data = new JSONObject(line);
                phase = data.getString("step");
                if (collecting && !"alert".equals(phase)) throw new IllegalStateException();
                if ("schedule".equals(phase) || "reconnect".equals(phase)) awaitWifi(true);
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
                    collecting = false;
                    output.println("{\"ok\":true}");
                    continue;
                }
                if ("saved".equals(phase)) {
                    awaitWifi(false);
                    if (data.optBoolean("sibling") && data.optBoolean("detached")) {
                        phase = "alerttap";
                        awaitAlertTap(output);
                        phase = "saved";
                    } else launch();
                    if (pendingCheck() != null || alert() != null) throw new IllegalStateException();
                }
                if ("preview".equals(phase)) {
                    preview = openCamera("revocation");
                    output.println("{\"ok\":true}");
                    continue;
                }
                if (data.has("qr")) scan(data);
                if ("resume".equals(phase) || "batch".equals(phase) || "revoked".equals(phase)
                        || "offline".equals(phase) || "codes".equals(phase) || "finish".equals(phase)) {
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
                evaluate("(" + steps + ")(JSON.parse(" + JSONObject.quote(data.toString()) + "))");
                long deadline = SystemClock.elapsedRealtime() + 40000;
                for (;;) {
                    String value = evaluate("(() => { const r = window.inboxTestResult;"
                        + "delete window.inboxTestResult; return r || null; })()");
                    if (!"null".equals(value) && !"absent".equals(value)) {
                        JSONObject result = (JSONObject) new JSONTokener(value).nextValue();
                        if (result.optBoolean("ok") && "schedule".equals(phase))
                            authorizeChecks(data.optBoolean("secondOnly"));
                        if (result.optBoolean("ok") && "saved".equals(phase) && sealedCopies() != 0)
                            throw new IllegalStateException();
                        output.println(result.toString());
                        if (!result.optBoolean("ok")) throw new IllegalStateException();
                        break;
                    }
                    if (SystemClock.elapsedRealtime() > deadline) throw new IllegalStateException();
                    SystemClock.sleep(120);
                }
                if (("schedule".equals(phase) && "detach".equals(mode))
                        || "revoked".equals(phase) || "recovery_done".equals(phase)
                        || "manual_done".equals(phase) || "expiry_done".equals(phase)
                        || "fetch_pair".equals(phase) || "receive_renewed".equals(phase)
                        || "history_renew".equals(phase)
                        || "relink_done".equals(phase) || "restored_lock".equals(phase)
                        || "siblings_done".equals(phase) || "sharing_renewed".equals(phase)) break;
            }
            outcome.putString("inbox", "passed");
            finish(Activity.RESULT_OK, outcome);
        } catch (Exception error) {
            // Only a bounded stage and exception type may reach the instrumentation report.
            outcome.putString("inbox", phase.matches("[a-z]{1,16}") ? phase : "invalid");
            outcome.putString("reason", error.getClass().getSimpleName());
            finish(Activity.RESULT_CANCELED, outcome);
        }
    }
}
