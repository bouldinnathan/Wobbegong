package org.wobbegong.android.test;

import android.Manifest;
import android.app.Activity;
import android.app.AlertDialog;
import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.job.JobInfo;
import android.app.job.JobParameters;
import android.app.job.JobScheduler;
import android.app.job.JobService;
import android.content.ComponentName;
import android.content.Context;
import android.content.DialogInterface;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.pm.ActivityInfo;
import android.content.pm.PackageManager;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.os.BatteryManager;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.view.WindowManager;
import android.widget.CheckBox;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;
import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.function.BooleanSupplier;

import static android.provider.Settings.ACTION_APP_NOTIFICATION_SETTINGS;
import static android.provider.Settings.ACTION_CHANNEL_NOTIFICATION_SETTINGS;
import static android.provider.Settings.EXTRA_APP_PACKAGE;
import static android.provider.Settings.EXTRA_CHANNEL_ID;

/** Time-limited checks with separate consent for sealed copies. Only the unlocked client opens mail. */
public final class MailboxCheckService extends JobService {
    private static final String CHANNEL = "mailbox-activity";
    private static final String SAVE_SEALED = "save_sealed";
    private static final String LAST_CHECK = "last_check";
    private static final int ID = 19411;
    private static final String LINKED = "linked_inbox";
    static final String OPEN_LINK = "org.wobbegong.android.OPEN_LINK";
    private static final String CHECK_AT = "check_at";
    private static final long FIRST_DELAY = 20_000L;
    private static final long CHECK_WINDOW = 15 * 60_000L;
    private static final long PERIOD = 30 * 60_000L;
    static final long LIFETIME = 8 * 60 * 60_000L;

    // This service and the Activity share the app's default process. Main thread only.
    private static volatile boolean foreground;
    private static MailboxCheckService running;
    private static volatile LinkedGrant linked;
    // One anonymous, process-local hint. No contact, ticket or job identifier
    // survives the schedule. A later session must not inherit a stale hint.
    enum Interruption { STOPPED, RESPONSE_LOST, BATTERY, WIFI, NOTIFICATIONS }
    private static long interruptedUntil;
    private static Interruption interruption;

    static Interruption takeInterruption(long elapsed) {
        long until = interruptedUntil;
        Interruption reason = interruption;
        interruptedUntil = 0;
        interruption = null;
        return elapsed >= 0 && elapsed < until && until - elapsed <= LIFETIME ? reason : null;
    }

    // No secret in JobScheduler, preferences, saved state or the WebView.
    // Process death loses permission. Reopening the UI ends this schedule.
    static final class LinkedGrant {
        private static final int SIZE = 48;
        final byte[] ticket;
        final long started;
        private final long reviewedAt;
        private final long[] deadlines;
        private final long last;
        long duration, expires;
        private volatile boolean stopped;
        private boolean keepOthers;
        private boolean interrupted;
        private volatile long nextAt = Long.MAX_VALUE;

        LinkedGrant(byte[] input, long elapsed, long now) {
            if (input.length < SIZE || input.length > 4 * SIZE || input.length % SIZE != 0 || elapsed <= 0)
                throw new IllegalArgumentException();
            ByteBuffer bytes = ByteBuffer.wrap(input);
            reviewedAt = now;
            deadlines = new long[input.length / SIZE];
            long issued = bytes.getLong(0);
            if (issued <= 0 || issued > now || now - issued > 60000) throw new IllegalArgumentException();
            long end = Long.MAX_VALUE;
            long latest = 0;
            for (int i = 0; i < input.length; i += SIZE) {
                long until = bytes.getLong(i + 8);
                if (bytes.getLong(i) != issued || until <= now || until - issued > LIFETIME)
                    throw new IllegalArgumentException();
                end = Math.min(end, until);
                deadlines[i / SIZE] = until;
                latest = Math.max(latest, until);
                int nonzero = 0;
                for (int k = 16; k < SIZE; k++) nonzero |= input[i + k];
                if (nonzero == 0) throw new IllegalArgumentException();
                for (int j = 0; j < i; j += SIZE) {
                    int different = 0;
                    for (int k = 16; k < SIZE; k++) different |= input[i + k] ^ input[j + k];
                    if (different == 0) throw new IllegalArgumentException();
                }
            }
            expires = end;
            last = latest;
            duration = expires - now;
            started = elapsed;
            ticket = input.clone();
            // By default even an in-flight worker obeys the shortest permission.
            ByteBuffer limited = ByteBuffer.wrap(ticket);
            for (int i = 0; i < ticket.length; i += SIZE) limited.putLong(i + 8, expires);
        }

        int count() { return ticket.length / SIZE; }

        boolean mixedDeadlines() { return last > expires; }

        // Jobs can be dispatched late. Recheck both clocks at selection,
        // before copying a ticket and again when opening the Wi-Fi socket.
        long remainingUntil(long end, long elapsed, long now) {
            if (!current(started, elapsed, now) || end <= now) return 0;
            return Math.max(0, Math.min(end - now, end - reviewedAt - (elapsed - started)));
        }

        synchronized long deadline(int index) {
            return ByteBuffer.wrap(ticket).getLong(index * SIZE + 8);
        }

        synchronized void dropInbox(int index) {
            interrupted = true;
            interruptedUntil = started + duration;
            interruption = Interruption.RESPONSE_LOST;
            Arrays.fill(ticket, index * SIZE, (index + 1) * SIZE, (byte)0);
        }

        synchronized long retireExpired(long elapsed, long now) {
            long next = Long.MAX_VALUE;
            for (int i = 0; i < count(); i++) {
                long left = remainingUntil(deadline(i), elapsed, now);
                if (left == 0) Arrays.fill(ticket, i * SIZE, (i + 1) * SIZE, (byte)0);
                else next = Math.min(next, left);
            }
            return next == Long.MAX_VALUE ? 0 : next;
        }

        int nextInbox(int from, long elapsed, long now) {
            retireExpired(elapsed, now);
            while (from < count() && deadline(from) == 0) from++;
            return from;
        }

        synchronized MailboxProcess worker(int index, long elapsed, long now) {
            if (index < 0 || index >= count() || remainingUntil(deadline(index), elapsed, now) == 0)
                throw new IllegalStateException();
            byte[] single = Arrays.copyOfRange(ticket, index * SIZE, (index + 1) * SIZE);
            try { return new MailboxProcess(single); }
            finally { Arrays.fill(single, (byte)0); }
        }

        boolean current(long start, long elapsed, long now) {
            return !stopped && start == started && elapsed >= started && elapsed - started < duration
                && now >= expires - duration && now < expires;
        }

        long remaining(long elapsed, long now) {
            if (!current(started, elapsed, now)) return 0;
            return Math.min(duration - (elapsed - started), expires - now);
        }

        long remaining() {
            return remaining(SystemClock.elapsedRealtime(), System.currentTimeMillis());
        }

        // Keep only a one-use warning. An expired, unapproved or replaced
        // schedule cannot create one or extend the next schedule's lifetime.
        void recordInterruption(long elapsed, long now, Interruption reason) {
            long left = remaining(elapsed, now);
            if (nextAt == Long.MAX_VALUE || left <= 0) return;
            interruptedUntil = elapsed + left;
            interruption = interrupted && reason == Interruption.STOPPED ? Interruption.RESPONSE_LOST : reason;
        }

        // Start the grace period at the user's tap, not when the prompt opened.
        boolean authorize(long elapsed, long now) {
            return authorize(elapsed, now, false);
        }

        boolean authorize(long elapsed, long now, boolean separate) {
            return authorize(elapsed, now, separate, false);
        }

        boolean authorize(long elapsed, long now, boolean separate, boolean continueOthers) {
            if (nextAt != Long.MAX_VALUE || remaining(elapsed, now) <= FIRST_DELAY) return false;
            keepOthers = continueOthers && count() > 1;
            // All tickets must still be valid at the tap, including the
            // shortest one. Never extend a ticket beyond its original end.
            if (separate && mixedDeadlines()) {
                expires = last;
                duration = last - reviewedAt;
                ByteBuffer bytes = ByteBuffer.wrap(ticket);
                for (int i = 0; i < count(); i++) bytes.putLong(i * SIZE + 8, deadlines[i]);
            }
            nextAt = elapsed + FIRST_DELAY;
            return true;
        }

        // Android reuses one job ID. A late callback must match both the
        // approval and the specific check, even within the same approval.
        boolean matches(long start, long checkAt) {
            return !stopped && start == started && nextAt != Long.MAX_VALUE && checkAt == nextAt;
        }

        boolean matches(Bundle consent) {
            return consent.getBoolean(LINKED) && matches(consent.getLong("start"), consent.getLong(CHECK_AT));
        }

        boolean scheduleNext(long elapsed, long now) {
            if (delayBeforeCheck(started, elapsed, now) != 0 || (interrupted && !keepOthers)) return false;
            // The longest ticket may have been discarded during this pass.
            for (int i = 0; i < count(); i++) {
                if (remainingUntil(deadline(i), elapsed, now) > PERIOD) {
                    nextAt = elapsed + PERIOD;
                    return true;
                }
            }
            return false;
        }

        long delayBeforeCheck(long start, long elapsed, long now) {
            if (nextAt == Long.MAX_VALUE || !current(start, elapsed, now)) return -1;
            return Math.max(0, nextAt - elapsed);
        }

        Interruption blockedAt(long start, long elapsed, long now, BooleanSupplier batteryNotLow) {
            if (delayBeforeCheck(start, elapsed, now) != 0) return Interruption.STOPPED;
            return batteryNotLow.getAsBoolean() ? null : Interruption.BATTERY;
        }

        synchronized void clear() {
            stopped = true;
            Arrays.fill(ticket, (byte)0);
        }
    }

    private static void forgetLinked() {
        LinkedGrant grant = linked;
        linked = null;
        if (grant != null) grant.clear();
    }

    private static void interruptLinked() {
        interruptLinked(Interruption.STOPPED);
    }

    private static void interruptLinked(Interruption reason) {
        // Opening the app intentionally cancels the schedule.
        if (!foreground && linked != null)
            linked.recordInterruption(SystemClock.elapsedRealtime(), System.currentTimeMillis(), reason);
        forgetLinked();
    }

    private static void retireLinked(Context app, LinkedGrant grant) {
        if (linked != grant) return;
        long delay = grant.retireExpired(SystemClock.elapsedRealtime(), System.currentTimeMillis());
        if (delay == 0) {
            disable(app);
            return;
        }
        if (running != null && running.process != null && running.checking >= 0 &&
                grant.deadline(running.checking) == 0) running.process.cancel();
        if (!new Handler(Looper.getMainLooper()).postDelayed(() -> retireLinked(app, grant), delay))
            disable(app);
    }
    private final Handler main = new Handler(Looper.getMainLooper());
    private MailboxProcess process;
    private int checking = -1;
    private JobParameters active;
    private Runnable delayedStart;
    private ConnectivityManager.NetworkCallback networkWatch;

    static void foreground(Context context, boolean visible) {
        foreground = visible;
        if (!visible) return;
        if (running != null) running.finish(null);
        forgetLinked();
        try {
            JobScheduler scheduler = context.getSystemService(JobScheduler.class);
            JobInfo job = scheduler.getPendingJob(ID);
            if (job != null && job.getTransientExtras().getBoolean(LINKED)) scheduler.cancel(ID);
        } catch (RuntimeException unavailable) { /* No key remains to run a late job. */ }
        try { context.getSystemService(NotificationManager.class).cancel(ID); }
        catch (RuntimeException unavailable) { /* Chat can still open. */ }
    }

    private static long wifi(Context context) {
        ConnectivityManager cm = context.getSystemService(ConnectivityManager.class);
        Network network = cm.getActiveNetwork();
        if (network == null) return 0;
        NetworkCapabilities caps = cm.getNetworkCapabilities(network);
        return WifiRouterScan.eligible(caps)
            && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)
            && !cm.isActiveNetworkMetered() ? network.getNetworkHandle() : 0;
    }

    static boolean current(long started, long now, long approved, long current) {
        return started > 0 && now >= started && now - started < LIFETIME
            && approved != 0 && current == approved;
    }

    private static boolean enabled(Context context) {
        NotificationManager manager = context.getSystemService(NotificationManager.class);
        NotificationChannel channel = manager.getNotificationChannel(CHANNEL);
        return manager.areNotificationsEnabled() && channel != null
            && channel.getImportance() != NotificationManager.IMPORTANCE_NONE;
    }

    // One fixed result for this schedule. Keep no target, timestamps or history.
    private static void remember(Context context, String result) {
        try {
            context.getSharedPreferences(CHANNEL, MODE_PRIVATE).edit().putString(LAST_CHECK, result).apply();
        } catch (RuntimeException unavailable) { /* Status is optional. */ }
    }

    static String summary(String result, boolean saveSealed) {
        if (result == null) return "No check result yet.";
        if ("empty".equals(result)) return "The last check found no waiting activity.";
        if ("copied".equals(result) && saveSealed) {
            return "A sealed copy was on this phone at the last check. Unlocking can open eligible mail offline. "
                + "It may contain only receipts or retries.";
        }
        if ("waiting".equals(result)) {
            return saveSealed
                ? "The router reported activity. No copy was confirmed. The first item may be too large. Reconnect to collect mail."
                : "The router reported activity. Connect to collect mail. This mode saves no copies.";
        }
        return "The last check was unavailable. Check your connection and router support.";
    }

    static boolean hasActivity(String result) {
        return "waiting".equals(result) || "copied".equals(result);
    }

    // Main thread only. Later passes cannot prove a dropped inbox was empty.
    static final class LinkedPass {
        private final LinkedGrant grant;
        private String activity;
        private long activityUntil;
        private boolean confirmed;
        private boolean failed;
        private boolean expiredDuringCheck;

        LinkedPass(LinkedGrant grant) { this.grant = grant; }

        boolean completed(int index, String result, long deadline, long elapsed, long now) {
            // A shorter ticket may expire while the socket is open. The
            // expiry timer cancels that worker, which can return null or
            // race with a queued result. Neither describes a live inbox.
            if (!grant.current(grant.started, elapsed, now)) {
                failed = true;
                return false;
            }
            if (deadline < grant.expires && (grant.deadline(index) == 0 ||
                    grant.remainingUntil(deadline, elapsed, now) == 0)) {
                grant.retireExpired(elapsed, now);
                expiredDuringCheck = true;
                return true;
            }
            return accept(index, result, deadline);
        }

        boolean accept(int index, String result, long deadline) {
            if (hasActivity(result)) {
                activity = result;
                activityUntil = Math.max(activityUntil, deadline);
            } else if (MailboxProcess.LINKED_RESPONSE_LOST.equals(result)) {
                grant.dropInbox(index);
                return true;
            } else if (!"empty".equals(result)) {
                failed = true;
                return false;
            }
            confirmed = true;
            return true;
        }

        String outcome() {
            return activity != null || failed || !confirmed || grant.interrupted || expiredDuringCheck ? activity : "empty";
        }

        boolean canRepeat() { return confirmed && !failed && (!grant.interrupted || grant.keepOthers); }
        long alertDeadline() { return activityUntil; }
    }

    private static void disable(Context context) {
        forgetLinked();
        if (running != null) running.finish(null);
        context.getSystemService(JobScheduler.class).cancel(ID);
        remember(context, null);
        context.getSystemService(NotificationManager.class).cancel(ID);
    }

    // No boot receiver, persistent job or account data in the scheduler.
    private static boolean schedule(Activity activity, String target, long network, boolean saveSealed) {
        if (!foreground || !MailboxProcess.validTarget(target) || !enabled(activity)
                || network == 0 || wifi(activity) != network) return false;
        JobScheduler scheduler = activity.getSystemService(JobScheduler.class);
        if (scheduler.getPendingJob(ID) != null) return false;
        remember(activity, null);
        Bundle consent = new Bundle();
        consent.putLong("start", SystemClock.elapsedRealtime());
        consent.putLong("network", network);
        consent.putString("target", target);
        consent.putBoolean(SAVE_SEALED, saveSealed);
        JobInfo job = new JobInfo.Builder(ID, new ComponentName(activity, MailboxCheckService.class))
            .setTransientExtras(consent)
            .setRequiredNetworkType(JobInfo.NETWORK_TYPE_UNMETERED)
            .setRequiresBatteryNotLow(true)
            .setPeriodic(PERIOD)
            .build();
        return scheduler.schedule(job) == JobScheduler.RESULT_SUCCESS;
    }

    static boolean expediteLinkedCheck(int sdk, long delay, BooleanSupplier batteryNotLow) {
        // An expedited job cannot wait for the battery constraint. If it
        // runs while power is low, the worker must stop the whole schedule.
        return sdk >= 31 && delay == FIRST_DELAY && batteryNotLow.getAsBoolean();
    }

    private static boolean enqueueLinked(Context context, LinkedGrant grant, long network, long delay) {
        if (grant != linked || grant.remaining() <= delay || !enabled(context)
                || network == 0 || network != wifi(context)) return false;
        Bundle consent = new Bundle();
        consent.putBoolean(LINKED, true);
        consent.putLong("start", grant.started);
        consent.putLong(CHECK_AT, grant.nextAt);
        consent.putLong("network", network);
        JobScheduler scheduler = context.getSystemService(JobScheduler.class);
        JobInfo.Builder job = new JobInfo.Builder(ID, new ComponentName(context, MailboxCheckService.class))
            .setTransientExtras(consent)
            .setRequiredNetworkType(JobInfo.NETWORK_TYPE_UNMETERED);
        // Recheck at confirmation. The prompt may have been open while
        // the phone started charging or crossed the low battery threshold.
        if (expediteLinkedCheck(Build.VERSION.SDK_INT, delay, () -> batteryNotLow(context))) {
            if (scheduler.schedule(job.setExpedited(true).build()) == JobScheduler.RESULT_SUCCESS)
                return true;
            job.setExpedited(false);
        }
        // Android can batch a ready job indefinitely without a deadline.
        // Even after the deadline, approvedNetwork checks the grant,
        // elapsed time, battery and original Wi-Fi before any connection.
        job.setRequiresBatteryNotLow(true).setMinimumLatency(delay)
            .setOverrideDeadline(delay + CHECK_WINDOW);
        return scheduler.schedule(job.build()) == JobScheduler.RESULT_SUCCESS;
    }

    private static boolean batteryNotLow(Context context) {
        Intent state = context.registerReceiver(null, new IntentFilter(Intent.ACTION_BATTERY_CHANGED));
        return state != null && !state.getBooleanExtra(BatteryManager.EXTRA_BATTERY_LOW, true);
    }

    static String readiness(boolean connected, boolean charged) {
        String network = connected ? "This Wi-Fi meets the requirements for background checks."
            : "Connect to unmetered Wi-Fi without a VPN before scheduling checks.";
        String battery = charged ? "The battery check passed."
            : "Android could not confirm enough battery. Charge your phone and check again.";
        return "Mailbox notifications are allowed. " + network + " " + battery + " No checks started."
            + (connected && charged ? " Reopen the link and choose Receive only to set up background delivery." : "");
    }

    // Android can relax job constraints. Recheck actual conditions independently.
    private Interruption blocked(JobParameters params, Network selected) {
        if (Build.VERSION.SDK_INT < 28 || foreground) return Interruption.STOPPED;
        if (!enabled(this)) return Interruption.NOTIFICATIONS;
        Bundle consent = params.getTransientExtras();
        long network = consent.getLong("network");
        if (consent.getBoolean(LINKED)) {
            LinkedGrant grant = linked;
            if (grant == null || !grant.matches(consent)) return Interruption.STOPPED;
            Interruption denied = grant.blockedAt(consent.getLong("start"), SystemClock.elapsedRealtime(),
                System.currentTimeMillis(), () -> batteryNotLow(this));
            if (denied != null) return denied;
        } else if (!MailboxProcess.validTarget(consent.getString("target"))) return Interruption.STOPPED;
        if (selected == null || selected.getNetworkHandle() != network) return Interruption.WIFI;
        long activeNetwork = wifi(this);
        return current(consent.getLong("start"), SystemClock.elapsedRealtime(), network, activeNetwork)
            ? null : Interruption.WIFI;
    }

    private Interruption blocked(JobParameters params) {
        return blocked(params, Build.VERSION.SDK_INT >= 28 ? params.getNetwork() : null);
    }

    private Network approvedNetwork(JobParameters params) {
        Network selected = Build.VERSION.SDK_INT >= 28 ? params.getNetwork() : null;
        return blocked(params, selected) == null ? selected : null;
    }

    @Override
    public boolean onStartJob(JobParameters params) {
        if (params.getJobId() != ID || running != null) return false;
        Bundle consent = params.getTransientExtras();
        if (consent.getBoolean(LINKED)) {
            LinkedGrant grant = linked;
            if (grant == null || !grant.matches(consent)) return false;
            long delay = grant.delayBeforeCheck(consent.getLong("start"),
                SystemClock.elapsedRealtime(), System.currentTimeMillis());
            if (delay < 0 || delay > FIRST_DELAY) {
                // Never hold a service open for a full repeat interval.
                interruptLinked();
                return false;
            }
            if (delay > 0) {
                // Dispatch can precede Activity.onPause. Never copy a ticket,
                // open a socket or block the main thread during the grace period.
                active = params;
                running = this;
                delayedStart = () -> {
                    delayedStart = null;
                    if (active != params) return;
                    if (!beginCheck(params)) {
                        stop();
                        jobFinished(params, false);
                    }
                };
                if (main.postDelayed(delayedStart, delay)) return true;
                stop();
                interruptLinked();
                return false;
            }
        }
        return beginCheck(params);
    }

    private boolean beginCheck(JobParameters params) {
        boolean linkedJob = params.getTransientExtras().getBoolean(LINKED);
        try {
            Interruption denied = blocked(params);
            if (denied != null) {
                if (linkedJob) interruptLinked(denied);
                else if (!foreground) disable(this);
                return false;
            }
            active = params;
            running = this;
            networkWatch = new ConnectivityManager.NetworkCallback() {
                private void recheck() {
                    if (active != params) return;
                    try {
                        if (approvedNetwork(params) != null) return;
                    } catch (RuntimeException unavailable) { /* stop */ }
                    finish(null);
                }
                @Override public void onLost(Network network) { recheck(); }
                @Override public void onAvailable(Network network) { recheck(); }
                @Override public void onCapabilitiesChanged(Network network, NetworkCapabilities caps) { recheck(); }
            };
            getSystemService(ConnectivityManager.class).registerDefaultNetworkCallback(networkWatch, main);
            startCheck(params, 0, linkedJob ? new LinkedPass(linked) : null);
            return true;
        } catch (RuntimeException unavailable) {
            stop();
            if (linkedJob) interruptLinked();
            return false;
        }
    }

    // Start just one worker at a time. The Activity and network callbacks
    // can cancel it on the main thread before any further ticket is copied.
    private void startCheck(JobParameters params, int from, LinkedPass pass) {
        Bundle consent = params.getTransientExtras();
        String target = consent.getString("target");
        LinkedGrant grant = consent.getBoolean(LINKED) ? linked : null;
        if (consent.getBoolean(LINKED) && grant == null) throw new IllegalStateException();
        // Select and copy against the same clock sample. The socket
        // factory checks both clocks again before opening the connection.
        long elapsed = SystemClock.elapsedRealtime();
        long now = System.currentTimeMillis();
        int index = grant == null ? -1 : grant.nextInbox(from, elapsed, now);
        if (grant != null && index == grant.count()) {
            finish(pass.outcome(), pass.canRepeat(), pass.alertDeadline());
            return;
        }
        long deadline = grant == null ? 0 : grant.deadline(index);
        MailboxProcess request = grant == null ? new MailboxProcess(consent.getBoolean(SAVE_SEALED, false))
            : grant.worker(index, elapsed, now);
        checking = index;
        process = request;
        new Thread(() -> {
            String result = null;
            try {
                result = request.check(this, target, () -> {
                    Network selected = approvedNetwork(params);
                    if (selected == null || (grant != null && (linked != grant ||
                            grant.remainingUntil(grant.deadline(index), SystemClock.elapsedRealtime(),
                                System.currentTimeMillis()) == 0))) throw new java.io.IOException();
                    return selected.getSocketFactory().createSocket();
                });
            } catch (RuntimeException unavailable) { /* Unknown, never empty. */ }
            final String outcome = result;
            main.post(() -> {
                if (active != params || process != request) return;
                request.cancel();
                if (grant == null) {
                    finish(outcome);
                    return;
                }
                if (pass.completed(index, outcome, deadline, SystemClock.elapsedRealtime(),
                        System.currentTimeMillis()) && index + 1 < grant.count()) {
                    try {
                        if (linked == grant && approvedNetwork(params) != null) {
                            startCheck(params, index + 1, pass);
                            return;
                        }
                    } catch (RuntimeException unavailable) { /* End this schedule. */ }
                    finish(null);
                    return;
                }
                finish(pass.outcome(), pass.canRepeat(), pass.alertDeadline());
            });
        }, "wbg-mailbox-check").start();
    }

    private void finish(String outcome) {
        finish(outcome, outcome != null, 0);
    }

    private void finish(String outcome, boolean repeat, long alertDeadline) {
        JobParameters params = active;
        if (params == null) return;
        stop();
        boolean completed = false;
        Interruption denied = null;
        try {
            denied = blocked(params);
            if (denied != null) return;
            // A failed worker says nothing about the router's queue. Cancellation
            // on foreground entry or a network change fails the check above.
            if (!params.getTransientExtras().getBoolean(LINKED))
                remember(this, outcome == null ? "unavailable" : outcome);
            if (outcome == null) {
                // Confirmed empty siblings can continue without clearing a
                // previous alert. Cancellation and unknown errors never repeat.
                completed = repeat;
                return;
            }
            NotificationManager manager = getSystemService(NotificationManager.class);
            if ("empty".equals(outcome)) {
                manager.cancel(ID);
            } else if (hasActivity(outcome)) {
                Intent launch = new Intent(this, MainActivity.class);
                if (params.getTransientExtras().getBoolean(LINKED)) launch.setAction(OPEN_LINK);
                PendingIntent open = PendingIntent.getActivity(this, ID, launch,
                    PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
                long left = LIFETIME - (SystemClock.elapsedRealtime()
                    - params.getTransientExtras().getLong("start"));
                if (params.getTransientExtras().getBoolean(LINKED))
                    left = Math.min(left, linked.remainingUntil(alertDeadline, SystemClock.elapsedRealtime(),
                        System.currentTimeMillis()));
                if (left <= 0) {
                    // A short-lived result must not borrow another inbox's
                    // deadline. A completed pass may still have live siblings.
                    completed = true;
                    return;
                }
                manager.notify(ID, new Notification.Builder(this, CHANNEL)
                    .setSmallIcon(android.R.drawable.stat_notify_chat)
                    .setContentTitle("Wobbegong")
                    .setContentText("Activity may be waiting. Open Wobbegong to check.")
                    .setVisibility(Notification.VISIBILITY_SECRET)
                    .setTimeoutAfter(left)
                    .setContentIntent(open).setAutoCancel(true).setOnlyAlertOnce(true).build());
            }
            completed = true;
        } catch (RuntimeException unavailable) { /* Permission or network changed. */ }
        finally {
            jobFinished(params, false);
            Bundle consent = params.getTransientExtras();
            LinkedGrant grant = linked;
            if (grant != null && grant.matches(consent)) {
                try {
                    if (foreground) {
                        forgetLinked();
                    } else if (!completed || !repeat) {
                        interruptLinked(denied == null ? Interruption.STOPPED : denied);
                    } else if (!grant.scheduleNext(SystemClock.elapsedRealtime(), System.currentTimeMillis())) {
                        // Normal completion. No live inbox has another full interval.
                        forgetLinked();
                    } else if (!enqueueLinked(this, grant, consent.getLong("network"), PERIOD)) {
                        interruptLinked();
                    }
                } catch (RuntimeException unavailable) { interruptLinked(); }
            }
        }
    }

    private void stop() {
        if (running == this) running = null;
        if (delayedStart != null) {
            main.removeCallbacks(delayedStart);
            delayedStart = null;
        }
        active = null;
        checking = -1;
        if (process != null) process.cancel();
        process = null;
        if (networkWatch != null) {
            try {
                getSystemService(ConnectivityManager.class).unregisterNetworkCallback(networkWatch);
            } catch (RuntimeException ignored) { /* Registration failed or already gone. */ }
            networkWatch = null;
        }
    }

    static Interruption systemInterruption(int reason) {
        if (reason == JobParameters.STOP_REASON_CONSTRAINT_BATTERY_NOT_LOW) return Interruption.BATTERY;
        if (reason == JobParameters.STOP_REASON_CONSTRAINT_CONNECTIVITY) return Interruption.WIFI;
        return Interruption.STOPPED;
    }

    @Override public boolean onStopJob(JobParameters params) {
        if (active == null || active.getJobId() != params.getJobId()) return false;
        Bundle consent = params.getTransientExtras();
        if (consent.getBoolean(LINKED) != active.getTransientExtras().getBoolean(LINKED)) return false;
        if (consent.getBoolean(LINKED)) {
            LinkedGrant grant = linked;
            if (grant == null || !grant.matches(consent)) return false;
            interruptLinked(Build.VERSION.SDK_INT >= 31
                ? systemInterruption(params.getStopReason()) : Interruption.STOPPED);
        }
        stop();
        return false;
    }

    @Override public void onDestroy() {
        if (active != null && linked != null && linked.matches(active.getTransientExtras())) interruptLinked();
        stop();
        super.onDestroy();
    }

    static final class Settings {
        private final Activity activity;
        private AlertDialog dialog;
        private MailboxProcess review;

        Settings(Activity activity) { this.activity = activity; }

        void dismiss() {
            if (review != null) review.cancel();
            review = null;
            if (dialog != null) dialog.dismiss();
            dialog = null;
        }

        private void notice(String message) {
            Toast.makeText(activity, message, Toast.LENGTH_LONG).show();
        }

        private void show(String message, String action, Runnable choice) {
            show(message, action, choice, null, null);
        }

        private DialogInterface.OnClickListener guarded(Runnable choice) {
            return (d, which) -> {
                if (dialog != d || !foreground) return;
                try { choice.run(); }
                catch (RuntimeException unavailable) { notice("Could not change mailbox notifications."); }
            };
        }

        private void show(String message, String action, Runnable choice, String other, Runnable alternative) {
            show(message, action, choice, other, alternative, null, null);
        }

        private CheckBox option(String label) {
            CheckBox box = new CheckBox(activity);
            box.setText(label);
            box.setChecked(false);
            box.setSaveEnabled(false);
            return box;
        }

        private void show(String message, String action, Runnable choice, String other, Runnable alternative,
                          CheckBox separate, CheckBox keepOthers) {
            AlertDialog.Builder builder = new AlertDialog.Builder(activity)
                .setTitle("Mailbox notifications")
                .setNegativeButton(choice == null ? "Close" : "Cancel", null);
            if (choice != null) builder.setPositiveButton(action, guarded(choice));
            if (alternative != null) builder.setNeutralButton(other, guarded(alternative));
            if (keepOthers == null && separate == null) {
                builder.setMessage(message);
            } else {
                ScrollView scroll = new ScrollView(activity);
                LinearLayout content = new LinearLayout(activity);
                content.setOrientation(LinearLayout.VERTICAL);
                int pad = Math.round(20 * activity.getResources().getDisplayMetrics().density);
                content.setPadding(pad, pad / 2, pad, pad / 2);
                TextView explanation = new TextView(activity);
                explanation.setText(message);
                content.addView(explanation);
                if (separate != null) content.addView(separate);
                if (keepOthers != null) content.addView(keepOthers);
                scroll.addView(content);
                builder.setView(scroll);
            }
            dialog = builder.create();
            dialog.getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
            dialog.setOnDismissListener(d -> { if (dialog == d) dialog = null; });
            dialog.show();
        }

        private void enable(BooleanSupplier currentPage, String target, long network, boolean saveSealed) {
            if (!currentPage.getAsBoolean()) return;
            if (!schedule(activity, target, network, saveSealed)) {
                notice("Could not start checks. Recheck your Wi-Fi connection and notification permission.");
                return;
            }
            notice(saveSealed ? "Checks with sealed copies scheduled. Return here to turn them off."
                : "Mailbox checks scheduled. Return here to turn them off.");
        }

        // Only a native tap can leave the app. Use the installed package
        // (Test, Lab or Trial), never an address supplied by the WebView.
        private void openNotificationSettings(BooleanSupplier currentPage, boolean channel) {
            if (!currentPage.getAsBoolean()) return;
            Intent intent = new Intent(channel ? ACTION_CHANNEL_NOTIFICATION_SETTINGS : ACTION_APP_NOTIFICATION_SETTINGS)
                .putExtra(EXTRA_APP_PACKAGE, activity.getPackageName());
            if (channel) intent.putExtra(EXTRA_CHANNEL_ID, CHANNEL);
            try {
                ActivityInfo target = intent.resolveActivityInfo(activity.getPackageManager(),
                    PackageManager.MATCH_DEFAULT_ONLY | PackageManager.MATCH_SYSTEM_ONLY);
                if (target != null && target.exported) {
                    activity.startActivity(intent.setClassName(target.packageName, target.name));
                    return;
                }
            } catch (RuntimeException unavailable) { /* Some devices only expose app settings. */ }
            if (channel) openNotificationSettings(currentPage, false);
            else notice("Open Android Settings → Apps → Wobbegong → Notifications.");
        }

        private boolean alertsEnabled(BooleanSupplier currentPage, String next) {
            if (Build.VERSION.SDK_INT >= 33 && activity.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS)
                    != PackageManager.PERMISSION_GRANTED) {
                show("Allow notifications for inbox activity. If Android no longer asks, tap Settings. "
                    + "Leaving the app may lock it. " + next + " Permission alone starts no checks.", "Request permission", () -> {
                        if (currentPage.getAsBoolean()) activity.requestPermissions(
                            new String[]{Manifest.permission.POST_NOTIFICATIONS}, ID);
                    }, "Settings", () -> openNotificationSettings(currentPage, false));
                return false;
            }
            NotificationManager manager = activity.getSystemService(NotificationManager.class);
            manager.createNotificationChannel(new NotificationChannel(CHANNEL, "Mailbox activity",
                NotificationManager.IMPORTANCE_LOW));
            if (enabled(activity)) return true;
            boolean channel = manager.areNotificationsEnabled() && manager.getNotificationChannel(CHANNEL) != null;
            show((channel ? "Turn on Mailbox activity." : "Allow notifications for this app.")
                + " Opening Settings may lock the app. " + next + " No checks started.",
                "Open settings", () -> openNotificationSettings(currentPage, channel));
            return false;
        }

        // A locked phone can check local settings without a grant, a router or a scheduled job.
        void prepareLinkedAlerts(BooleanSupplier currentPage) {
            if (dialog != null || review != null || !foreground || Build.VERSION.SDK_INT < 28 ||
                    !currentPage.getAsBoolean()) return;
            try {
                if (!alertsEnabled(currentPage, "Return here before entering your passphrase.")) return;
                show(readiness(wifi(activity) != 0, batteryNotLow(activity)), null, null);
            } catch (RuntimeException unavailable) {
                notice("Could not check notifications, Wi-Fi and battery.");
            }
        }

        void reviewLinked(byte[] ticket, BooleanSupplier currentPage) {
            if (dialog != null || review != null || !foreground || Build.VERSION.SDK_INT < 28 ||
                    !currentPage.getAsBoolean()) return;
            try {
                if (!alertsEnabled(currentPage, "Reopen the link and request another check.")) return;
                long network = wifi(activity);
                if (network == 0) {
                    notice("Connect to unmetered Wi-Fi without a VPN first.");
                    return;
                }
                if (activity.getSystemService(JobScheduler.class).getPendingJob(ID) != null) {
                    notice("Turn off existing mailbox checks first.");
                    return;
                }
                boolean charged = batteryNotLow(activity);
                LinkedGrant grant = new LinkedGrant(ticket, SystemClock.elapsedRealtime(), System.currentTimeMillis());
                if (grant.remaining() <= FIRST_DELAY) {
                    grant.clear();
                    notice("Inbox access ends too soon for a background check. Renew access first.");
                    return;
                }
                String selection = grant.count() == 1 ? "this inbox" : "these " + grant.count() + " inboxes";
                String timing = grant.remaining() <= FIRST_DELAY + CHECK_WINDOW
                    ? "Access may end before Android runs the first check. To listen now, cancel and choose Receive only."
                    : "Android may delay or skip checks.";
                if (!charged)
                    timing += " Charge your phone now. Android can wait for more power. "
                        + "If the battery check still fails when the job starts, checks stop.";
                CheckBox separate = grant.mixedDeadlines()
                    ? option("Keep checking remaining inboxes until their own deadlines") : null;
                CheckBox keepOthers = grant.count() > 1
                    ? option("If a router response is lost, skip that inbox and keep checking the others") : null;
                show("Close the app and save sealed copies for " + selection + " on this Wi-Fi? The pinned test router sees "
                    + "inbox keys and check times. Checks stop when you return, the app process ends or eight hours pass. "
                    + (separate == null ? "Checks stop at inbox expiry. " : "By default all checks stop at the first expiry. ")
                    + "Unlock the link to read messages. " + timing,
                    "Close and check", () -> {
                        if (!currentPage.getAsBoolean()) return;
                        try {
                            if (!grant.authorize(SystemClock.elapsedRealtime(), System.currentTimeMillis(),
                                    separate != null && separate.isChecked(),
                                    keepOthers != null && keepOthers.isChecked())) {
                                notice("Inbox access ends too soon. Review the remaining inboxes.");
                                return;
                            }
                            interruptedUntil = 0;
                            interruption = null;
                            linked = grant;
                            if (!enqueueLinked(activity, grant, network, FIRST_DELAY)) {
                                forgetLinked();
                                notice("Checks could not start. Check the inbox expiry and Wi-Fi.");
                                return;
                            }
                            retireLinked(activity.getApplicationContext(), grant);
                            activity.finish();
                        } catch (RuntimeException unavailable) {
                            forgetLinked();
                            notice("Linked checks could not start.");
                        }
                    }, null, null, separate, keepOthers);
                AlertDialog prompt = dialog;
                Handler timer = new Handler(Looper.getMainLooper());
                Runnable closeExpired = () -> {
                    if (dialog == prompt && linked != grant) {
                        grant.clear();
                        prompt.dismiss();
                        notice("Inbox access ends too soon for a background check. Renew access first.");
                    }
                };
                timer.postDelayed(closeExpired, Math.max(0, grant.remaining() - FIRST_DELAY));
                prompt.setOnDismissListener(d -> {
                    timer.removeCallbacks(closeExpired);
                    if (dialog == d) dialog = null;
                    if (linked != grant) grant.clear();
                });
            } catch (RuntimeException unavailable) {
                notice("Linked checks are unavailable.");
            }
        }

        void open(BooleanSupplier currentPage) {
            if (!currentPage.getAsBoolean() || dialog != null || review != null || Build.VERSION.SDK_INT < 28) return;
            try {
                JobInfo job = activity.getSystemService(JobScheduler.class).getPendingJob(ID);
                if (job != null) {
                    Bundle consent = job.getTransientExtras();
                    if (enabled(activity) && current(consent.getLong("start"), SystemClock.elapsedRealtime(),
                            consent.getLong("network"), wifi(activity))) {
                        boolean saveSealed = consent.getBoolean(SAVE_SEALED, false);
                        String mode = saveSealed
                            ? "Sealed copies are on. Turning off stops checks. Already saved mail may still open at the next unlock."
                            : "Notifications only. To change this, turn off checks and start again.";
                        String last = null;
                        try {
                            last = activity.getSharedPreferences(CHANNEL, MODE_PRIVATE).getString(LAST_CHECK, null);
                        } catch (RuntimeException unavailable) { /* Keep Turn off available. */ }
                        show(mode + "\n\n" + summary(last, saveSealed) +
                            "\n\nChecks are scheduled on this Wi-Fi for up to eight hours. Android can delay or skip checks.",
                            "Turn off", () -> { disable(activity); notice("Mailbox checks are off."); });
                        return;
                    }
                    disable(activity);
                } else {
                    remember(activity, null);
                }
                if (!alertsEnabled(currentPage, "Return here afterward to choose whether to start checks.")) return;
                long network = wifi(activity);
                if (network == 0) {
                    show("Connect to a trusted, unmetered Wi-Fi network without a VPN first.", null, null);
                    return;
                }
                MailboxProcess request = new MailboxProcess();
                review = request;
                new Thread(() -> {
                    String target = request.target(activity);
                    activity.runOnUiThread(() -> {
                        if (review != request) return;
                        review = null;
                        if (!currentPage.getAsBoolean()) return;
                        if (!MailboxProcess.validTarget(target)) {
                            show("Use Router only and save exactly one private router by IP. It needs to allow mailbox checks. Restricted and managed groups are unavailable for this trial.", null, null);
                            return;
                        }
                        show("Check your saved router about every 30 minutes while you’re away, for up to eight hours on this Wi-Fi? "
                            + "Use only a trusted network. The router sees your IP address, device key and timing. Alerts may be delayed or missed.\n\n"
                            + "Choose “Enable checks” for notifications only. Saving sealed copies is off by default.",
                            "Enable checks", () -> enable(currentPage, target, network, false), "Review copies", () -> {
                                if (!currentPage.getAsBoolean()) return;
                                show("Also save up to 120 KiB of sealed mail on this phone during checks? "
                                    + "Wobbegong cannot read or acknowledge messages while locked. Copies expire after eight hours. "
                                    + "At the next unlock, Wobbegong discards expired copies and processes the rest.\n\n"
                                    + "This mode is unavailable unless your router supports and enables --allow-mailbox-copies. "
                                    + "Turning off stops checks but leaves saved copies for the next unlock.",
                                    "Save sealed mail", () -> enable(currentPage, target, network, true));
                            });
                    });
                }, "wbg-mailbox-review").start();
            } catch (RuntimeException unavailable) {
                dismiss();
                notice("Mailbox notifications are unavailable.");
            }
        }
    }
}
