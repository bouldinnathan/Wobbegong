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
import android.widget.Toast;
import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.function.BooleanSupplier;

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

    // No secret in JobScheduler, preferences, saved state or the WebView.
    // Process death loses permission. Reopening the UI ends this schedule.
    static final class LinkedGrant {
        private static final int SIZE = 48;
        final byte[] ticket;
        final long started, duration, expires;
        private volatile boolean stopped;
        private volatile long nextAt = Long.MAX_VALUE;

        LinkedGrant(byte[] input, long elapsed, long now) {
            if (input.length < SIZE || input.length > 4 * SIZE || input.length % SIZE != 0 || elapsed <= 0)
                throw new IllegalArgumentException();
            ByteBuffer bytes = ByteBuffer.wrap(input);
            long issued = bytes.getLong(0);
            if (issued <= 0 || issued > now || now - issued > 60000) throw new IllegalArgumentException();
            long end = Long.MAX_VALUE;
            for (int i = 0; i < input.length; i += SIZE) {
                long until = bytes.getLong(i + 8);
                if (bytes.getLong(i) != issued || until <= now || until - issued > LIFETIME)
                    throw new IllegalArgumentException();
                end = Math.min(end, until);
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
            duration = expires - now;
            started = elapsed;
            ticket = input.clone();
            // Even an in-flight worker must obey the shortest permission.
            ByteBuffer limited = ByteBuffer.wrap(ticket);
            for (int i = 0; i < ticket.length; i += SIZE) limited.putLong(i + 8, expires);
        }

        int count() { return ticket.length / SIZE; }

        MailboxProcess worker(int index) {
            if (stopped || index < 0 || index >= count()) throw new IllegalStateException();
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

        // Start the grace period at the user's tap, not when the prompt opened.
        boolean authorize(long elapsed, long now) {
            if (nextAt != Long.MAX_VALUE || remaining(elapsed, now) <= FIRST_DELAY) return false;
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
            if (delayBeforeCheck(started, elapsed, now) != 0 || remaining(elapsed, now) <= PERIOD)
                return false;
            nextAt = elapsed + PERIOD;
            return true;
        }

        long delayBeforeCheck(long start, long elapsed, long now) {
            if (nextAt == Long.MAX_VALUE || !current(start, elapsed, now)) return -1;
            return Math.max(0, nextAt - elapsed);
        }

        boolean mayCheck(long start, long elapsed, long now, BooleanSupplier batteryNotLow) {
            return delayBeforeCheck(start, elapsed, now) == 0 && batteryNotLow.getAsBoolean();
        }

        void clear() {
            stopped = true;
            Arrays.fill(ticket, (byte)0);
        }
    }

    private static void forgetLinked() {
        LinkedGrant grant = linked;
        linked = null;
        if (grant != null) grant.clear();
    }
    private final Handler main = new Handler(Looper.getMainLooper());
    private MailboxProcess process;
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

    // Main thread only. A lost response is not an empty inbox. Keep any
    // positive result, but never schedule another pass after a partial one.
    static final class LinkedPass {
        private String activity;
        private boolean incomplete;

        boolean accept(String result) {
            if (hasActivity(result)) activity = result;
            else if (!"empty".equals(result)) {
                incomplete = true;
                return MailboxProcess.LINKED_RESPONSE_LOST.equals(result);
            }
            return true;
        }

        String outcome() {
            return activity != null || incomplete ? activity : "empty";
        }

        boolean canRepeat() { return !incomplete; }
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
        // Only the first explicit request gets expedited priority. Android
        // forbids battery and timing constraints on that job, so enforce
        // both locally even if the system later downgrades the request.
        if (delay == FIRST_DELAY && Build.VERSION.SDK_INT >= 31) {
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

    private boolean batteryNotLow() {
        Intent state = registerReceiver(null, new IntentFilter(Intent.ACTION_BATTERY_CHANGED));
        return state != null && !state.getBooleanExtra(BatteryManager.EXTRA_BATTERY_LOW, true);
    }

    // Android can relax job constraints. Recheck actual conditions independently.
    private Network approvedNetwork(JobParameters params) {
        if (Build.VERSION.SDK_INT < 28 || foreground || !enabled(this)) return null;
        Bundle consent = params.getTransientExtras();
        long network = consent.getLong("network");
        Network selected = params.getNetwork();
        LinkedGrant grant = linked;
        boolean authorized = consent.getBoolean(LINKED)
            ? grant != null && grant.matches(consent)
                && grant.mayCheck(consent.getLong("start"), SystemClock.elapsedRealtime(),
                    System.currentTimeMillis(), this::batteryNotLow)
            : MailboxProcess.validTarget(consent.getString("target"));
        return selected != null && selected.getNetworkHandle() == network
            && authorized
            && current(consent.getLong("start"), SystemClock.elapsedRealtime(), network, wifi(this))
            ? selected : null;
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
                forgetLinked();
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
                forgetLinked();
                return false;
            }
        }
        return beginCheck(params);
    }

    private boolean beginCheck(JobParameters params) {
        boolean linkedJob = params.getTransientExtras().getBoolean(LINKED);
        try {
            if (foreground || approvedNetwork(params) == null) {
                if (linkedJob) forgetLinked();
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
            startCheck(params, 0, linkedJob ? new LinkedPass() : null);
            return true;
        } catch (RuntimeException unavailable) {
            stop();
            if (linkedJob) forgetLinked();
            return false;
        }
    }

    // Start just one worker at a time. The Activity and network callbacks
    // can cancel it on the main thread before any further ticket is copied.
    private void startCheck(JobParameters params, int index, LinkedPass pass) {
        Bundle consent = params.getTransientExtras();
        String target = consent.getString("target");
        LinkedGrant grant = consent.getBoolean(LINKED) ? linked : null;
        if (consent.getBoolean(LINKED) && grant == null) throw new IllegalStateException();
        MailboxProcess request = grant == null
            ? new MailboxProcess(consent.getBoolean(SAVE_SEALED, false)) : grant.worker(index);
        process = request;
        new Thread(() -> {
            String result = null;
            try {
                result = request.check(this, target, () -> {
                    Network selected = approvedNetwork(params);
                    if (selected == null) throw new java.io.IOException();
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
                if (pass.accept(outcome) && index + 1 < grant.count()) {
                    try {
                        if (linked == grant && approvedNetwork(params) != null) {
                            startCheck(params, index + 1, pass);
                            return;
                        }
                    } catch (RuntimeException unavailable) { /* End this schedule. */ }
                    finish(null);
                    return;
                }
                finish(pass.outcome(), pass.canRepeat());
            });
        }, "wbg-mailbox-check").start();
    }

    private void finish(String outcome) {
        finish(outcome, outcome != null);
    }

    private void finish(String outcome, boolean repeat) {
        JobParameters params = active;
        if (params == null) return;
        stop();
        boolean completed = false;
        try {
            if (approvedNetwork(params) == null) return;
            // A failed worker says nothing about the router's queue. Cancellation
            // on foreground entry or a network change fails the check above.
            if (!params.getTransientExtras().getBoolean(LINKED))
                remember(this, outcome == null ? "unavailable" : outcome);
            if (outcome == null) return;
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
                    left = Math.min(left, linked.remaining());
                if (left <= 0) return;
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
                    if (foreground || !completed || !repeat
                            || !grant.scheduleNext(SystemClock.elapsedRealtime(), System.currentTimeMillis())
                            || !enqueueLinked(this, grant, consent.getLong("network"), PERIOD))
                        forgetLinked();
                } catch (RuntimeException unavailable) { forgetLinked(); }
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
        if (process != null) process.cancel();
        process = null;
        if (networkWatch != null) {
            try {
                getSystemService(ConnectivityManager.class).unregisterNetworkCallback(networkWatch);
            } catch (RuntimeException ignored) { /* Registration failed or already gone. */ }
            networkWatch = null;
        }
    }

    @Override public boolean onStopJob(JobParameters params) {
        if (active == null || active.getJobId() != params.getJobId()) return false;
        Bundle consent = params.getTransientExtras();
        if (consent.getBoolean(LINKED) != active.getTransientExtras().getBoolean(LINKED)) return false;
        if (consent.getBoolean(LINKED)) {
            LinkedGrant grant = linked;
            if (grant == null || !grant.matches(consent)) return false;
            forgetLinked();
        }
        stop();
        return false;
    }

    @Override public void onDestroy() {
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
            show(message, action, choice, null);
        }

        private DialogInterface.OnClickListener guarded(Runnable choice) {
            return (d, which) -> {
                if (dialog != d || !foreground) return;
                try { choice.run(); }
                catch (RuntimeException unavailable) { notice("Could not change mailbox notifications."); }
            };
        }

        private void show(String message, String action, Runnable choice, Runnable reviewCopies) {
            AlertDialog.Builder builder = new AlertDialog.Builder(activity)
                .setTitle("Mailbox notifications").setMessage(message)
                .setNegativeButton(choice == null ? "Close" : "Cancel", null);
            if (choice != null) builder.setPositiveButton(action, guarded(choice));
            if (reviewCopies != null) builder.setNeutralButton("Review copies", guarded(reviewCopies));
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

        void reviewLinked(byte[] ticket) {
            if (dialog != null || review != null || !foreground || Build.VERSION.SDK_INT < 28) return;
            try {
                if (Build.VERSION.SDK_INT >= 33 && activity.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS)
                        != PackageManager.PERMISSION_GRANTED) {
                    show("Allow notifications, then reopen the link and request another check. Permission alone starts no checks.",
                        "Request permission", () -> activity.requestPermissions(
                            new String[]{Manifest.permission.POST_NOTIFICATIONS}, ID));
                    return;
                }
                NotificationManager manager = activity.getSystemService(NotificationManager.class);
                manager.createNotificationChannel(new NotificationChannel(CHANNEL, "Mailbox activity",
                    NotificationManager.IMPORTANCE_LOW));
                long network = wifi(activity);
                if (!enabled(activity) || network == 0) {
                    notice("Allow notifications and connect to unmetered Wi-Fi without a VPN first.");
                    return;
                }
                if (activity.getSystemService(JobScheduler.class).getPendingJob(ID) != null) {
                    notice("Turn off existing mailbox checks first.");
                    return;
                }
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
                show("Close the app and save sealed copies for " + selection + " on this Wi-Fi? The pinned test router sees "
                    + "inbox keys and check times. Checks stop when you return, the app process ends, any inbox expires "
                    + "or eight hours pass. Unlock the link to read messages. " + timing,
                    "Close and check", () -> {
                        linked = grant;
                        try {
                            if (!grant.authorize(SystemClock.elapsedRealtime(), System.currentTimeMillis())
                                    || !enqueueLinked(activity, grant, network, FIRST_DELAY)) {
                                forgetLinked();
                                notice("Checks could not start. Check the inbox expiry and Wi-Fi.");
                                return;
                            }
                            Context app = activity.getApplicationContext();
                            new Handler(Looper.getMainLooper()).postDelayed(() -> {
                                if (linked == grant) disable(app);
                            }, grant.remaining());
                            activity.finish();
                        } catch (RuntimeException unavailable) {
                            forgetLinked();
                            notice("Linked checks could not start.");
                        }
                    });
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
                if (Build.VERSION.SDK_INT >= 33 && activity.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS)
                        != PackageManager.PERMISSION_GRANTED) {
                    show("Android notification permission is needed. The permission prompt may lock your vault. Return here afterward to choose whether to start checks.",
                        "Request permission", () -> activity.requestPermissions(
                            new String[]{Manifest.permission.POST_NOTIFICATIONS}, ID));
                    return;
                }
                NotificationManager manager = activity.getSystemService(NotificationManager.class);
                manager.createNotificationChannel(new NotificationChannel(CHANNEL, "Mailbox activity",
                    NotificationManager.IMPORTANCE_LOW));
                if (!enabled(activity)) {
                    show("Allow mailbox notifications in Android settings first.", null, null);
                    return;
                }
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
                            "Enable checks", () -> enable(currentPage, target, network, false), () -> {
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
