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
import android.content.pm.PackageManager;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.view.WindowManager;
import android.widget.Toast;
import java.util.function.BooleanSupplier;

/** Time-limited checks with separate consent for sealed copies. Only the unlocked client opens mail. */
public final class MailboxCheckService extends JobService {
    private static final String CHANNEL = "mailbox-activity";
    private static final String SAVE_SEALED = "save_sealed";
    private static final String LAST_CHECK = "last_check";
    private static final int ID = 19411;
    private static final long PERIOD = 30 * 60_000L;
    static final long LIFETIME = 8 * 60 * 60_000L;

    // This service and the Activity share the app's default process. Main thread only.
    private static volatile boolean foreground;
    private static MailboxCheckService running;
    private final Handler main = new Handler(Looper.getMainLooper());
    private MailboxProcess process;
    private JobParameters active;
    private ConnectivityManager.NetworkCallback networkWatch;

    static void foreground(Context context, boolean visible) {
        foreground = visible;
        if (!visible) return;
        if (running != null) running.finish(null);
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

    private static void disable(Context context) {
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

    // Android can relax job constraints. Recheck actual conditions independently.
    private Network approvedNetwork(JobParameters params) {
        if (Build.VERSION.SDK_INT < 28 || foreground || !enabled(this)) return null;
        Bundle consent = params.getTransientExtras();
        long network = consent.getLong("network");
        Network selected = params.getNetwork();
        return selected != null && selected.getNetworkHandle() == network
            && MailboxProcess.validTarget(consent.getString("target"))
            && current(consent.getLong("start"), SystemClock.elapsedRealtime(), network, wifi(this))
            ? selected : null;
    }

    @Override
    public boolean onStartJob(JobParameters params) {
        if (params.getJobId() != ID || running != null) return false;
        try {
            if (foreground) return false;
            if (approvedNetwork(params) == null) {
                disable(this);
                return false;
            }
            String target = params.getTransientExtras().getString("target");
            // Older jobs and notification-only approvals have no copy authority.
            MailboxProcess request = new MailboxProcess(params.getTransientExtras().getBoolean(SAVE_SEALED, false));
            active = params;
            process = request;
            running = this;
            networkWatch = new ConnectivityManager.NetworkCallback() {
                private void recheck() {
                    if (process != request) return;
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
            new Thread(() -> {
                String result = null;
                try {
                    // Only this job's approved Wi-Fi can carry the exchange. A
                    // change of default route must never move it to cellular.
                    result = request.check(this, target, () -> {
                        Network selected = approvedNetwork(params);
                        if (selected == null) throw new java.io.IOException();
                        return selected.getSocketFactory().createSocket();
                    });
                } catch (RuntimeException unavailable) { /* Unknown, never empty. */ }
                final String outcome = result;
                main.post(() -> { if (process == request) finish(outcome); });
            }, "wbg-mailbox-check").start();
            return true;
        } catch (RuntimeException unavailable) {
            stop();
            return false;
        }
    }

    private void finish(String outcome) {
        JobParameters params = active;
        if (params == null) return;
        stop();
        try {
            if (approvedNetwork(params) == null) return;
            // A failed worker says nothing about the router's queue. Cancellation
            // on foreground entry or a network change fails the check above.
            remember(this, outcome == null ? "unavailable" : outcome);
            if (outcome == null) return;
            NotificationManager manager = getSystemService(NotificationManager.class);
            if ("empty".equals(outcome)) {
                manager.cancel(ID);
            } else if (hasActivity(outcome)) {
                PendingIntent open = PendingIntent.getActivity(this, ID, new Intent(this, MainActivity.class),
                    PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
                long left = LIFETIME - (SystemClock.elapsedRealtime()
                    - params.getTransientExtras().getLong("start"));
                if (left <= 0) return;
                manager.notify(ID, new Notification.Builder(this, CHANNEL)
                    .setSmallIcon(android.R.drawable.stat_notify_chat)
                    .setContentTitle("Wobbegong")
                    .setContentText("Activity may be waiting. Open Wobbegong to check.")
                    .setVisibility(Notification.VISIBILITY_SECRET)
                    .setTimeoutAfter(left)
                    .setContentIntent(open).setAutoCancel(true).setOnlyAlertOnce(true).build());
            }
        } catch (RuntimeException unavailable) { /* Permission or network changed. */ }
        finally { jobFinished(params, false); }
    }

    private void stop() {
        if (running == this) running = null;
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
        if (active == params || (active != null && active.getJobId() == params.getJobId())) stop();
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
