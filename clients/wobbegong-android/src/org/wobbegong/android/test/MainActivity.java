package org.wobbegong.android.test;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.Intent;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.Uri;
import android.os.BatteryManager;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.HandlerThread;
import android.os.Looper;
import android.os.PowerManager;
import android.os.SystemClock;
import android.view.Gravity;
import android.view.View;
import android.view.WindowManager;
import android.webkit.RenderProcessGoneDetail;
import android.webkit.ValueCallback;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceError;
import android.webkit.WebResourceRequest;
import android.webkit.WebResourceResponse;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;
import android.window.OnBackInvokedCallback;
import android.window.OnBackInvokedDispatcher;
import java.io.DataInputStream;
import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.json.JSONArray;
import org.json.JSONObject;

public final class MainActivity extends Activity {
    private static final String LOOPBACK = "127.0.0.1";
    private final ExecutorService nativeWorker = Executors.newSingleThreadExecutor();
    private final Handler mainHandler = new Handler(Looper.getMainLooper());
    private final DocumentPicker documentPicker = new DocumentPicker(this, this::stopClient);
    private final DocumentExport documentExport = new DocumentExport(this, this::stopClient);
    private final WifiRouterScan wifiScan = new WifiRouterScan(this);
    private final MailboxCheckService.Settings mailboxSettings = new MailboxCheckService.Settings(this);
    private static final Pattern WIFI_SCAN = Pattern.compile("/android/nearby-routers/([0-9a-f]{32})");
    private final ClientForeground foreground = new ClientForeground(
        Build.VERSION.SDK_INT, this::enterForeground, this::leaveForeground);
    private boolean updatesAvailable;
    private AppUpdates.ForegroundChecks updateChecks;
    private boolean showLinkForm;
    private Session active;
    private WebView webView;
    private AlertDialog restartPrompt;
    private LinkScanner scanner;
    private AlertDialog transferPrompt;
    private ShareTextActivity.Draft sharedText;
    private LinearLayout shareBar;
    private final Runnable expireSharedText = this::discardSharedText;
    private final Runnable expireTransferStatus = this::renderTransferStatus;
    private Runnable startupTimeout;
    private Runnable unregisterSystemBack;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        if (savedInstanceState == null) receiveLaunch(getIntent());
        updatesAvailable = AppUpdates.available(this);
        if (updatesAvailable) {
            AppUpdates.registerShortcut(this);
            updateChecks = new AppUpdates.ForegroundChecks(this, mainHandler);
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            unregisterSystemBack = registerSystemBack();
        }
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        receiveLaunch(intent);
    }

    private void receiveLaunch(Intent intent) {
        // MainActivity is exported. The action can only select a blank
        // form on a fresh page. Never take credentials or a target from it.
        if (intent != null && MailboxCheckService.OPEN_LINK.equals(intent.getAction())) {
            showLinkForm = !clientBusy() && sharedText == null;
            return;
        }
        showLinkForm = false;
        receiveShare(intent);
    }

    private void receiveShare(Intent intent) {
        ShareTextActivity.Draft next = ShareTextActivity.take(intent);
        if (next == null) return;
        long remaining = next.expiresAt - SystemClock.elapsedRealtime();
        if (remaining <= 0 || sharedText != null || clientBusy()) {
            next.clear();
            return;
        }
        sharedText = next;
        mainHandler.postDelayed(expireSharedText, remaining);
    }

    private void discardSharedText() {
        mainHandler.removeCallbacks(expireSharedText);
        if (sharedText != null) sharedText.clear();
        sharedText = null;
        if (shareBar != null) {
            shareBar.setVisibility(View.GONE);
            shareBar.removeAllViews();
            shareBar = null;
        }
    }

    // Multiple activities can stay resumed in split-screen on Android 10+.
    // A dialog changing window focus within this activity is not a handoff.
    static final class ClientForeground {
        private final boolean requiresTop;
        private final Runnable enter;
        private final Runnable leave;
        private boolean resumed;
        private boolean active;

        ClientForeground(int api, Runnable enter, Runnable leave) {
            requiresTop = api >= Build.VERSION_CODES.Q;
            this.enter = enter;
            this.leave = leave;
        }

        boolean active() {
            return active;
        }

        void resume() {
            resumed = true;
            if (!requiresTop) setActive(true);
        }

        void topChanged(boolean top) {
            if (requiresTop) setActive(resumed && top);
        }

        void pause() {
            resumed = false;
            setActive(false);
        }

        private void setActive(boolean next) {
            // A pause after losing top status must not discard a newly returned file.
            if (active == next) return;
            active = next;
            if (active) enter.run();
            else leave.run();
        }
    }

    @Override
    protected void onResume() {
        super.onResume();
        MailboxCheckService.foreground(this, true);
        foreground.resume();
    }

    @Override
    @android.annotation.TargetApi(29)
    public void onTopResumedActivityChanged(boolean top) {
        super.onTopResumedActivityChanged(top);
        foreground.topChanged(top);
    }

    private boolean clientBusy() {
        return active != null || documentPicker.isOpen() || documentExport.isOpen();
    }

    private void enterForeground() {
        startClient();
        if (updateChecks != null) updateChecks.run();
    }

    private void startClient() {
        if (!foreground.active() || isFinishing() || isDestroyed() || clientBusy()) return;
        showMessage("Starting Wobbegong…");
        Session session = new Session();
        active = session;
        nativeWorker.execute(session::run);
        watchStartup(session, 15_000, "Wobbegong took too long to start.");
    }

    private void watchStartup(Session session, long timeoutMs, String message) {
        cancelStartupTimeout();
        startupTimeout = () -> failClient(session, message);
        mainHandler.postDelayed(startupTimeout, timeoutMs);
    }

    private void failClient(Session session, String message) {
        if (active != session || session.stopped) return;
        stopClient();
        showStartupFailure(message);
    }

    @Override
    protected void onPause() {
        foreground.pause();
        MailboxCheckService.foreground(this, false);
        super.onPause();
    }

    private void leaveForeground() {
        if (updateChecks != null) updateChecks.stop();
        showLinkForm = false;
        documentPicker.onPause();
        documentExport.onPause();
        stopClient();
    }

    private void stopClient() {
        if (scanner != null) {
            scanner.close();
            scanner = null;
        }
        discardSharedText();
        mailboxSettings.dismiss();
        dismissTransferStatus();
        if (restartPrompt != null) {
            restartPrompt.dismiss();
            restartPrompt = null;
        }
        documentExport.cancelWrite();
        cancelStartupTimeout();
        Session previous = active;
        active = null;
        wifiScan.cancel();
        if (previous != null) {
            previous.stop();
        }
        if (webView != null) {
            WebView previousView = webView;
            webView = null;
            showMessage("Wobbegong is locked.");
            try {
                previousView.destroy();
            } catch (RuntimeException | LinkageError unavailable) {
                // A failed WebView provider may also reject cleanup. The engine is stopping.
            }
        }
    }

    @Override
    @SuppressWarnings("deprecation")
    protected void onActivityResult(int requestCode, int resultCode, Intent result) {
        super.onActivityResult(requestCode, resultCode, result);
        if (requestCode == DocumentPicker.REQUEST_CODE) {
            documentPicker.onResult(resultCode, result);
        } else if (requestCode == DocumentExport.REQUEST_CODE) {
            documentExport.onResult(resultCode, result);
        } else {
            return;
        }
        startClient();
    }

    @Override
    protected void onDestroy() {
        if (updateChecks != null) updateChecks.stop();
        discardSharedText();
        dismissTransferStatus();
        if (unregisterSystemBack != null) {
            unregisterSystemBack.run();
        }
        documentPicker.onDestroy();
        documentExport.onDestroy();
        wifiScan.onDestroy();
        nativeWorker.shutdown();
        super.onDestroy();
    }

    @android.annotation.TargetApi(33)
    private Runnable registerSystemBack() {
        OnBackInvokedDispatcher dispatcher = getOnBackInvokedDispatcher();
        OnBackInvokedCallback callback = () -> navigateBack(() -> {
            if (!moveTaskToBack(true)) {
                finish();
            }
        });
        dispatcher.registerOnBackInvokedCallback(OnBackInvokedDispatcher.PRIORITY_DEFAULT, callback);
        return () -> dispatcher.unregisterOnBackInvokedCallback(callback);
    }

    @Override
    @SuppressWarnings("deprecation")
    public void onBackPressed() {
        navigateBack(super::onBackPressed);
    }

    private void navigateBack(Runnable defaultAction) {
        Session session = active;
        WebView view = webView;
        String url = view == null ? null : view.getUrl();
        if (!foreground.active() || session == null || session.stopped || url == null
                || !isEngineOrigin(Uri.parse(url), session.uiPort)) {
            defaultAction.run();
            return;
        }
        view.evaluateJavascript(
            "!document.dispatchEvent(new Event('wbg-android-back', {cancelable: true}))", handled -> {
                if (foreground.active() && webView == view && active == session && !session.stopped
                        && !"true".equals(handled)) {
                    defaultAction.run();
                }
            });
    }

    private void cancelStartupTimeout() {
        if (startupTimeout != null) {
            mainHandler.removeCallbacks(startupTimeout);
            startupTimeout = null;
        }
    }

    private void showMessage(String message) {
        TextView label = new TextView(this);
        label.setGravity(Gravity.CENTER);
        label.setPadding(24, 24, 24, 24);
        label.setText(message);
        setContentView(label);
    }

    private void openUpdates() {
        if (!foreground.active() || !updatesAvailable || isFinishing() || isDestroyed()) return;
        try {
            // Handing off to the updater ends the session even in split-screen.
            startActivity(new Intent(this, AppUpdates.class));
        } catch (RuntimeException unavailable) {
            Toast.makeText(this, "The update screen is unavailable.", Toast.LENGTH_LONG).show();
        }
    }

    // Each native failure screen can request at most one new session.
    static final class StartupRetry {
        private boolean used;

        boolean take(boolean foreground, boolean closing, boolean visible, boolean busy) {
            if (used || !foreground || closing || !visible || busy) return false;
            used = true;
            return true;
        }
    }

    private void showStartupFailure(String message) {
        ScrollView screen = new ScrollView(this);
        screen.setFillViewport(true);
        LinearLayout pane = new LinearLayout(this);
        pane.setOrientation(LinearLayout.VERTICAL);
        pane.setGravity(Gravity.CENTER);
        TextView label = new TextView(this);
        label.setGravity(Gravity.CENTER);
        label.setPadding(24, 24, 24, 24);
        label.setText(message + "\n\nTry again to restart Wobbegong. Unlock your vault when asked. "
            + "Keep the app installed and do not clear its data.");
        pane.addView(label);
        StartupRetry request = new StartupRetry();
        Button retry = new Button(this);
        retry.setText("Try again");
        retry.setOnClickListener(button -> {
            if (!request.take(foreground.active(), isFinishing() || isDestroyed(),
                    button.isAttachedToWindow() && button.isShown(), clientBusy())) return;
            button.setEnabled(false);
            startClient();
        });
        pane.addView(retry);
        if (updatesAvailable) {
            Button updates = new Button(this);
            updates.setText("Version & updates");
            updates.setOnClickListener(button -> {
                if (button.isShown() && active == null) openUpdates();
            });
            pane.addView(updates);
        }
        screen.addView(pane);
        setContentView(screen);
    }

    private static boolean isEngineOrigin(Uri uri, int port) {
        return "http".equals(uri.getScheme()) && LOOPBACK.equals(uri.getHost())
            && uri.getPort() == port && uri.getUserInfo() == null;
    }

    private boolean currentPage(WebView view, Session session) {
        return foreground.active() && active == session && !session.stopped && webView == view
            && view.getUrl() != null && isEngineOrigin(Uri.parse(view.getUrl()), session.uiPort);
    }

    private View withShareBar(WebView view, Session session, String url) {
        ShareTextActivity.Draft draft = sharedText;
        if (draft == null) return view;
        LinearLayout page = new LinearLayout(this);
        page.setOrientation(LinearLayout.VERTICAL);
        shareBar = new LinearLayout(this);
        shareBar.setOrientation(LinearLayout.VERTICAL);
        TextView help = new TextView(this);
        help.setText("Shared text · Open an empty DM draft or linked inbox reply. Review before sending.");
        help.setPadding(16, 8, 16, 0);
        shareBar.addView(help);
        LinearLayout actions = new LinearLayout(this);
        Button add = new Button(this);
        add.setText("Add to draft");
        add.setFilterTouchesWhenObscured(true);
        Button discard = new Button(this);
        discard.setText("Discard");
        discard.setOnClickListener(button -> discardSharedText());
        add.setOnClickListener(button -> {
            if (sharedText != draft || startupTimeout != null || !currentPage(view, session)
                    || !url.equals(view.getUrl())) return;
            String request = draft.begin(SystemClock.elapsedRealtime());
            if (request == null) return;
            add.setEnabled(false);
            // Only the private composer can check the actual recipient, lock,
            // attachments and unfinished sends. Offer no text until it agrees.
            String check = "!document.dispatchEvent(new CustomEvent('wbg-android-share-check',"
                + "{cancelable:true,detail:{request:'" + request + "'}}))";
            shareStep(view, url, check, allowed -> {
                if (sharedText != draft) return;
                if (!currentPage(view, session) || !url.equals(view.getUrl())) {
                    discardSharedText();
                    return;
                }
                String text = draft.afterCheck(request, "true".equals(allowed), SystemClock.elapsedRealtime());
                if (text == null) {
                    shareDeclined(draft, request, add);
                    return;
                }
                // Encode as data only. The app rechecks the exact draft and session
                // at insertion. Never simulate typing, submit or read the clipboard.
                String encoded = Base64.getEncoder().encodeToString(text.getBytes(StandardCharsets.UTF_8));
                String insert = "!document.dispatchEvent(new CustomEvent('wbg-android-share-text',"
                    + "{cancelable:true,detail:{request:'" + request + "',text:"
                    + "new TextDecoder('utf-8',{ignoreBOM:true}).decode(Uint8Array.from(atob('"
                    + encoded + "'),c=>c.charCodeAt(0)))}}))";
                discard.setEnabled(false);
                shareStep(view, url, insert, accepted -> {
                    if (sharedText != draft) return;
                    if ("false".equals(accepted) && currentPage(view, session) && url.equals(view.getUrl())) {
                        discard.setEnabled(true);
                        shareDeclined(draft, request, add);
                    } else {
                        // A missing acknowledgement cannot safely authorize a retry.
                        discardSharedText();
                    }
                });
            });
        });
        actions.addView(add, new LinearLayout.LayoutParams(0, -2, 1));
        actions.addView(discard, new LinearLayout.LayoutParams(0, -2, 1));
        shareBar.addView(actions);
        page.addView(shareBar);
        page.addView(view, new LinearLayout.LayoutParams(-1, 0, 1));
        return page;
    }

    private void shareStep(WebView view, String url, String expression, ValueCallback<String> reply) {
        try {
            // Check again inside the renderer in case navigation raced the tap.
            view.evaluateJavascript("location.href===" + JSONObject.quote(url)
                + "&&(" + expression + ")", reply);
        } catch (RuntimeException | LinkageError unavailable) {
            discardSharedText();
        }
    }

    private void shareDeclined(ShareTextActivity.Draft draft, String request, Button add) {
        if (SystemClock.elapsedRealtime() >= draft.expiresAt) {
            discardSharedText();
            return;
        }
        draft.declined(request);
        add.setEnabled(true);
        Toast.makeText(this, "Check the text length and open an empty DM or active linked reply.",
            Toast.LENGTH_SHORT).show();
    }

    static final class BrowserLink {
        static boolean allowed(boolean current, boolean mainFrame, boolean gesture, boolean redirect,
                               String method, String query, String url) {
            if (!current || !mainFrame || !gesture || redirect || !"GET".equals(method)
                    || query != null || url == null || url.length() > 2048) return false;
            try {
                java.net.URI destination = java.net.URI.create(url);
                String host = destination.getHost();
                return ("http".equals(destination.getScheme()) || "https".equals(destination.getScheme()))
                    && url.equals(destination.toASCIIString()) && destination.getRawUserInfo() == null
                    && destination.getPort() != 0 && destination.getPort() <= 65535
                    && host != null && host.matches("[a-z0-9.-]+\\.[a-z][a-z0-9-]*")
                    && !host.endsWith(".localhost") && !host.endsWith(".local")
                    && !host.endsWith(".internal") && !host.endsWith(".home.arpa");
            } catch (IllegalArgumentException invalid) {
                return false;
            }
        }
    }

    private void visitInBrowser(String url) {
        try {
            // Resolve a neutral URL locally, not the destination. A site-specific
            // app claiming the chosen link must not receive it instead.
            Intent visit = new Intent(Intent.ACTION_VIEW, Uri.parse("https://example.invalid/"))
                .addCategory(Intent.CATEGORY_BROWSABLE);
            android.content.pm.ResolveInfo handler = getPackageManager().resolveActivity(visit,
                android.content.pm.PackageManager.MATCH_DEFAULT_ONLY
                | android.content.pm.PackageManager.GET_RESOLVED_FILTER);
            if (handler != null && handler.filter != null && handler.filter.countDataAuthorities() == 0
                    && handler.activityInfo != null
                    && !"android".equals(handler.activityInfo.packageName)) {
                visit.setClassName(handler.activityInfo.packageName, handler.activityInfo.name);
                visit.setData(Uri.parse(url));
                startActivity(visit);
                return;
            }
        } catch (RuntimeException unavailable) {
            // Do not log an intent or URL.
        }
        Toast.makeText(this, "Choose a default browser or use Copy link.", Toast.LENGTH_LONG).show();
    }

    enum NativeRequest {
        PREPARE_CAMERA("/android/prepare-camera"),
        DEVICE_REQUEST("/android/scan-device-request"),
        DEVICE_ID("/android/scan-device-id"),
        UPDATE_REQUEST("/android/scan-update-request"),
        SHARE_REQUEST("/android/scan-share-request"),
        INBOX_REQUEST("/android/scan-inbox-request"),
        INBOX_APPROVAL("/android/scan-inbox-approval"),
        INBOX_CONFIRMATION("/android/scan-inbox-confirmation"),
        INBOX_STOP("/android/scan-inbox-stop"),
        CONTACT("/android/scan-contact"),
        OFFLINE_REQUEST("/android/scan-offline-request"),
        OFFLINE_APPROVAL("/android/scan-offline-approval"),
        OFFLINE_TEXT("/android/scan-offline-text"),
        APPROVAL("/android/scan-approval"),
        ACCOUNT("/android/scan-account"),
        REVOCATION("/android/scan-revocation"),
        COPY("/android/scan-copy"),
        ROUTER("/android/scan-router"),
        RESTART("/android/restart-network"),
        MAILBOX("/android/mailbox-notifications"),
        LINKED_ALERTS("/android/linked-alerts"),
        TRANSFERS("/android/transfer-status");

        final String path;

        NativeRequest(String path) {
            this.path = path;
        }

        boolean supportsSession(boolean linkedMail, int sdk) {
            return this != LINKED_ALERTS || (linkedMail && sdk >= 28);
        }

        boolean allowed(boolean current, boolean mainFrame, boolean gesture, boolean redirect,
                        String method, String requestedPath, String query, String fragment) {
            return current && mainFrame && gesture && !redirect && "GET".equals(method)
                && path.equals(requestedPath) && query == null && fragment == null;
        }
    }

    private static final int PREPARE_CAMERA_PERMISSION = 19416;

    private boolean cameraGranted() {
        return checkSelfPermission(android.Manifest.permission.CAMERA)
            == android.content.pm.PackageManager.PERMISSION_GRANTED;
    }

    private void prepareCamera(WebView view, Session session) {
        if (!currentPage(view, session) || isFinishing() || isDestroyed()
                || (scanner != null && scanner.active())) return;
        if (cameraGranted()) {
            Toast.makeText(this, "Camera permission is already on.", Toast.LENGTH_SHORT).show();
            return;
        }
        try {
            requestPermissions(new String[]{android.Manifest.permission.CAMERA}, PREPARE_CAMERA_PERMISSION);
        } catch (SecurityException denied) {
            cameraPermissionAdvice();
        }
    }

    private void cameraPermissionAdvice() {
        Toast.makeText(this, "To scan QR codes, allow Camera in this app’s Android permissions. You can also enter codes by hand.",
            Toast.LENGTH_LONG).show();
    }

    @Override
    public void onRequestPermissionsResult(int code, String[] permissions, int[] results) {
        super.onRequestPermissionsResult(code, permissions, results);
        // A permission prompt can replace the entire WebView. Never retain
        // a session or start a scanner from the permission result.
        if (code != PREPARE_CAMERA_PERMISSION || isFinishing() || isDestroyed()) return;
        if (cameraGranted()) {
            Toast.makeText(this, "Camera permission is on. Choose Scan when you’re ready.", Toast.LENGTH_SHORT).show();
        } else {
            cameraPermissionAdvice();
        }
    }

    private void scanLink(WebView view, Session session, NativeRequest action) {
        if (!currentPage(view, session) || isFinishing() || isDestroyed()
                || (scanner != null && scanner.active())) return;
        if (!cameraGranted()) {
            // Permission UI can lock the vault. Never resume a scan on a new page.
            Toast.makeText(this, "After granting camera access, return to the form and tap Scan again.",
                Toast.LENGTH_LONG).show();
            requestPermissions(new String[]{android.Manifest.permission.CAMERA}, 19415);
            return;
        }
        scanner = new LinkScanner(this, action, code -> {
            if (!currentPage(view, session)) return;
            view.evaluateJavascript("document.dispatchEvent(new CustomEvent('wbg-link-scan',"
                + "{detail:" + JSONObject.quote(code) + "}))", null);
        });
        scanner.show();
    }

    private void showTransferStatus(WebView view, Session session) {
        if (transferPrompt != null || restartPrompt != null || isFinishing() || isDestroyed()
                || !currentPage(view, session)) return;
        AlertDialog prompt = new AlertDialog.Builder(this)
            .setTitle("Optional transfers")
            .setMessage(TransferPolicy.UNKNOWN.message)
            .setPositiveButton("Close", null)
            .create();
        prompt.setOnDismissListener(dialog -> {
            if (transferPrompt == dialog) {
                transferPrompt = null;
                mainHandler.removeCallbacks(expireTransferStatus);
            }
        });
        prompt.getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        transferPrompt = prompt;
        renderTransferStatus();
        prompt.show();
    }

    private void dismissTransferStatus() {
        mainHandler.removeCallbacks(expireTransferStatus);
        if (transferPrompt != null) {
            transferPrompt.dismiss();
            transferPrompt = null;
        }
    }

    private void renderTransferStatus() {
        if (transferPrompt == null) return;
        mainHandler.removeCallbacks(expireTransferStatus);
        TransferSample sample = active == null ? null : active.transferSample;
        long now = SystemClock.elapsedRealtime();
        TransferPolicy reason = TransferSample.current(sample, now);
        transferPrompt.setMessage(reason.message + "\n\nThese checks apply to queued offline saves, "
            + "scheduled repairs and extra router copies. Keep Wobbegong open for transfers.");
        if (reason != TransferPolicy.UNKNOWN) {
            mainHandler.postDelayed(expireTransferStatus, sample.expiresAt - now);
        }
    }

    private void confirmNetworkRestart(WebView view, Session session) {
        if (!currentPage(view, session) || restartPrompt != null || transferPrompt != null) return;
        AlertDialog prompt = new AlertDialog.Builder(this)
            .setTitle("Apply saved network settings?")
            .setMessage("Restarting ends calls, clears unsent drafts and locks your vault. "
                + "Save anything you need first. Unlock again after the restart.")
            .setNegativeButton("Cancel", null)
            .setPositiveButton("Restart now", (dialog, which) -> {
                if (restartPrompt != dialog || !currentPage(view, session)) return;
                restartPrompt = null;
                stopClient();
                // The single native worker waits for the old engine to exit.
                startClient();
            })
            .create();
        prompt.setOnDismissListener(dialog -> {
            if (restartPrompt == dialog) restartPrompt = null;
        });
        prompt.getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        restartPrompt = prompt;
        prompt.show();
    }

    // Only accept a foreground top-level tap on the paired engine's own page.
    // A native prompt confirms the interface. Recheck eligibility after it closes
    // because the WebView can lock or discard the request while the prompt is up.
    private boolean interceptWifiScan(WebView view, Session session, WebResourceRequest nav) {
        Uri uri = nav.getUrl();
        String path = uri.getEncodedPath();
        if (path == null || !path.startsWith("/android/nearby-routers/")) return false;
        Matcher match = WIFI_SCAN.matcher(path);
        if (!nav.isForMainFrame() || !nav.hasGesture() || nav.isRedirect()
                || !"GET".equals(nav.getMethod()) || uri.getEncodedQuery() != null
                || uri.getEncodedFragment() != null || !match.matches()) return true;
        String request = JSONObject.quote(match.group(1));
        view.post(() -> {
            if (!currentPage(view, session)) return;
            wifiScan.start(send -> {
                if (!currentPage(view, session)) {
                    wifiScan.cancel();
                    return;
                }
                view.evaluateJavascript(
                    "!document.dispatchEvent(new CustomEvent('wbg-wifi-scan-check',"
                    + "{cancelable:true,detail:{request:" + request + "}}))", allowed -> {
                        if (!currentPage(view, session)) return;
                        if ("true".equals(allowed)) send.run();
                        else wifiScan.cancel();
                    });
            }, (status, addresses) -> {
                if (!currentPage(view, session)) return;
                view.evaluateJavascript(
                    "document.dispatchEvent(new CustomEvent('wbg-wifi-scan-result',"
                    + "{detail:{request:" + request + ",status:" + JSONObject.quote(status)
                    + ",addresses:" + new JSONArray(addresses) + "}}))", null);
            });
        });
        return true;
    }

    private void openClient(Session session, String url, String token) {
        if (!foreground.active() || active != session || session.stopped || isFinishing() || isDestroyed()) return;
        // The engine has supplied its loopback URL. A cold WebView may
        // still need to start its renderer and bind the sign-in controls.
        watchStartup(session, 45_000, "Wobbegong took too long to open its screen.");
        try {
            // Keep the reference for stopClient even if provider setup fails partway through.
            webView = new WebView(this);
            configureClient(webView, session, url, token);
        } catch (RuntimeException | LinkageError unavailable) {
            failClient(session, "Wobbegong could not open its screen. Check that Android WebView is enabled.");
        }
    }

    private void configureClient(WebView view, Session session, String url, String token) {
        final int port = Uri.parse(url).getPort();
        session.uiPort = port;
        WebSettings settings = view.getSettings();
        settings.setUserAgentString(settings.getUserAgentString() + " WobbegongAndroidTest WobbegongLinkScanner"
            + " WobbegongOwnerScanner WobbegongInboxScanner WobbegongContactScanner"
            + " WobbegongInboxApprovalScanner WobbegongInboxConfirmationScanner WobbegongInboxStopScanner"
            + " WobbegongOfflineScanner"
            + (session.linkedMail && Build.VERSION.SDK_INT >= 28 ? " WobbegongLinkedMail" : "")
            + (Build.VERSION.SDK_INT >= 28 ? " WobbegongMailboxTrial" : "")
            + (updatesAvailable ? " WobbegongTrialUpdates" : ""));
        settings.setJavaScriptEnabled(true);
        settings.setDomStorageEnabled(true);
        settings.setAllowFileAccess(false);
        settings.setAllowContentAccess(false);
        settings.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);
        settings.setCacheMode(WebSettings.LOAD_NO_CACHE);
        view.setSaveEnabled(false);
        view.setWebChromeClient(new WebChromeClient() {
            @Override
            public boolean onShowFileChooser(WebView caller, ValueCallback<Uri[]> callback,
                                             FileChooserParams params) {
                return documentPicker.choose(caller, callback, params, () -> currentPage(caller, session));
            }
        });
        view.setWebViewClient(new WebViewClient() {
            private void pageFailed() {
                // Leave the WebView callback before detaching and destroying it.
                mainHandler.post(() -> failClient(session,
                    "Wobbegong could not load its screen."));
            }

            @Override
            public void onReceivedError(WebView v, WebResourceRequest request, WebResourceError error) {
                if (request.isForMainFrame()) pageFailed();
            }

            @Override
            public void onReceivedHttpError(WebView v, WebResourceRequest request, WebResourceResponse response) {
                if (request.isForMainFrame()) pageFailed();
            }

            @Override
            public boolean onRenderProcessGone(WebView v, RenderProcessGoneDetail detail) {
                pageFailed();
                return true;
            }

            @Override
            public void onPageFinished(WebView v, String loaded) {
                if (startupTimeout == null || !url.equals(loaded) || !currentPage(v, session)) return;
                // A successful HTML response alone does not mean the vault controls work.
                v.evaluateJavascript("document.documentElement.dataset.wbgReady === 'true'", ready -> {
                    if (startupTimeout == null || !currentPage(v, session)) return;
                    if (!"true".equals(ready)) {
                        pageFailed();
                        return;
                    }
                    cancelStartupTimeout();
                    if (!cameraGranted() && getPackageManager().hasSystemFeature(
                            android.content.pm.PackageManager.FEATURE_CAMERA_ANY)) {
                        v.evaluateJavascript("document.dispatchEvent(new Event('wbg-android-camera-setup'))", null);
                    }
                    if (session.linkedMail) {
                        MailboxCheckService.Interruption reason =
                            MailboxCheckService.takeInterruption(SystemClock.elapsedRealtime());
                        if (reason != null) {
                            // Only a fixed enum name crosses into the local page.
                            v.evaluateJavascript("document.dispatchEvent(new CustomEvent(" +
                                "'wbg-android-inbox-interrupted',{detail:'" + reason.name() + "'}))", null);
                        }
                    }
                    if (showLinkForm) {
                        showLinkForm = false;
                        v.evaluateJavascript("document.dispatchEvent(new Event('wbg-android-open-link'))", null);
                    }
                });
            }

            @Override
            public boolean shouldOverrideUrlLoading(WebView v, WebResourceRequest request) {
                Uri uri = request.getUrl();
                if (!isEngineOrigin(uri, port)) return true;
                if ("/android/open-browser".equals(uri.getEncodedPath())) {
                    // The destination is a fragment so it never reaches the local gateway.
                    String url = uri.getFragment();
                    if (BrowserLink.allowed(currentPage(v, session), request.isForMainFrame(),
                            request.hasGesture(), request.isRedirect(), request.getMethod(),
                            uri.getEncodedQuery(), url)) {
                        v.post(() -> {
                            if (currentPage(v, session)) visitInBrowser(url);
                        });
                    }
                    return true;
                }
                for (NativeRequest action : NativeRequest.values()) {
                    if (!action.path.equals(uri.getEncodedPath())) continue;
                    if (action.supportsSession(session.linkedMail, Build.VERSION.SDK_INT) &&
                            action.allowed(currentPage(v, session), request.isForMainFrame(),
                            request.hasGesture(), request.isRedirect(), request.getMethod(),
                            uri.getEncodedPath(), uri.getEncodedQuery(), uri.getEncodedFragment())) {
                        if (action == NativeRequest.PREPARE_CAMERA) {
                            v.post(() -> prepareCamera(v, session));
                        } else if (action == NativeRequest.TRANSFERS) {
                            v.post(() -> showTransferStatus(v, session));
                        } else if (action == NativeRequest.MAILBOX) {
                            v.post(() -> mailboxSettings.open(() -> currentPage(v, session)));
                        } else if (action == NativeRequest.LINKED_ALERTS) {
                            v.post(() -> mailboxSettings.prepareLinkedAlerts(() -> currentPage(v, session)));
                        } else if (action == NativeRequest.RESTART) {
                            v.post(() -> confirmNetworkRestart(v, session));
                        } else if (action == NativeRequest.DEVICE_REQUEST || action == NativeRequest.DEVICE_ID
                                || action == NativeRequest.UPDATE_REQUEST || action == NativeRequest.SHARE_REQUEST
                                || action == NativeRequest.INBOX_REQUEST || action == NativeRequest.INBOX_APPROVAL
                                || action == NativeRequest.INBOX_CONFIRMATION || action == NativeRequest.INBOX_STOP
                                || action == NativeRequest.CONTACT
                                || action == NativeRequest.OFFLINE_REQUEST || action == NativeRequest.OFFLINE_APPROVAL
                                || action == NativeRequest.OFFLINE_TEXT
                                || action == NativeRequest.APPROVAL || action == NativeRequest.REVOCATION
                                || action == NativeRequest.COPY || action == NativeRequest.ACCOUNT
                                || action == NativeRequest.ROUTER) {
                            v.post(() -> scanLink(v, session, action));
                        }
                    }
                    return true;
                }
                if ("/android/version-updates".equals(uri.getEncodedPath())) {
                    if (!request.isRedirect() && AppUpdates.Policy.canOpen(updatesAvailable,
                            currentPage(v, session), request.isForMainFrame(), request.hasGesture(),
                            request.getMethod(), uri.getEncodedPath(), uri.getEncodedQuery(),
                            uri.getEncodedFragment())) {
                        v.post(() -> {
                            if (currentPage(v, session)) openUpdates();
                        });
                    }
                    return true;
                }
                return interceptWifiScan(v, session, request)
                    || documentExport.intercept(v, request, port, () -> currentPage(v, session));
            }

            @Override
            public WebResourceResponse shouldInterceptRequest(WebView v, WebResourceRequest request) {
                if (isEngineOrigin(request.getUrl(), port)) {
                    return null;
                }
                return new WebResourceResponse("text/plain", "UTF-8", 403, "Forbidden",
                    Collections.emptyMap(), new ByteArrayInputStream(new byte[0]));
            }
        });
        setContentView(withShareBar(view, session, url));
        view.loadUrl(url, Collections.singletonMap("X-Wbg-Ui-Bootstrap", token));
    }

    // The same decision supplies both the private explanation and the one-byte signal.
    enum TransferPolicy {
        READY("Phone conditions allow optional transfers. Other limits may still apply."),
        UNKNOWN("Current phone conditions are unknown. Wait for a fresh reading."),
        UNSUPPORTED("Optional transfers need Android 10 or later to check thermal conditions."),
        NO_NETWORK("No active network confirmed. Connect to unmetered Wi-Fi with internet access."),
        BLOCKED("Android is blocking network access. Check the app’s network permission."),
        UNVALIDATED("Android has not confirmed internet access. Check your Wi-Fi connection."),
        METERED("The connection is metered. Use an unmetered network."),
        ROAMING("Android cannot confirm a non-roaming connection. Use unmetered Wi-Fi."),
        CELLULAR("Mobile data is in use. Connect to unmetered Wi-Fi."),
        VPN("A VPN can hide mobile data use. Keep it on if needed. Optional transfers will wait."),
        CHARGING("Plug in the phone and keep it charging."),
        BATTERY("Keep charging until the battery reaches at least 60%."),
        SAVER("Battery Saver is on. Wait until it turns off."),
        HOT("Let the phone cool down before optional transfers resume.");

        final String message;

        TransferPolicy(String message) {
            this.message = message;
        }

        int signal() {
            return this == READY ? '1' : '0';
        }

        static TransferPolicy power(boolean charging, int percent, boolean saver, int thermal) {
            if (percent < 0 || percent > 100 || thermal < PowerManager.THERMAL_STATUS_NONE
                    || thermal > PowerManager.THERMAL_STATUS_SHUTDOWN) return UNKNOWN;
            if (thermal > PowerManager.THERMAL_STATUS_LIGHT) return HOT;
            if (!charging) return CHARGING;
            if (percent < 60) return BATTERY;
            return saver ? SAVER : READY;
        }

        static TransferPolicy network(boolean validated, boolean unmetered, boolean nonRoaming,
                                      boolean cellular, boolean vpn) {
            if (vpn) return VPN;
            if (cellular) return CELLULAR;
            if (!unmetered) return METERED;
            if (!nonRoaming) return ROAMING;
            return validated ? READY : UNVALIDATED;
        }
    }

    static final class TransferSample {
        private static final long VALID_MS = 15_000;
        final TransferPolicy reason;
        final long expiresAt;

        TransferSample(TransferPolicy reason, long now) {
            this.reason = reason;
            expiresAt = now + VALID_MS;
        }

        static TransferPolicy current(TransferSample sample, long now) {
            return sample != null && now >= sample.expiresAt - VALID_MS && now < sample.expiresAt
                ? sample.reason : TransferPolicy.UNKNOWN;
        }
    }

    private final class Session {
        private Process process;
        private Handler controls;
        private Runnable stopTimeout;
        private volatile boolean stopped;
        private boolean linkedMail;
        private int uiPort;
        private TransferSample transferSample;

        private void publishTransferSample(TransferSample sample) {
            mainHandler.post(() -> {
                if (active != this || stopped) return;
                transferSample = sample;
                renderTransferStatus();
            });
        }

        // Network callbacks, periodic sampling and writes share one background
        // looper. Only the allow/pause byte goes to the app-private process.
        private final class TransferMonitor extends ConnectivityManager.NetworkCallback
                implements Runnable {
            private final OutputStream pipe;
            private ConnectivityManager connectivity;
            private BatteryManager battery;
            private PowerManager power;
            private Network current;
            private Boolean blocked;
            private TransferPolicy networkState = TransferPolicy.UNKNOWN;

            TransferMonitor(OutputStream pipe) {
                this.pipe = pipe;
            }

            void start() {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    try {
                        battery = getSystemService(BatteryManager.class);
                        power = getSystemService(PowerManager.class);
                        connectivity = getSystemService(ConnectivityManager.class);
                        if (connectivity != null) {
                            connectivity.registerDefaultNetworkCallback(this, controls);
                        }
                    } catch (RuntimeException unavailable) {
                        connectivity = null;
                    }
                }
                controls.post(this);
            }

            void close() {
                if (connectivity != null) {
                    try {
                        connectivity.unregisterNetworkCallback(this);
                    } catch (RuntimeException ignored) {
                        // The system may already have removed this callback.
                    }
                }
            }

            @Override
            public void onAvailable(Network network) {
                current = network;
                blocked = null;
                networkState = TransferPolicy.UNKNOWN;
                refresh();
            }

            @Override
            public void onLost(Network network) {
                if (network.equals(current)) {
                    current = null;
                    refresh();
                }
            }

            @Override
            public void onBlockedStatusChanged(Network network, boolean isBlocked) {
                if (network.equals(current)) {
                    blocked = isBlocked;
                    refresh();
                }
            }

            @Override
            public void onCapabilitiesChanged(Network network, NetworkCapabilities caps) {
                if (!network.equals(current)) return;
                networkState = networkPolicy(caps);
                refresh();
            }

            private TransferPolicy networkPolicy(NetworkCapabilities caps) {
                if (caps == null) return TransferPolicy.UNKNOWN;
                return TransferPolicy.network(
                    caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED),
                    caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED),
                    caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_ROAMING),
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR),
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
                        || !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN));
            }

            private void refresh() {
                publishTransferSample(null);
                controls.removeCallbacks(this);
                controls.post(this);
            }

            private TransferPolicy sampleConditions() {
                if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return TransferPolicy.UNSUPPORTED;
                if (connectivity == null) return TransferPolicy.UNKNOWN;
                if (current == null) return TransferPolicy.NO_NETWORK;
                if (blocked == null) return TransferPolicy.UNKNOWN;
                if (blocked) return TransferPolicy.BLOCKED;
                if (networkState != TransferPolicy.READY) return networkState;
                // Recheck the active network outside platform callbacks, as for the engine.
                if (!current.equals(connectivity.getActiveNetwork())) return TransferPolicy.UNKNOWN;
                if (connectivity.isActiveNetworkMetered()) return TransferPolicy.METERED;
                TransferPolicy network = networkPolicy(connectivity.getNetworkCapabilities(current));
                if (network != TransferPolicy.READY) return network;
                if (battery == null || power == null) return TransferPolicy.UNKNOWN;
                return TransferPolicy.power(battery.isCharging(),
                    battery.getIntProperty(BatteryManager.BATTERY_PROPERTY_CAPACITY),
                    power.isPowerSaveMode(), power.getCurrentThermalStatus());
            }

            @Override
            public void run() {
                controls.removeCallbacks(this);
                if (stopped) return;
                TransferPolicy reason = TransferPolicy.UNKNOWN;
                try {
                    reason = sampleConditions();
                } catch (RuntimeException unavailable) {
                    // An unknown condition cannot grant a new transfer window.
                }
                if (stopped) return;
                try {
                    TransferSample sample = new TransferSample(reason, SystemClock.elapsedRealtime());
                    pipe.write(reason.signal());
                    pipe.flush();
                    publishTransferSample(sample);
                    controls.postDelayed(this, 4_000);
                } catch (IOException closed) {
                    publishTransferSample(null);
                    // The engine also expires permission if it stops receiving updates.
                }
            }
        }

        private String readStartup(DataInputStream pipe) throws IOException {
            StringBuilder line = new StringBuilder();
            while (line.length() < 64) {
                int c = pipe.readUnsignedByte();
                if (c == '\n') return line.toString();
                if (c < 32 || c > 126) break;
                line.append((char)c);
            }
            throw new IOException();
        }

        private void readGrants(DataInputStream pipe) throws IOException {
            while (!stopped && pipe.readInt() == 0x574c4d32) { // WLM2
                int count = pipe.readUnsignedByte();
                if (count < 1 || count > 4) throw new IOException();
                byte[] grant = new byte[count * 48];
                try {
                    pipe.readFully(grant);
                    if (mainHandler.post(() -> {
                        try {
                            WebView page = webView;
                            if (page != null) mailboxSettings.reviewLinked(grant, () -> currentPage(page, this));
                        } finally { Arrays.fill(grant, (byte)0); }
                    })) continue;
                } catch (IOException failure) {
                    Arrays.fill(grant, (byte)0);
                    throw failure;
                }
                Arrays.fill(grant, (byte)0);
            }
        }

        void run() {
            MailboxProcess.awaitProfile();
            if (stopped) return;
            File executable = new File(getApplicationInfo().nativeLibraryDir, "libwobbegong.so");
            File vault = new File(getNoBackupFilesDir(), "vault");
            HandlerThread controlThread = new HandlerThread("Wobbegong transfer conditions");
            TransferMonitor monitor = null;
            Process child = null;
            try {
                controlThread.start();
                controls = new Handler(controlThread.getLooper());
                child = new ProcessBuilder(executable.getAbsolutePath(), vault.getAbsolutePath())
                    .directory(getFilesDir())
                    .redirectError(new File("/dev/null"))
                    .start();
                synchronized (this) {
                    if (stopped) return;
                    process = child;
                }
                byte[] secret = new byte[32];
                new SecureRandom().nextBytes(secret);
                StringBuilder hex = new StringBuilder(64);
                for (byte part : secret) {
                    hex.append(Character.forDigit((part >>> 4) & 15, 16));
                    hex.append(Character.forDigit(part & 15, 16));
                }
                Arrays.fill(secret, (byte) 0);
                String token = hex.toString();
                OutputStream control = child.getOutputStream();
                control.write((token + "\n").getBytes(StandardCharsets.US_ASCII));
                control.flush();

                try (DataInputStream ready = new DataInputStream(child.getInputStream())) {
                    String first = readStartup(ready);
                    linkedMail = "WLM2".equals(first);
                    String url = linkedMail ? readStartup(ready) : first;
                    if (url == null || !url.matches("http://127\\.0\\.0\\.1:[0-9]{1,5}/")) {
                        throw new IOException("Invalid startup response");
                    }
                    if (!stopped) {
                        monitor = new TransferMonitor(control);
                        monitor.start();
                        runOnUiThread(() -> openClient(this, url, token));
                    }
                    if (linkedMail) readGrants(ready);
                    child.waitFor();
                }
            } catch (IOException | InterruptedException error) {
                if (error instanceof InterruptedException) {
                    Thread.currentThread().interrupt();
                }
            } finally {
                synchronized (this) {
                    process = null;
                    if (stopTimeout != null) {
                        mainHandler.removeCallbacks(stopTimeout);
                        stopTimeout = null;
                    }
                }
                if (child != null && child.isAlive()) child.destroyForcibly();
                if (monitor != null) monitor.close();
                controlThread.quit();
                runOnUiThread(() -> {
                    failClient(this, webView == null
                        ? "Wobbegong could not start."
                        : "Wobbegong stopped.");
                });
            }
        }

        synchronized void stop() {
            stopped = true;
            if (process == null) {
                return;
            }
            Process child = process;
            process = null;
            controls.postAtFrontOfQueue(() -> {
                try {
                    child.getOutputStream().close();
                } catch (IOException ignored) {
                    child.destroy();
                }
            });
            stopTimeout = () -> new Thread(() -> {
                if (child.isAlive()) child.destroyForcibly();
            }, "Wobbegong shutdown").start();
            mainHandler.postDelayed(stopTimeout, 3_000);
        }
    }
}
