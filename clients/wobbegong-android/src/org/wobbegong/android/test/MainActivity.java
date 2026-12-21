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
import android.view.Gravity;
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
import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Arrays;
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
    private static final Pattern WIFI_SCAN = Pattern.compile("/android/nearby-routers/([0-9a-f]{32})");
    private boolean resumed;
    private boolean updatesAvailable;
    private Session active;
    private WebView webView;
    private AlertDialog restartPrompt;
    private Runnable startupTimeout;
    private Runnable unregisterSystemBack;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        updatesAvailable = AppUpdates.available(this);
        if (updatesAvailable) AppUpdates.registerShortcut(this);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            unregisterSystemBack = registerSystemBack();
        }
    }

    @Override
    protected void onResume() {
        super.onResume();
        resumed = true;
        startClient();
    }

    private boolean clientBusy() {
        return active != null || documentPicker.isOpen() || documentExport.isOpen();
    }

    private void startClient() {
        if (!resumed || isFinishing() || isDestroyed() || clientBusy()) return;
        showMessage("Starting Wobbegong…");
        Session session = new Session();
        active = session;
        nativeWorker.execute(session::run);
        startupTimeout = () -> failClient(session,
            "Wobbegong took too long to start.");
        mainHandler.postDelayed(startupTimeout, 15_000);
    }

    private void failClient(Session session, String message) {
        if (active != session || session.stopped) return;
        stopClient();
        showStartupFailure(message);
    }

    @Override
    protected void onPause() {
        resumed = false;
        documentPicker.onPause();
        documentExport.onPause();
        stopClient();
        super.onPause();
    }

    private void stopClient() {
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
        if (resumed) {
            startClient();
        }
    }

    @Override
    protected void onDestroy() {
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
        if (!resumed || session == null || session.stopped || url == null
                || !isEngineOrigin(Uri.parse(url), session.uiPort)) {
            defaultAction.run();
            return;
        }
        view.evaluateJavascript(
            "!document.dispatchEvent(new Event('wbg-android-back', {cancelable: true}))", handled -> {
                if (resumed && webView == view && active == session && !session.stopped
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
        if (!resumed || !updatesAvailable || isFinishing() || isDestroyed()) return;
        try {
            // Android pauses this activity and locks the vault before
            // the user can request a download on the native screen.
            startActivity(new Intent(this, AppUpdates.class));
        } catch (RuntimeException unavailable) {
            Toast.makeText(this, "The update screen is unavailable.", Toast.LENGTH_LONG).show();
        }
    }

    // Each native failure screen can request at most one new session.
    static final class StartupRetry {
        private boolean used;

        boolean take(boolean resumed, boolean closing, boolean visible, boolean busy) {
            if (used || !resumed || closing || !visible || busy) return false;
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
            if (!request.take(resumed, isFinishing() || isDestroyed(),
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
        return resumed && active == session && !session.stopped && webView == view
            && view.getUrl() != null && isEngineOrigin(Uri.parse(view.getUrl()), session.uiPort);
    }

    static final class RestartRequest {
        static final String PATH = "/android/restart-network";

        static boolean allowed(boolean current, boolean mainFrame, boolean gesture, boolean redirect,
                               String method, String path, String query, String fragment) {
            return current && mainFrame && gesture && !redirect && "GET".equals(method)
                && PATH.equals(path) && query == null && fragment == null;
        }
    }

    private void confirmNetworkRestart(WebView view, Session session) {
        if (!currentPage(view, session) || restartPrompt != null) return;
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
        if (!resumed || active != session || session.stopped || isFinishing() || isDestroyed()) return;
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
        settings.setUserAgentString(settings.getUserAgentString() + " WobbegongAndroidTest"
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
                return documentPicker.choose(caller, callback, params, () ->
                    resumed && webView == caller && active == session && !session.stopped
                        && caller.getUrl() != null && isEngineOrigin(Uri.parse(caller.getUrl()), port));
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
                    if ("true".equals(ready)) cancelStartupTimeout();
                    else pageFailed();
                });
            }

            @Override
            public boolean shouldOverrideUrlLoading(WebView v, WebResourceRequest request) {
                Uri uri = request.getUrl();
                if (!isEngineOrigin(uri, port)) return true;
                if (RestartRequest.PATH.equals(uri.getEncodedPath())) {
                    if (RestartRequest.allowed(currentPage(v, session), request.isForMainFrame(),
                            request.hasGesture(), request.isRedirect(), request.getMethod(),
                            uri.getEncodedPath(), uri.getEncodedQuery(), uri.getEncodedFragment())) {
                        v.post(() -> confirmNetworkRestart(v, session));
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
                    || documentExport.intercept(v, request, port, () ->
                        resumed && webView == v && active == session && !session.stopped);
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
        setContentView(view);
        view.loadUrl(url, Collections.singletonMap("X-Wbg-Ui-Bootstrap", token));
    }

    // Applies only to queued offline saves and scheduled repairs of the user's media.
    static final class TransferPolicy {
        static boolean power(boolean charging, int percent, boolean saver, int thermal) {
            return charging && percent >= 60 && percent <= 100 && !saver
                && thermal >= PowerManager.THERMAL_STATUS_NONE
                && thermal <= PowerManager.THERMAL_STATUS_LIGHT;
        }

        static boolean network(boolean validated, boolean unmetered, boolean nonRoaming,
                               boolean cellular, boolean vpn) {
            return validated && unmetered && nonRoaming && !cellular && !vpn;
        }
    }

    private final class Session {
        private Process process;
        private Handler controls;
        private Runnable stopTimeout;
        private volatile boolean stopped;
        private int uiPort;

        // Network callbacks, periodic sampling and writes share one background
        // looper. Only the allow/pause byte goes to the app-private process.
        private final class TransferMonitor extends ConnectivityManager.NetworkCallback
                implements Runnable {
            private final OutputStream pipe;
            private ConnectivityManager connectivity;
            private BatteryManager battery;
            private PowerManager power;
            private Network current;
            private boolean blocked = true;
            private boolean suitable;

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
                blocked = true;
                suitable = false;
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
                suitable = eligible(caps);
                refresh();
            }

            private boolean eligible(NetworkCapabilities caps) {
                return caps != null && TransferPolicy.network(
                    caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED),
                    caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED),
                    caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_ROAMING),
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR),
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
                        || !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN));
            }

            private void refresh() {
                controls.removeCallbacks(this);
                controls.post(this);
            }

            @Override
            public void run() {
                controls.removeCallbacks(this);
                if (stopped) return;
                boolean allow = false;
                try {
                    // Read the active-network snapshot outside the platform callbacks.
                    allow = Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q
                        && connectivity != null && current != null && !blocked && suitable
                        && current.equals(connectivity.getActiveNetwork())
                        && !connectivity.isActiveNetworkMetered()
                        && eligible(connectivity.getNetworkCapabilities(current))
                        && battery != null && power != null
                        && TransferPolicy.power(battery.isCharging(),
                            battery.getIntProperty(BatteryManager.BATTERY_PROPERTY_CAPACITY),
                            power.isPowerSaveMode(), power.getCurrentThermalStatus());
                } catch (RuntimeException unavailable) {
                    // An unknown condition cannot grant a new transfer window.
                }
                if (stopped) return;
                try {
                    pipe.write(allow ? '1' : '0');
                    pipe.flush();
                    controls.postDelayed(this, 4_000);
                } catch (IOException closed) {
                    // The engine also expires permission if it stops receiving updates.
                }
            }
        }

        void run() {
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
                    .redirectErrorStream(true)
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

                try (BufferedReader ready = new BufferedReader(
                    new InputStreamReader(child.getInputStream(), StandardCharsets.US_ASCII))) {
                    String url = ready.readLine();
                    if (url == null || !url.matches("http://127\\.0\\.0\\.1:[0-9]{1,5}/")) {
                        throw new IOException("Invalid startup response");
                    }
                    if (!stopped) {
                        monitor = new TransferMonitor(control);
                        monitor.start();
                        runOnUiThread(() -> openClient(this, url, token));
                    }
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
