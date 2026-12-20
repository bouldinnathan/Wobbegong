package org.wobbegong.android.test;

import android.app.Activity;
import android.content.Intent;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.view.Gravity;
import android.view.WindowManager;
import android.webkit.ValueCallback;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceRequest;
import android.webkit.WebResourceResponse;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.TextView;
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

public final class MainActivity extends Activity {
    private static final String LOOPBACK = "127.0.0.1";
    private final ExecutorService nativeWorker = Executors.newSingleThreadExecutor();
    private final Handler mainHandler = new Handler(Looper.getMainLooper());
    private final DocumentPicker documentPicker = new DocumentPicker(this, this::stopClient);
    private final ArchiveExport archiveExport = new ArchiveExport(this, this::stopClient);
    private boolean resumed;
    private Session active;
    private WebView webView;
    private Runnable startupTimeout;
    private Runnable unregisterSystemBack;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        AppUpdates.registerShortcut(this);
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

    private void startClient() {
        if (active != null || documentPicker.isOpen() || archiveExport.isOpen()) {
            return;
        }
        showMessage("Starting Wobbegong…");
        Session session = new Session();
        active = session;
        nativeWorker.execute(session::run);
        startupTimeout = () -> {
            if (active == session && webView == null) {
                session.stop();
                showMessage("Wobbegong took too long to start. Close and reopen the app.");
            }
        };
        mainHandler.postDelayed(startupTimeout, 15_000);
    }

    @Override
    protected void onPause() {
        resumed = false;
        documentPicker.onPause();
        archiveExport.onPause();
        stopClient();
        super.onPause();
    }

    private void stopClient() {
        archiveExport.cancelWrite();
        cancelStartupTimeout();
        Session previous = active;
        active = null;
        if (webView != null) {
            WebView previousView = webView;
            webView = null;
            showMessage("Wobbegong is locked.");
            previousView.destroy();
        }
        if (previous != null) {
            previous.stop();
        }
    }

    @Override
    @SuppressWarnings("deprecation")
    protected void onActivityResult(int requestCode, int resultCode, Intent result) {
        super.onActivityResult(requestCode, resultCode, result);
        if (requestCode == DocumentPicker.REQUEST_CODE) {
            documentPicker.onResult(resultCode, result);
        } else if (requestCode == ArchiveExport.REQUEST_CODE) {
            archiveExport.onResult(resultCode, result);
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
        archiveExport.onDestroy();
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

    private static boolean isEngineOrigin(Uri uri, int port) {
        return "http".equals(uri.getScheme()) && LOOPBACK.equals(uri.getHost())
            && uri.getPort() == port && uri.getUserInfo() == null;
    }

    private void openClient(Session session, String url, String token) {
        if (active != session || session.stopped) {
            return;
        }
        cancelStartupTimeout();
        final int port = Uri.parse(url).getPort();
        session.uiPort = port;
        WebView view = new WebView(this);
        WebSettings settings = view.getSettings();
        settings.setUserAgentString(settings.getUserAgentString() + " WobbegongAndroidTest");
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
            @Override
            public boolean shouldOverrideUrlLoading(WebView v, WebResourceRequest request) {
                return !isEngineOrigin(request.getUrl(), port)
                    || archiveExport.intercept(v, request, port, () ->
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
        webView = view;
        setContentView(view);
        view.loadUrl(url, Collections.singletonMap("X-Wbg-Ui-Bootstrap", token));
    }

    private final class Session {
        private Process process;
        private volatile boolean stopped;
        private int uiPort;

        void run() {
            File executable = new File(getApplicationInfo().nativeLibraryDir, "libwobbegong.so");
            File vault = new File(getNoBackupFilesDir(), "vault");
            try {
                Process child = new ProcessBuilder(executable.getAbsolutePath(), vault.getAbsolutePath())
                    .directory(getFilesDir())
                    .redirectErrorStream(true)
                    .start();
                synchronized (this) {
                    if (stopped) {
                        child.destroy();
                        return;
                    }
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
                    runOnUiThread(() -> openClient(this, url, token));
                    child.waitFor();
                }
            } catch (IOException | InterruptedException error) {
                if (error instanceof InterruptedException) {
                    Thread.currentThread().interrupt();
                }
            } finally {
                runOnUiThread(() -> {
                    if (active == this && !stopped) {
                        cancelStartupTimeout();
                        stop();
                        if (webView != null) {
                            WebView previousView = webView;
                            webView = null;
                            showMessage("Wobbegong stopped. Close and reopen the app.");
                            previousView.destroy();
                        } else {
                            showMessage("Wobbegong could not start. Close and reopen the app.");
                        }
                    }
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
            try {
                child.getOutputStream().close();
            } catch (IOException ignored) {
                child.destroy();
            }
            mainHandler.postDelayed(() -> {
                if (child.isAlive()) {
                    child.destroyForcibly();
                }
            }, 3_000);
        }
    }
}
