package org.wobbegong.android.test;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ActivityNotFoundException;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.net.Uri;
import android.provider.DocumentsContract;
import android.webkit.CookieManager;
import android.webkit.WebResourceRequest;
import android.webkit.WebView;
import android.widget.Toast;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.Proxy;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.function.BooleanSupplier;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Saves a personal archive after a new unlock, with only a destination kept across the picker. */
final class ArchiveExport {
    static final int REQUEST_CODE = 411;
    private static final String ROUTE = "/android/archive-export/";
    private static final Pattern CHANNEL = Pattern.compile(ROUTE + "([1-9][0-9]{0,19}/[1-9][0-9]{0,19})");
    private static final Pattern SESSION_TOKEN = Pattern.compile("[0-9a-f]{64}");
    private static final int MAX_ARCHIVE_BYTES = 32 * 1024 * 1024;
    private static final byte[] HEADER = "{\"format\":\"wobbegong.discord-channel\",\"version\":1,\"archive\":"
        .getBytes(StandardCharsets.US_ASCII);
    private static final byte[] FOOTER = "}\n".getBytes(StandardCharsets.US_ASCII);

    private final Activity activity;
    private final Runnable lockClient;
    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private String choosing;
    private Destination selected;
    private AlertDialog confirmation;
    private WriteJob writing;

    ArchiveExport(Activity activity, Runnable lockClient) {
        this.activity = activity;
        this.lockClient = lockClient;
    }

    // MainActivity has already enforced the current numeric loopback origin.
    boolean intercept(WebView view, WebResourceRequest request, int port, BooleanSupplier isCurrent) {
        Uri uri = request.getUrl();
        String path = uri.getEncodedPath();
        if (path == null || !path.startsWith(ROUTE)) {
            return false;
        }
        Matcher match = CHANNEL.matcher(path);
        if (request.isForMainFrame() && request.hasGesture() && !request.isRedirect()
                && "GET".equals(request.getMethod()) && uri.getEncodedQuery() == null
                && uri.getEncodedFragment() == null && match.matches()) {
            String channel = match.group(1);
            view.post(() -> {
                if (isCurrent.getAsBoolean()) {
                    offerExport(channel, port, isCurrent);
                }
            });
        }
        return true;
    }

    boolean isOpen() {
        return choosing != null;
    }

    void onResult(int resultCode, Intent result) {
        String channel = choosing;
        choosing = null;
        if (channel == null || resultCode != Activity.RESULT_OK || result == null) {
            return;
        }
        Uri uri = result.getData();
        if (!DocumentPicker.hasDocumentGrant(activity, uri, Intent.FLAG_GRANT_WRITE_URI_PERMISSION)
                || !DocumentsContract.isDocumentUri(activity, uri)) {
            notifyUser("Android did not grant write access to the selected file.");
            return;
        }
        selected = new Destination(channel, uri);
        notifyUser("Unlock Wobbegong, reopen the same saved channel, then choose export again.");
    }

    private void offerExport(String channel, int port, BooleanSupplier isCurrent) {
        if (isOpen() || confirmation != null || writing != null) {
            return;
        }
        Destination target = selected;
        if (target == null || !target.channel.equals(channel)) {
            chooseDestination(channel);
            return;
        }
        confirmation = new AlertDialog.Builder(activity)
            .setTitle("Save this channel to the selected file?")
            .setMessage("The file will contain readable messages and earlier versions outside your encrypted vault.")
            .setPositiveButton("Save JSON", (dialog, which) -> {
                selected = null;
                if (isCurrent.getAsBoolean()) {
                    startWrite(target, port, isCurrent);
                }
            })
            .setNeutralButton("Choose another file", (dialog, which) -> {
                if (isCurrent.getAsBoolean()) {
                    chooseDestination(channel);
                }
            })
            .setNegativeButton("Discard", (dialog, which) -> selected = null)
            .create();
        confirmation.setOnDismissListener(dialog -> {
            if (confirmation == dialog) {
                confirmation = null;
            }
        });
        confirmation.show();
    }

    @SuppressWarnings("deprecation")
    private void chooseDestination(String channel) {
        selected = null;
        Intent intent = new Intent(Intent.ACTION_CREATE_DOCUMENT)
            .addCategory(Intent.CATEGORY_OPENABLE)
            .setType("application/json")
            .putExtra(Intent.EXTRA_TITLE, "wobbegong-discord-" + channel.replace('/', '-') + ".json")
            .addFlags(Intent.FLAG_GRANT_WRITE_URI_PERMISSION);
        ResolveInfo picker = activity.getPackageManager().resolveActivity(intent,
            PackageManager.MATCH_SYSTEM_ONLY | PackageManager.MATCH_DEFAULT_ONLY);
        if (picker == null || picker.activityInfo == null) {
            notifyUser("Android’s save picker is unavailable.");
            return;
        }
        intent.setPackage(picker.activityInfo.packageName);
        choosing = channel;
        try {
            activity.startActivityForResult(intent, REQUEST_CODE);
        } catch (ActivityNotFoundException | SecurityException error) {
            choosing = null;
            notifyUser("Android’s save picker is unavailable.");
            return;
        }
        lockClient.run();
    }

    void onPause() {
        if (!isOpen()) {
            selected = null;
        }
        if (confirmation != null) {
            AlertDialog old = confirmation;
            confirmation = null;
            old.dismiss();
        }
        cancelWrite();
    }

    void cancelWrite() {
        if (writing != null) {
            writing.cancelled = true;
        }
    }

    void onDestroy() {
        choosing = null;
        onPause();
        worker.shutdownNow();
    }

    private void startWrite(Destination target, int port, BooleanSupplier isCurrent) {
        String origin = "http://127.0.0.1:" + port;
        String cookie = sessionCookie(origin, port);
        if (cookie == null || !DocumentPicker.hasDocumentGrant(activity, target.uri,
                Intent.FLAG_GRANT_WRITE_URI_PERMISSION)) {
            notifyUser("The export session or file is unavailable. Choose the destination again.");
            return;
        }
        WriteJob job = new WriteJob();
        writing = job;
        worker.execute(() -> {
            boolean saved = writeArchive(target, origin, cookie, job);
            activity.runOnUiThread(() -> {
                writing = null;
                if (isCurrent.getAsBoolean()) {
                    notifyUser(saved ? "Saved channel JSON." : "Could not save channel JSON.");
                }
            });
        });
    }

    private static String sessionCookie(String origin, int port) {
        String cookies = CookieManager.getInstance().getCookie(origin + "/");
        if (cookies == null) {
            return null;
        }
        String prefix = "wbg_ui_session_" + port + "=";
        for (String raw : cookies.split(";")) {
            String cookie = raw.trim();
            if (cookie.startsWith(prefix) && SESSION_TOKEN.matcher(cookie.substring(prefix.length())).matches()) {
                return cookie;
            }
        }
        return null;
    }

    private boolean writeArchive(Destination target, String origin, String cookie, WriteJob job) {
        HttpURLConnection connection = null;
        boolean outputOpened = false;
        boolean finished = false;
        byte[] buffer = new byte[16 * 1024];
        try {
            job.check();
            // Only the current local gateway can receive this browser session cookie.
            URL endpoint = new URL(origin + "/api/v1/archives/discord/" + target.channel);
            connection = (HttpURLConnection) endpoint.openConnection(Proxy.NO_PROXY);
            connection.setInstanceFollowRedirects(false);
            connection.setConnectTimeout(3000);
            connection.setReadTimeout(10000);
            connection.setRequestProperty("Accept", "application/json");
            connection.setRequestProperty("Accept-Encoding", "identity");
            connection.setRequestProperty("X-Wbg-Ui-Request", "1");
            connection.setRequestProperty("Cookie", cookie);
            if (connection.getResponseCode() != HttpURLConnection.HTTP_OK) {
                return false;
            }
            long remaining = connection.getContentLengthLong();
            if (remaining <= 0 || remaining > MAX_ARCHIVE_BYTES
                    || !String.valueOf(connection.getContentType()).startsWith("application/json")) {
                return false;
            }
            try (InputStream body = connection.getInputStream()) {
                job.check();
                try (OutputStream output = activity.getContentResolver().openOutputStream(target.uri, "wt")) {
                    if (output == null) {
                        return false;
                    }
                    outputOpened = true;
                    job.check();
                    output.write(HEADER);
                    while (remaining > 0) {
                        job.check();
                        int count = body.read(buffer, 0, (int) Math.min(remaining, buffer.length));
                        if (count <= 0) {
                            throw new IOException("Incomplete archive");
                        }
                        job.check();
                        output.write(buffer, 0, count);
                        remaining -= count;
                    }
                    job.check();
                    output.write(FOOTER);
                }
            }
            finished = true;
            return true;
        } catch (IOException | SecurityException error) {
            return false;
        } finally {
            Arrays.fill(buffer, (byte) 0);
            if (connection != null) {
                connection.disconnect();
            }
            if (outputOpened && !finished) {
                // The system picker created this destination for the current export.
                try (OutputStream ignored = activity.getContentResolver().openOutputStream(target.uri, "wt")) {
                    // Reopening in truncate mode clears an incomplete file when the provider supports it.
                } catch (IOException | SecurityException ignored) {
                    // Some providers cannot truncate a failed write.
                }
            }
        }
    }

    private void notifyUser(String text) {
        Toast.makeText(activity, text, Toast.LENGTH_LONG).show();
    }

    private static final class Destination {
        final String channel;
        final Uri uri;

        Destination(String channel, Uri uri) {
            this.channel = channel;
            this.uri = uri;
        }
    }

    private static final class WriteJob {
        volatile boolean cancelled;

        void check() throws IOException {
            if (cancelled) {
                throw new IOException("Export paused");
            }
        }
    }
}
