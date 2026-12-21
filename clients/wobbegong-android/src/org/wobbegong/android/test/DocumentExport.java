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

/** A fresh unlock and a second gesture on the same item are required after picking a file. */
final class DocumentExport {
    static final int REQUEST_CODE = 411;
    private static final String ARCHIVE = "/android/archive-export/";
    private static final String VIDEO = "/android/video-export/";
    private static final String IMAGE = "/android/image-export/";
    private static final String POSTS = "/android/space-post-export/";
    private static final Pattern CHANNEL = Pattern.compile(ARCHIVE + "([1-9][0-9]{0,19}/[1-9][0-9]{0,19})");
    private static final Pattern SPACE_POSTS = Pattern.compile(POSTS + "(space-[0-9a-f]{8})/([0-9a-f]{64})");
    private static final String ATTACHMENT = "((?:dm|chmsg)-[0-9]{1,20}-[0-9a-f]{8}/(?:0|[1-9][0-9]{0,3}))/";
    private static final Pattern CLIP = Pattern.compile(VIDEO + ATTACHMENT
        + "(mp4|webm|ogg|quicktime|x-m4v|x-matroska|matroska)/([1-9][0-9]{0,7})");
    private static final Pattern PICTURE = Pattern.compile(IMAGE + ATTACHMENT
        + "(gif|jpeg|png|webp)/([1-9][0-9]{0,7})");
    private static final Pattern SESSION_TOKEN = Pattern.compile("[0-9a-f]{64}");
    private static final int MAX_ARCHIVE_BYTES = 32 * 1024 * 1024;
    // Up to 8 MiB of text after worst-case JSON escaping, plus row metadata.
    private static final int MAX_POST_BYTES = 52 * 1024 * 1024;
    private static final int MAX_MEDIA_BYTES = 64 * 1024 * 1024;
    private static final byte[] HEADER = "{\"format\":\"wobbegong.discord-channel\",\"version\":1,\"archive\":"
        .getBytes(StandardCharsets.US_ASCII);
    private static final byte[] FOOTER = "}\n".getBytes(StandardCharsets.US_ASCII);

    private final Activity activity;
    private final Runnable lockClient;
    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private Source choosing;
    private Destination selected;
    private AlertDialog confirmation;
    private WriteJob writing;

    DocumentExport(Activity activity, Runnable lockClient) {
        this.activity = activity;
        this.lockClient = lockClient;
    }

    // MainActivity has already enforced the current numeric loopback origin.
    boolean intercept(WebView view, WebResourceRequest request, int port, BooleanSupplier isCurrent) {
        Uri uri = request.getUrl();
        String path = uri.getEncodedPath();
        if (path == null || !(path.startsWith(ARCHIVE) || path.startsWith(VIDEO)
                || path.startsWith(IMAGE) || path.startsWith(POSTS))) {
            return false;
        }
        Source source = Source.parse(path);
        if (request.isForMainFrame() && request.hasGesture() && !request.isRedirect()
                && "GET".equals(request.getMethod()) && uri.getEncodedQuery() == null
                && uri.getEncodedFragment() == null && source != null) {
            view.post(() -> {
                if (isCurrent.getAsBoolean()) {
                    offerExport(source, port, isCurrent);
                }
            });
        }
        return true;
    }

    boolean isOpen() {
        return choosing != null;
    }

    void onResult(int resultCode, Intent result) {
        Source source = choosing;
        choosing = null;
        if (source == null || resultCode != Activity.RESULT_OK || result == null) {
            return;
        }
        Uri uri = result.getData();
        if (!DocumentPicker.hasDocumentGrant(activity, uri, Intent.FLAG_GRANT_WRITE_URI_PERMISSION)
                || !DocumentsContract.isDocumentUri(activity, uri)) {
            notifyUser("Android did not grant write access to the selected file.");
            return;
        }
        selected = new Destination(source, uri);
        if (source.posts()) {
            notifyUser("Unlock Wobbegong, reopen the same Space’s rules and repeat the export.");
        } else {
            notifyUser(source.media()
                ? "Unlock Wobbegong and tap Download original again on the same " + source.mediaName() + "."
                : "Unlock Wobbegong, reopen the same saved channel, then choose export again.");
        }
    }

    private void offerExport(Source source, int port, BooleanSupplier isCurrent) {
        if (writing != null) {
            notifyUser("Wait for the previous export to finish.");
            return;
        }
        if (isOpen() || confirmation != null) {
            return;
        }
        Destination target = selected;
        if (target == null || !target.source.sameItem(source)) {
            chooseDestination(source);
            return;
        }
        String title;
        String warning;
        String action;
        if (source.posts()) {
            title = "Save my posts to the selected file?";
            warning = "Your post text and dates will be readable outside your encrypted vault. Your file provider may sync this unencrypted file.";
            action = "Save my posts";
        } else if (source.media()) {
            title = "Save this " + source.mediaName() + " to the selected file?";
            warning = "The full " + source.mediaName() + " may be fetched from routers. "
                + "The saved file is unencrypted and your file provider may sync it.";
            action = "Save " + source.mediaName();
        } else {
            title = "Save this channel to the selected file?";
            warning = "The file will contain readable messages and earlier versions outside your encrypted vault.";
            action = "Save JSON";
        }
        confirmation = new AlertDialog.Builder(activity)
            .setTitle(title)
            .setMessage(warning)
            .setPositiveButton(action, (dialog, which) -> {
                selected = null;
                if (isCurrent.getAsBoolean()) {
                    startWrite(target, port, isCurrent);
                }
            })
            .setNeutralButton("Choose another file", (dialog, which) -> {
                if (isCurrent.getAsBoolean()) {
                    chooseDestination(source);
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
    private void chooseDestination(Source source) {
        selected = null;
        Intent intent = new Intent(Intent.ACTION_CREATE_DOCUMENT)
            .addCategory(Intent.CATEGORY_OPENABLE)
            .setType(source.mime)
            .putExtra(Intent.EXTRA_TITLE, source.filename)
            .addFlags(Intent.FLAG_GRANT_WRITE_URI_PERMISSION);
        ResolveInfo picker = activity.getPackageManager().resolveActivity(intent,
            PackageManager.MATCH_SYSTEM_ONLY | PackageManager.MATCH_DEFAULT_ONLY);
        if (picker == null || picker.activityInfo == null) {
            notifyUser("Android’s save picker is unavailable.");
            return;
        }
        intent.setPackage(picker.activityInfo.packageName);
        choosing = source;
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
            writing.dismiss();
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
        if (target.source.media() || target.source.posts()) {
            job.progress = new AlertDialog.Builder(activity)
                .setTitle(target.source.posts() ? "Saving my posts…" : "Saving original " + target.source.mediaName() + "…")
                .setMessage(target.source.posts() ? "Keep Wobbegong open until saving finishes."
                    : "Keep Wobbegong open until the download finishes.")
                .setNegativeButton(target.source.posts() ? "Cancel export" : "Cancel download",
                    (dialog, which) -> job.cancelled = true)
                .setOnCancelListener(dialog -> job.cancelled = true)
                .show();
        }
        worker.execute(() -> {
            boolean saved = writeDocument(target, origin, cookie, job);
            activity.runOnUiThread(() -> {
                writing = null;
                job.dismiss();
                if (isCurrent.getAsBoolean()) {
                    if (target.source.posts()) {
                        notifyUser(saved ? "Saved your posts."
                            : "Could not save your posts. Check the destination for a partial file.");
                    } else if (target.source.media()) {
                        notifyUser(saved ? "Saved original " + target.source.mediaName() + "."
                            : "Could not save the " + target.source.mediaName() + ". Check the destination for a partial file.");
                    } else {
                        notifyUser(saved ? "Saved channel JSON." : "Could not save channel JSON.");
                    }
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

    private boolean writeDocument(Destination target, String origin, String cookie, WriteJob job) {
        HttpURLConnection connection = null;
        boolean outputOpened = false;
        boolean finished = false;
        Source source = target.source;
        try {
            job.check();
            // Only the current local gateway can receive this browser session cookie.
            URL endpoint = new URL(origin + source.endpoint);
            connection = (HttpURLConnection) endpoint.openConnection(Proxy.NO_PROXY);
            source.prepareRequest(connection, cookie);
            if (connection.getResponseCode() != HttpURLConnection.HTTP_OK) {
                return false;
            }
            long length = connection.getContentLengthLong();
            if (!source.accepts(connection.getContentType(), length)) {
                return false;
            }
            try (InputStream body = connection.getInputStream()) {
                job.check();
                try (OutputStream output = activity.getContentResolver().openOutputStream(target.uri, "wt")) {
                    if (output == null) {
                        return false;
                    }
                    outputOpened = true;
                    source.copy(body, output, length, () -> job.cancelled);
                }
            }
            job.check();
            finished = true;
            return true;
        } catch (IOException | SecurityException error) {
            return false;
        } finally {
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

    /** Only fixed local endpoints and app-chosen filenames can reach the system picker. */
    static final class Source {
        final String path;
        final String endpoint;
        final String mime;
        final String filename;
        private final int mediaBytes;
        private final String selection;

        private Source(String path, String endpoint, String mime, String filename, int mediaBytes, String selection) {
            this.path = path;
            this.endpoint = endpoint;
            this.mime = mime;
            this.filename = filename;
            this.mediaBytes = mediaBytes;
            this.selection = selection;
        }

        static Source parse(String path) {
            Matcher posts = SPACE_POSTS.matcher(path);
            if (posts.matches()) {
                return new Source(path, "/api/v1/spaces/" + posts.group(1) + "/export-mine",
                    "application/json", "wobbegong-space-posts.json", 0, posts.group(2));
            }
            Matcher archive = CHANNEL.matcher(path);
            if (archive.matches()) {
                String key = archive.group(1);
                return new Source(path, "/api/v1/archives/discord/" + key, "application/json",
                    "wobbegong-discord-" + key.replace('/', '-') + ".json", 0, null);
            }
            boolean image = path.startsWith(IMAGE);
            Matcher media = (image ? PICTURE : CLIP).matcher(path);
            if (!media.matches()) {
                return null;
            }
            int bytes = Integer.parseInt(media.group(3));
            if (bytes > MAX_MEDIA_BYTES) {
                return null;
            }
            String type = media.group(2);
            if (image) {
                return new Source(path, "/media/image/" + path.substring(IMAGE.length()), "image/" + type,
                    "image." + ("jpeg".equals(type) ? "jpg" : type), bytes, null);
            }
            String extension;
            switch (type) {
                case "ogg": extension = "ogv"; break;
                case "quicktime": extension = "mov"; break;
                case "x-m4v": extension = "m4v"; break;
                case "x-matroska":
                case "matroska": extension = "mkv"; break;
                default: extension = type;
            }
            return new Source(path, "/media/video/" + media.group(1), "video/" + type,
                "video." + extension, bytes, null);
        }

        boolean sameItem(Source other) {
            // The Space alone is insufficient. The full path binds the reviewed selection too.
            return path.equals(other.path);
        }

        boolean posts() {
            return selection != null;
        }

        boolean media() {
            return mediaBytes > 0;
        }

        String mediaName() {
            return path.startsWith(IMAGE) ? "image" : "video";
        }

        void prepareRequest(HttpURLConnection connection, String cookie) throws IOException {
            connection.setInstanceFollowRedirects(false);
            connection.setUseCaches(false);
            connection.setConnectTimeout(3000);
            connection.setReadTimeout(media() || posts() ? 30000 : 10000);
            connection.setRequestProperty("Accept", mime);
            connection.setRequestProperty("Accept-Encoding", "identity");
            connection.setRequestProperty("X-Wbg-Ui-Request", "1");
            connection.setRequestProperty("Cookie", cookie);
            if (media()) {
                connection.setRequestProperty("Sec-Fetch-Site", "same-origin");
                connection.setRequestProperty("Sec-Fetch-Dest", path.startsWith(IMAGE) ? "empty" : "video");
            } else if (posts()) {
                // The parser permits only a fixed-size lowercase hex selection here.
                byte[] payload = ("{\"user_consented\":true,\"selection\":\"" + selection + "\"}")
                    .getBytes(StandardCharsets.US_ASCII);
                connection.setRequestMethod("POST");
                connection.setDoOutput(true);
                connection.setRequestProperty("Content-Type", "application/json");
                connection.setFixedLengthStreamingMode(payload.length);
                try (OutputStream body = connection.getOutputStream()) {
                    body.write(payload);
                } finally {
                    Arrays.fill(payload, (byte) 0);
                }
            }
        }

        boolean accepts(String contentType, long length) {
            if (path.startsWith(IMAGE)) {
                return mime.equals(contentType) && length == mediaBytes;
            }
            if (contentType == null || !mime.equalsIgnoreCase(contentType.split(";", 2)[0].trim())) {
                return false;
            }
            if (media()) {
                return length == mediaBytes;
            }
            return length > 0 && length <= (posts() ? MAX_POST_BYTES : MAX_ARCHIVE_BYTES);
        }

        void copy(InputStream input, OutputStream output, long length, BooleanSupplier cancelled) throws IOException {
            if (!accepts(mime, length) || cancelled.getAsBoolean()) {
                throw new IOException("Export unavailable");
            }
            byte[] buffer = new byte[16 * 1024];
            try {
                if (!media() && !posts()) {
                    output.write(HEADER);
                }
                while (length > 0) {
                    if (cancelled.getAsBoolean()) {
                        throw new IOException("Export cancelled");
                    }
                    int count = input.read(buffer, 0, (int) Math.min(length, buffer.length));
                    if (count <= 0 || cancelled.getAsBoolean()) {
                        throw new IOException("Incomplete export");
                    }
                    output.write(buffer, 0, count);
                    length -= count;
                }
                if (cancelled.getAsBoolean()) {
                    throw new IOException("Export cancelled");
                }
                if (!media() && !posts()) {
                    output.write(FOOTER);
                }
            } finally {
                Arrays.fill(buffer, (byte) 0);
            }
        }
    }

    private static final class Destination {
        final Source source;
        final Uri uri;

        Destination(Source source, Uri uri) {
            this.source = source;
            this.uri = uri;
        }
    }

    private static final class WriteJob {
        volatile boolean cancelled;
        AlertDialog progress;

        void dismiss() {
            if (progress != null) {
                progress.dismiss();
                progress = null;
            }
        }

        void check() throws IOException {
            if (cancelled) {
                throw new IOException("Export paused");
            }
        }
    }
}
