package org.wobbegong.android.test;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ActivityNotFoundException;
import android.content.ClipData;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.pm.ProviderInfo;
import android.net.Uri;
import android.os.Process;
import android.webkit.ValueCallback;
import android.webkit.WebChromeClient.FileChooserParams;
import android.webkit.WebView;
import android.widget.Toast;
import java.util.Arrays;
import java.util.function.BooleanSupplier;

/** Carries a temporary document selection from Android to a fresh Wobbegong view. */
final class DocumentPicker {
    static final int REQUEST_CODE = 410;
    private static final int MAX_DOCUMENTS = 64;

    private final Activity activity;
    private final Runnable lockClient;
    private Request openRequest;
    private Selection selected;
    private AlertDialog confirmation;
    private ValueCallback<Uri[]> browserReply;

    DocumentPicker(Activity activity, Runnable lockClient) {
        this.activity = activity;
        this.lockClient = lockClient;
    }

    boolean choose(WebView view, ValueCallback<Uri[]> callback, FileChooserParams params,
                   BooleanSupplier isCurrentView) {
        int mode = params.getMode();
        if (openRequest != null || confirmation != null || !isCurrentView.getAsBoolean()
                || (mode != FileChooserParams.MODE_OPEN && mode != FileChooserParams.MODE_OPEN_MULTIPLE)
                || params.isCaptureEnabled()) {
            return false;
        }
        Request request = new Request(params);
        Selection previous = selected;
        if (previous != null && previous.request.matches(request)) {
            browserReply = callback;
            confirmation = new AlertDialog.Builder(activity)
                .setTitle("Use the files selected in Android?")
                .setMessage("The selected files will open in this Wobbegong window.")
                .setPositiveButton("Use files", (dialog, which) -> {
                    selected = null;
                    if (isCurrentView.getAsBoolean() && areReadable(previous.documents)) {
                        reply(previous.documents);
                    } else {
                        reply(null);
                        notifyUser("The selection is unavailable. Choose the files again.");
                    }
                })
                .setNeutralButton("Choose other files", (dialog, which) -> {
                    selected = null;
                    reply(null);
                    if (isCurrentView.getAsBoolean()) {
                        launch(request);
                    }
                })
                .setNegativeButton("Discard", (dialog, which) -> selected = null)
                .create();
            confirmation.setOnDismissListener(dialog -> {
                if (confirmation == dialog) {
                    confirmation = null;
                    reply(null);
                }
            });
            confirmation.show();
        } else {
            // The launching view is destroyed while the system picker is open.
            callback.onReceiveValue(null);
            view.post(() -> {
                if (isCurrentView.getAsBoolean()) {
                    launch(request);
                }
            });
        }
        return true;
    }

    boolean isOpen() {
        return openRequest != null;
    }

    void onPause() {
        if (!isOpen()) {
            selected = null;
        }
        if (confirmation != null) {
            AlertDialog old = confirmation;
            confirmation = null;
            reply(null);
            old.dismiss();
        }
    }

    void onDestroy() {
        openRequest = null;
        onPause();
    }

    void onResult(int resultCode, Intent result) {
        Request request = openRequest;
        openRequest = null;
        if (request == null || resultCode != Activity.RESULT_OK || result == null) {
            return;
        }
        ClipData clips = result.getClipData();
        int count = clips == null ? 1 : clips.getItemCount();
        if (count < 1 || count > MAX_DOCUMENTS || (!request.multiple && count != 1)) {
            notifyUser("Choose up to " + (request.multiple ? MAX_DOCUMENTS : 1) + " files.");
            return;
        }
        Uri[] documents = new Uri[count];
        for (int i = 0; i < count; i++) {
            documents[i] = clips == null ? result.getData() : clips.getItemAt(i).getUri();
        }
        if (!areReadable(documents)) {
            notifyUser("Android did not grant access to the selected files.");
            return;
        }
        selected = new Selection(request, documents);
        notifyUser("Unlock Wobbegong, then reopen the same file picker to use the selection.");
    }

    private boolean areReadable(Uri[] documents) {
        for (Uri uri : documents) {
            if (!hasDocumentGrant(activity, uri, Intent.FLAG_GRANT_READ_URI_PERMISSION)) {
                return false;
            }
        }
        return true;
    }

    static boolean hasDocumentGrant(Activity activity, Uri uri, int mode) {
        if (uri == null || !"content".equals(uri.getScheme()) || uri.getAuthority() == null
                || activity.checkUriPermission(uri, Process.myPid(), Process.myUid(), mode)
                    != PackageManager.PERMISSION_GRANTED) {
            return false;
        }
        ProviderInfo provider = activity.getPackageManager().resolveContentProvider(uri.getAuthority(), 0);
        return provider != null && provider.applicationInfo != null && provider.applicationInfo.uid != Process.myUid();
    }

    @SuppressWarnings("deprecation")
    private void launch(Request request) {
        if (isOpen()) {
            return;
        }
        selected = null;
        openRequest = request;
        try {
            activity.startActivityForResult(request.intent(), REQUEST_CODE);
        } catch (ActivityNotFoundException | SecurityException error) {
            openRequest = null;
            notifyUser("Android’s document picker is unavailable.");
            return;
        }
        // Lock even if multi-window mode leaves this Activity resumed.
        lockClient.run();
    }

    private void reply(Uri[] documents) {
        ValueCallback<Uri[]> callback = browserReply;
        browserReply = null;
        if (callback != null) {
            callback.onReceiveValue(documents);
        }
    }

    private void notifyUser(String message) {
        Toast.makeText(activity, message, Toast.LENGTH_LONG).show();
    }

    private static final class Request {
        final String type;
        final String[] additionalTypes;
        final boolean multiple;

        Request(FileChooserParams params) {
            Intent suggested = params.createIntent();
            type = suggested.getType() == null ? "*/*" : suggested.getType();
            additionalTypes = suggested.getStringArrayExtra(Intent.EXTRA_MIME_TYPES);
            multiple = params.getMode() == FileChooserParams.MODE_OPEN_MULTIPLE;
        }

        boolean matches(Request other) {
            return multiple == other.multiple && type.equals(other.type)
                && Arrays.equals(additionalTypes, other.additionalTypes);
        }

        Intent intent() {
            Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT)
                .addCategory(Intent.CATEGORY_OPENABLE)
                .setType(type)
                .putExtra(Intent.EXTRA_ALLOW_MULTIPLE, multiple)
                .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
            if (additionalTypes != null) {
                intent.putExtra(Intent.EXTRA_MIME_TYPES, additionalTypes);
            }
            return intent;
        }
    }

    private static final class Selection {
        final Request request;
        final Uri[] documents;

        Selection(Request request, Uri[] documents) {
            this.request = request;
            this.documents = documents;
        }
    }
}
