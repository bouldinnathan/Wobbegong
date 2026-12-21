package org.wobbegong.android.test;

import android.app.Activity;
import android.content.ClipData;
import android.content.Intent;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.widget.Toast;
import java.util.UUID;

/** A no-history receiver. The main task gets only a one-use, in-process lookup key. */
public final class ShareTextActivity extends Activity {
    private static final String HANDOFF = "org.wobbegong.android.REVIEW_SHARED_TEXT";
    // Accessed only on the main thread. Never retain the sender's Intent or ClipData.
    private static Draft pending;
    private static String ticket;

    @Override
    protected void onCreate(Bundle saved) {
        super.onCreate(saved);
        Intent share = getIntent();
        setIntent(new Intent());
        try {
            if (saved != null || share == null ||
                    (share.getFlags() & Intent.FLAG_ACTIVITY_LAUNCHED_FROM_HISTORY) != 0) return;
            Draft draft = read(share);
            if (draft == null) {
                Toast.makeText(this, "Share plain text only, up to 4,096 characters.",
                    Toast.LENGTH_SHORT).show();
                return;
            }
            if (pending != null) return;
            String id = UUID.randomUUID().toString();
            pending = draft;
            ticket = id;
            new Handler(Looper.getMainLooper()).postDelayed(() -> {
                if (id.equals(ticket)) discardPending();
            }, 10_000);
            // No sender-controlled data, destination, flags or grants in this intent.
            startActivity(new Intent(this, MainActivity.class).setAction(HANDOFF)
                .putExtra("ticket", id).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
        } catch (RuntimeException invalid) {
            // An external app can send malformed parcelables. Do not log the payload.
        } finally {
            finish();
        }
    }

    @SuppressWarnings("deprecation")
    private static Draft read(Intent share) {
        if (!Intent.ACTION_SEND.equals(share.getAction()) || !"text/plain".equals(share.getType())
                || share.getData() != null || share.getSelector() != null
                || share.hasExtra(Intent.EXTRA_STREAM) || share.hasExtra(Intent.EXTRA_HTML_TEXT)
                || (share.getFlags() & (Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION
                    | Intent.FLAG_GRANT_PREFIX_URI_PERMISSION | Intent.FLAG_GRANT_WRITE_URI_PERMISSION)) != 0) {
            return null;
        }
        // Reject non-strings without Bundle's type-mismatch logging.
        Bundle extras = share.getExtras();
        Object value = extras == null ? null : extras.get(Intent.EXTRA_TEXT);
        if (!(value instanceof String)) return null;
        String text = (String) value;
        // Android can mirror EXTRA_TEXT into ClipData with the read flag. Never
        // resolve a URI or coerce another item into text.
        ClipData clips = share.getClipData();
        if (clips != null) {
            if (clips.getItemCount() != 1) return null;
            ClipData.Item item = clips.getItemAt(0);
            if (item.getUri() != null || item.getIntent() != null || item.getHtmlText() != null
                    || !text.equals(item.getText())) return null;
        }
        return Draft.from(text, SystemClock.elapsedRealtime());
    }

    @SuppressWarnings("deprecation")
    static Draft take(Intent intent) {
        if (pending == null || intent == null || !HANDOFF.equals(intent.getAction())) return null;
        try {
            Bundle extras = intent.getExtras();
            if (extras == null || !ticket.equals(extras.get("ticket"))) return null;
        } catch (RuntimeException invalid) {
            return null;
        }
        Draft result = pending;
        pending = null;
        ticket = null;
        return result;
    }

    private static void discardPending() {
        if (pending != null) pending.clear();
        pending = null;
        ticket = null;
    }

    static final class Draft {
        final long expiresAt;
        private String text;
        private String request;
        private boolean delivering;

        private Draft(String text, long now) {
            this.text = text;
            expiresAt = now + 120_000;
        }

        static Draft from(String input, long now) {
            if (input == null || input.length() > 8192) return null;
            String text = input.replace("\r\n", "\n");
            if (text.length() > 4096) return null;
            boolean visible = false;
            for (int i = 0; i < text.length();) {
                int c = text.codePointAt(i);
                if ((c != '\n' && Character.isISOControl(c)) || (c >= 0xd800 && c <= 0xdfff)
                        || c == 0x061c || c == 0x200e || c == 0x200f
                        || (c >= 0x2028 && c <= 0x202e) || (c >= 0x2066 && c <= 0x2069)) return null;
                if (!Character.isWhitespace(c) && !Character.isSpaceChar(c)
                        && Character.getType(c) != Character.FORMAT) visible = true;
                i += Character.charCount(c);
            }
            return visible ? new Draft(text, now) : null;
        }

        String begin(long now) {
            if (text == null || request != null || now >= expiresAt) return null;
            request = UUID.randomUUID().toString().replace("-", "");
            return request;
        }

        String afterCheck(String id, boolean approved, long now) {
            if (!approved || request == null || !request.equals(id)
                    || delivering || now >= expiresAt) return null;
            delivering = true;
            return text;
        }

        void declined(String id) {
            if (request != null && request.equals(id)) {
                request = null;
                delivering = false;
            }
        }

        void clear() {
            text = null;
            request = null;
        }
    }
}
