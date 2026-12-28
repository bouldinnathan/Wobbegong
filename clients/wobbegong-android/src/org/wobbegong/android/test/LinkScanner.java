package org.wobbegong.android.test;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.Context;
import android.graphics.ImageFormat;
import android.hardware.camera2.CameraAccessException;
import android.hardware.camera2.CameraCaptureSession;
import android.hardware.camera2.CameraCharacteristics;
import android.hardware.camera2.CameraDevice;
import android.hardware.camera2.CameraManager;
import android.hardware.camera2.CaptureRequest;
import android.hardware.camera2.params.StreamConfigurationMap;
import android.media.Image;
import android.media.ImageReader;
import android.os.Handler;
import android.os.HandlerThread;
import android.os.Looper;
import android.os.SystemClock;
import android.util.Size;
import android.view.Surface;
import android.view.SurfaceHolder;
import android.view.SurfaceView;
import android.view.WindowManager;
import android.widget.Toast;
import com.google.zxing.BinaryBitmap;
import com.google.zxing.DecodeHintType;
import com.google.zxing.PlanarYUVLuminanceSource;
import com.google.zxing.ReaderException;
import com.google.zxing.common.HybridBinarizer;
import com.google.zxing.qrcode.QRCodeReader;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.Collections;
import java.util.Locale;
import java.util.function.Consumer;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.wobbegong.android.test.MainActivity.NativeRequest;

/** One foreground-only preview. Camera frames never enter the WebView or engine. */
final class LinkScanner implements SurfaceHolder.Callback {
    private static final Pattern DEVICE_REQUEST = Pattern.compile("WBG-REQUEST-1:[A-Za-z0-9_-]{181}[AQgw]");
    private static final Pattern DEVICE_ID = Pattern.compile("WBG-LINK-DEVICE-1:[0-9a-f]{64}");
    private static final Pattern UPDATE_REQUEST = Pattern.compile("WBG-HISTORY-2:[A-Za-z0-9_-]{224}");
    private static final Pattern CATCHUP = Pattern.compile("WBG-CATCHUP-1:[A-Za-z0-9_-]{266}[AEIMQUYcgkosw048]");
    private static final Pattern SHARED_CHATS = Pattern.compile("WBG-SHARED-CHATS-1:[A-Za-z0-9_-]{224}");
    private static final Pattern APPROVAL = Pattern.compile("WBG-APPROVAL-2:[A-Za-z0-9_-]{171}\\.[A-Za-z0-9_-]{43}");
    private static final Pattern NOTICE = Pattern.compile("WBG-REVOKED-1:[A-Za-z0-9_-]{171}");
    private static final String PUBLIC_ID = "WBG0:[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]";
    private static final Pattern ACCOUNT = Pattern.compile("WBG-LINK-ACCOUNT-1:" + PUBLIC_ID);
    private static final Pattern CONTACT = Pattern.compile("WBG-INBOX-CONTACT-1:" + PUBLIC_ID);
    private static final String CONTACTS_PREFIX = "WBG-INBOX-CONTACTS-1:";
    private static final Pattern CONTACTS = Pattern.compile(CONTACTS_PREFIX + PUBLIC_ID + "(?:," + PUBLIC_ID + "){1,3}");
    private static final String FIND_PREFIX = "WBG-FIND-CONTACTS-1:";
    private static final Pattern FIND = Pattern.compile(FIND_PREFIX + PUBLIC_ID + "(?:," + PUBLIC_ID + "){0,3}");
    private static final Pattern ROUTER = Pattern.compile(
        "(0|[1-9][0-9]{0,2})\\.(0|[1-9][0-9]{0,2})\\.(0|[1-9][0-9]{0,2})\\.(0|[1-9][0-9]{0,2})"
        + ":([1-9][0-9]{0,4})#(?!A{43}$)[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]");
    private final Activity activity;
    private final NativeRequest request;
    private final CopyScan copy;
    private final Consumer<String> receive;
    private final Handler main = new Handler(Looper.getMainLooper());
    private final HandlerThread worker = new HandlerThread("Link QR");
    private final Runnable timeout = () -> fail("Scan timed out. Try again or paste the code.");
    private AlertDialog dialog;
    private CameraDevice camera;
    private ImageReader reader;
    private volatile boolean closed;
    private volatile long nextFrame;

    LinkScanner(Activity activity, NativeRequest request, Consumer<String> receive) {
        this.activity = activity;
        this.request = request;
        this.copy = CopyScan.forRequest(request);
        this.receive = receive;
    }

    // No DNS or network access. The engine still enforces the router policy and grant.
    private static boolean routerInvitation(String text) {
        Matcher m = ROUTER.matcher(text);
        if (!m.matches() || Integer.parseInt(m.group(5)) > 65535) return false;
        int a = Integer.parseInt(m.group(1)), b = Integer.parseInt(m.group(2));
        int c = Integer.parseInt(m.group(3)), d = Integer.parseInt(m.group(4));
        return b <= 255 && c <= 255 && d <= 255 && (a == 10 || (a == 172 && b >= 16 && b <= 31)
            || (a == 192 && b == 168) || (a == 127 && b == 0 && c == 0 && d == 1));
    }

    // Only a syntactic filter. Signed codes still require vault verification.
    static boolean matches(String text, NativeRequest request) {
        boolean history = request == NativeRequest.UPDATE_REQUEST || request == NativeRequest.SHARE_REQUEST;
        if (text == null || text.length() > (history ? 300 : 256)) return false;
        switch (request) {
            case DEVICE_REQUEST: return DEVICE_REQUEST.matcher(text).matches();
            case DEVICE_ID: return DEVICE_ID.matcher(text).matches();
            case UPDATE_REQUEST: return UPDATE_REQUEST.matcher(text).matches() || CATCHUP.matcher(text).matches();
            case SHARE_REQUEST: return SHARED_CHATS.matcher(text).matches() || CATCHUP.matcher(text).matches();
            case APPROVAL: return APPROVAL.matcher(text).matches();
            case REVOCATION: return NOTICE.matcher(text).matches();
            case ACCOUNT: return ACCOUNT.matcher(text).matches();
            case CONTACT:
                if (CONTACT.matcher(text).matches()) return true;
                boolean search = FIND.matcher(text).matches();
                if (!search && !CONTACTS.matcher(text).matches()) return false;
                java.util.Set<String> ids = new java.util.HashSet<>();
                for (String id : text.substring((search ? FIND_PREFIX : CONTACTS_PREFIX).length()).split(","))
                    if (!ids.add(id)) return false;
                return true;
            case ROUTER: return routerInvitation(text);
            default: return false;
        }
    }

    // One foreground scan owns all parts. The digest catches mixed
    // scans. Only the vault can authorize the completed encrypted copy.
    static final class CopyScan {
        private final String prefix;
        private final Pattern single;
        private final Pattern part;
        private String[] parts = new String[0];
        private String id;

        static CopyScan forRequest(NativeRequest action) {
            switch (action) {
                case COPY: return new CopyScan("WBG-HISTORY-COPY-2:", "HISTORY");
                case INBOX_REQUEST: return new CopyScan("WBG-INBOX-REQUEST-1:", "INBOX");
                case INBOX_APPROVAL: return new CopyScan("WBG-INBOX-APPROVAL-1:", "INBOX-APPROVAL");
                case INBOX_CONFIRMATION: return new CopyScan("WBG-INBOX-CONFIRMATION-1:", "INBOX-CONFIRMATION");
                case INBOX_STOP: return new CopyScan("WBG-INBOX-STOP-1:", "INBOX-STOP");
                case OFFLINE_REQUEST: return new CopyScan("WBG-OFFLINE-REQUEST-1:", "OFFLINE-REQUEST");
                case OFFLINE_APPROVAL: return new CopyScan("WBG-OFFLINE-APPROVAL-1:", "OFFLINE-APPROVAL");
                case OFFLINE_TEXT: return new CopyScan("WBG-OFFLINE-TEXT-1:", "OFFLINE-TEXT");
                default: return null;
            }
        }

        private CopyScan(String prefix, String kind) {
            this.prefix = prefix;
            single = Pattern.compile(prefix + "[A-Za-z0-9_-]{1365}[AQgw]");
            part = Pattern.compile("WBG-" + kind + "-PART-" + (kind.startsWith("INBOX") ? "(1)" : "([12])")
                + ":([a-f0-9]{64}):([1-9]|1[0-6]):([A-Za-z0-9_-]{1356,1366})");
        }

        void clear() {
            parts = new String[0];
            id = null;
        }

        int count() { return parts.length; }

        int missing() {
            if (id == null) return 1;
            for (int i = 0; i < parts.length; i++) if (parts[i] == null) return i + 1;
            return 0;
        }

        String accept(String code) {
            if (code == null || code.length() > 1500) throw new IllegalArgumentException();
            if (id == null && single.matcher(code).matches()) return code;
            Matcher frame = part.matcher(code);
            if (!frame.matches()) throw new IllegalArgumentException();
            int count = "1".equals(frame.group(1)) ? 4 : 16;
            int index = Integer.parseInt(frame.group(3)) - 1;
            String text = frame.group(4);
            int lastLength = count == 4 ? 1364 : 1356;
            if (index >= count || text.length() != (index == count - 1 ? lastLength : 1366))
                throw new IllegalArgumentException();
            if (id == null) {
                parts = new String[count];
                id = frame.group(2);
            } else if (parts.length != count || !id.equals(frame.group(2)) ||
                    (parts[index] != null && !text.equals(parts[index]))) {
                throw new IllegalArgumentException();
            }
            parts[index] = text;
            if (missing() != 0) return null;
            String sealed = prefix + String.join("", parts);
            try {
                byte[] hash = MessageDigest.getInstance("SHA-256").digest(sealed.getBytes(StandardCharsets.US_ASCII));
                String digest = String.format(Locale.ROOT, "%064x", new java.math.BigInteger(1, hash));
                if (!digest.equals(id)) throw new IllegalArgumentException();
            } catch (NoSuchAlgorithmException unavailable) {
                throw new IllegalArgumentException(unavailable);
            }
            return sealed;
        }
    }

    static String decode(byte[] luminance, int width, int height) {
        if (width < 128 || height < 128 || width > 1280 || height > 1280
                || luminance == null || luminance.length != width * height) return null;
        try {
            PlanarYUVLuminanceSource source = new PlanarYUVLuminanceSource(
                luminance, width, height, 0, 0, width, height, false);
            BinaryBitmap image = new BinaryBitmap(new HybridBinarizer(source));
            QRCodeReader qr = new QRCodeReader();
            try {
                return qr.decode(image).getText();
            } catch (ReaderException missed) {
                // A dense, square-on desktop QR can confuse finder detection.
                // Also try sampling its full unobstructed grid directly.
                return qr.decode(image, Collections.singletonMap(DecodeHintType.PURE_BARCODE, true)).getText();
            }
        } catch (ReaderException | RuntimeException unreadable) {
            return null;
        }
    }

    void show() {
        SurfaceView preview = new SurfaceView(activity);
        preview.setMinimumHeight((int) (260 * activity.getResources().getDisplayMetrics().density));
        preview.setSecure(true);
        preview.getHolder().addCallback(this);
        dialog = new AlertDialog.Builder(activity)
            .setTitle(request == NativeRequest.COPY ? "Scan encrypted copy"
                : request == NativeRequest.INBOX_REQUEST ? "Scan inbox request"
                : request == NativeRequest.INBOX_APPROVAL ? "Scan inbox approval"
                : request == NativeRequest.INBOX_CONFIRMATION ? "Scan renewal confirmation"
                : request == NativeRequest.INBOX_STOP ? "Scan stop notice"
                : request == NativeRequest.DEVICE_REQUEST ? "Scan device request"
                : request == NativeRequest.DEVICE_ID ? "Scan device ID"
                : request == NativeRequest.UPDATE_REQUEST ? "Scan update request"
                : request == NativeRequest.SHARE_REQUEST ? "Scan history sync request"
                : request == NativeRequest.ROUTER ? "Scan router invitation"
                : request == NativeRequest.ACCOUNT ? "Scan original account ID"
                : request == NativeRequest.CONTACT ? "Scan contact IDs"
                : request == NativeRequest.OFFLINE_REQUEST ? "Scan offline request"
                : request == NativeRequest.OFFLINE_APPROVAL ? "Scan offline approval"
                : request == NativeRequest.OFFLINE_TEXT ? "Scan offline text"
                : request == NativeRequest.REVOCATION ? "Scan revocation" : "Scan approval")
            .setMessage(request == NativeRequest.DEVICE_REQUEST
                ? "Scan the request on the new device you control. You’ll check its ID separately."
                : request == NativeRequest.DEVICE_ID
                ? "Open Show device ID separately on the other device. Never use a forwarded image."
                : request == NativeRequest.UPDATE_REQUEST
                ? "Scan a one-time update or catch-up request on the linked device. Check its ID before sharing."
                : request == NativeRequest.SHARE_REQUEST
                ? "Scan the history request on your linked device. Review the selected chats before allowing ongoing sync."
                : request == NativeRequest.INBOX_REQUEST
                ? "On the linked device, show the inbox request QR codes and play the parts automatically."
                : request == NativeRequest.INBOX_APPROVAL
                ? "Ask your contact to show the inbox approval on their original device. Check the linked device ID before accepting."
                : request == NativeRequest.INBOX_CONFIRMATION
                ? "Scan the confirmation on your contact’s device after they accept the renewal. Check the chat and router before finishing."
                : request == NativeRequest.INBOX_STOP
                ? "Scan the stop notice on your contact’s device. You’ll review the chat before closing this inbox."
                : request == NativeRequest.ACCOUNT
                ? "Scan Show account ID on the original device you unlocked. Never use a forwarded image."
                : request == NativeRequest.CONTACT
                ? "Show the QR on your original device and compare each full ID. Use search codes only in Find a saved conversation."
                : copy != null && request != NativeRequest.COPY
                ? "Keep the other phone’s code in view while it plays all parts. Check the contact and device before confirming."
                : "Center the full QR code from the original device. You’ll review it before confirming.")
            .setView(preview)
            .setNegativeButton("Cancel", null)
            .create();
        dialog.setOnDismissListener(ignored -> close());
        dialog.getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        worker.start();
        main.postDelayed(timeout, 45000);
        dialog.show();
    }

    boolean active() {
        return !closed;
    }

    void close() {
        if (closed) return;
        closed = true;
        if (copy != null) copy.clear();
        main.removeCallbacks(timeout);
        if (camera != null) camera.close();
        // Finish any in-flight luminance read before releasing its buffers.
        if (reader != null) {
            reader.setOnImageAvailableListener(null, null);
            new Handler(worker.getLooper()).post(reader::close);
        }
        worker.quitSafely();
        if (dialog != null) dialog.dismiss();
    }

    private void fail(String explanation) {
        if (closed) return;
        close();
        Toast.makeText(activity, explanation, Toast.LENGTH_LONG).show();
    }

    private void unavailable() {
        fail("Camera unavailable. You can still paste the code.");
    }

    @Override public void surfaceDestroyed(SurfaceHolder holder) { close(); }
    @Override public void surfaceChanged(SurfaceHolder holder, int format, int width, int height) {}

    @Override public void surfaceCreated(SurfaceHolder holder) {
        if (closed) return;
        CameraManager manager = activity.getSystemService(CameraManager.class);
        try {
            for (String id : manager.getCameraIdList()) {
                CameraCharacteristics info = manager.getCameraCharacteristics(id);
                if (!Integer.valueOf(CameraCharacteristics.LENS_FACING_BACK).equals(
                        info.get(CameraCharacteristics.LENS_FACING))) continue;
                StreamConfigurationMap formats = info.get(CameraCharacteristics.SCALER_STREAM_CONFIGURATION_MAP);
                if (formats == null) continue;
                Size size = previewSize(formats);
                if (size == null) continue;
                holder.setFixedSize(size.getWidth(), size.getHeight());
                reader = ImageReader.newInstance(size.getWidth(), size.getHeight(), ImageFormat.YUV_420_888, 3);
                reader.setOnImageAvailableListener(this::frame, new Handler(worker.getLooper()));
                manager.openCamera(id, new CameraDevice.StateCallback() {
                    @Override public void onOpened(CameraDevice device) {
                        if (closed) { device.close(); return; }
                        camera = device;
                        startPreview(holder.getSurface());
                    }
                    @Override public void onDisconnected(CameraDevice device) { device.close(); unavailable(); }
                    @Override public void onError(CameraDevice device, int error) { device.close(); unavailable(); }
                }, main);
                return;
            }
        } catch (CameraAccessException | RuntimeException ignored) { /* Permission or device changed. */ }
        unavailable();
    }

    private static Size previewSize(StreamConfigurationMap formats) {
        Size[] preview = formats.getOutputSizes(SurfaceHolder.class);
        Size[] yuv = formats.getOutputSizes(ImageFormat.YUV_420_888);
        if (preview == null || yuv == null) return null;
        Size best = null;
        for (Size size : yuv) {
            int w = size.getWidth(), h = size.getHeight();
            if (w > 1280 || h > 960 || w < 320 || h < 240 || !Arrays.asList(preview).contains(size)) continue;
            if (best == null || w * h > best.getWidth() * best.getHeight()) best = size;
        }
        return best;
    }

    private void startPreview(Surface preview) {
        try {
            CaptureRequest.Builder builder = camera.createCaptureRequest(CameraDevice.TEMPLATE_PREVIEW);
            builder.addTarget(preview);
            builder.addTarget(reader.getSurface());
            camera.createCaptureSession(Arrays.asList(preview, reader.getSurface()),
                new CameraCaptureSession.StateCallback() {
                    @Override public void onConfigured(CameraCaptureSession session) {
                        if (closed) { session.close(); return; }
                        try {
                            session.setRepeatingRequest(builder.build(), null, main);
                        } catch (CameraAccessException | RuntimeException error) { unavailable(); }
                    }
                    @Override public void onConfigureFailed(CameraCaptureSession session) { unavailable(); }
                }, main);
        } catch (CameraAccessException | RuntimeException error) { unavailable(); }
    }

    private void frame(ImageReader source) {
        if (closed) return;
        try (Image image = source.acquireLatestImage()) {
            long now = SystemClock.elapsedRealtime();
            if (image == null || now < nextFrame) return;
            nextFrame = now + 250;
            int w = image.getWidth(), h = image.getHeight();
            Image.Plane y = image.getPlanes()[0];
            if (y.getPixelStride() != 1 || y.getRowStride() < w) return;
            ByteBuffer input = y.getBuffer().slice();
            byte[] pixels = new byte[w * h];
            String code;
            try {
                for (int row = 0; row < h; row++) {
                    input.position(row * y.getRowStride());
                    input.get(pixels, row * w, w);
                }
                code = decode(pixels, w, h);
            } finally {
                Arrays.fill(pixels, (byte) 0);
            }
            if (code != null && !closed) main.post(() -> onCode(code));
        } catch (RuntimeException ignored) { /* A stopped preview may already have closed its reader. */ }
    }

    private void onCode(String code) {
        if (closed) return;
        if (copy != null) {
            try {
                code = copy.accept(code);
            } catch (IllegalArgumentException invalid) {
                fail(request == NativeRequest.INBOX_REQUEST
                    ? "Use QR codes from one inbox request. Start again or paste the entire request."
                    : request == NativeRequest.INBOX_APPROVAL
                    ? "Use QR codes from one inbox approval. Start again or paste the entire approval."
                    : request == NativeRequest.INBOX_CONFIRMATION
                    ? "Use one renewal confirmation from your contact. Start again or paste the entire confirmation."
                    : request == NativeRequest.INBOX_STOP
                    ? "Use one inbox stop notice from your contact. Start again or paste the entire notice."
                    : request != NativeRequest.COPY
                    ? "Use all parts of one matching offline code. Start again or paste the entire code."
                    : "Use QR codes from one encrypted copy. Start again or paste the entire code.");
                return;
            }
            if (code == null) {
                dialog.setMessage("Waiting for part " + copy.missing() + " of " + copy.count()
                    + ". Keep scanning or show that part on the other device.");
                return;
            }
        } else if (!matches(code, request)) {
            fail(request == NativeRequest.ACCOUNT ? "Expected the separate account ID QR code."
                : request == NativeRequest.CONTACT ? "Expected the contact ID code from My devices."
                : request == NativeRequest.DEVICE_REQUEST ? "Expected a device request QR code."
                : request == NativeRequest.DEVICE_ID ? "Expected the separate device ID QR code."
                : request == NativeRequest.UPDATE_REQUEST ? "Expected a one-time update or catch-up QR code."
                : request == NativeRequest.SHARE_REQUEST ? "Expected a single or multiple chat history request."
                : request == NativeRequest.ROUTER ? "Expected a router address and public key."
                : request == NativeRequest.REVOCATION ? "Expected a revocation QR code." : "Expected an approval QR code.");
            return;
        }
        close();
        receive.accept(code);
    }
}
