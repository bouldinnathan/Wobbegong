package org.wobbegong.android.test;

import android.content.Context;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.concurrent.TimeUnit;

/** One worker-thread request. Cancellation is permanent, including during start(). */
final class MailboxProcess {
    private static final Object PROFILE = new Object();
    private boolean used;
    private volatile boolean cancelled;
    private Process running;

    static boolean validTarget(String value) {
        return value != null && value.length() == 64 && value.matches("[0-9a-f]{64}");
    }

    static String parseResult(boolean targetMode, byte[] bytes) {
        if (bytes == null || bytes.length < 2 || bytes.length > 65
                || bytes[bytes.length - 1] != '\n') return null;
        String value = new String(bytes, 0, bytes.length - 1, StandardCharsets.US_ASCII);
        if (targetMode) return validTarget(value) ? value : null;
        return "waiting".equals(value) || "empty".equals(value) ? value : null;
    }

    String target(Context context) {
        return request(context, true, null);
    }

    String check(Context context, String approvedTarget) {
        synchronized (PROFILE) {
            return request(context, false, approvedTarget);
        }
    }

    // Only the native worker calls this after the Activity cancels any
    // in-flight check. Wait for the stopped profile's lease to be released.
    static void awaitProfile() {
        synchronized (PROFILE) { /* Check has exited or will see cancellation. */ }
    }

    void cancel() {
        Process child;
        synchronized (this) {
            if (cancelled) return;
            cancelled = true;
            child = running;
        }
        // Process cleanup can close pipes. Keep it off the main thread.
        if (child != null) new Thread(child::destroyForcibly, "Wobbegong mailbox stop").start();
    }

    private String request(Context context, boolean targetMode, String approvedTarget) {
        synchronized (this) {
            if (used || cancelled) return null;
            used = true;
        }
        if (!targetMode && !validTarget(approvedTarget)) return null;
        Process child = null;
        try {
            File library = new File(context.getApplicationInfo().nativeLibraryDir);
            File storage = context.getNoBackupFilesDir();
            File files = context.getFilesDir();
            if (!library.isAbsolute() || !storage.isAbsolute() || !files.isAbsolute()
                    || cancelled || Thread.currentThread().isInterrupted()) return null;
            child = new ProcessBuilder(new File(library, "libwobbegong.so").getAbsolutePath(),
                new File(storage, "vault").getAbsolutePath(),
                targetMode ? "--mailbox-target" : "--mailbox-check")
                .directory(files)
                .redirectError(new File("/dev/null"))
                .start();
            synchronized (this) {
                if (cancelled) return null; // finally stops a child launched during cancellation
                running = child;
            }
            try (OutputStream input = child.getOutputStream()) {
                if (!targetMode && !cancelled) {
                    input.write(approvedTarget.getBytes(StandardCharsets.US_ASCII));
                    input.write('\n');
                }
            }
            // The native check has an eight-second deadline. Its one short line
            // fits in the pipe. A child flooding stdout also hits this deadline.
            if (!child.waitFor(10, TimeUnit.SECONDS) || cancelled || child.exitValue() != 0) {
                return null;
            }
            try (InputStream output = child.getInputStream()) {
                byte[] buffer = new byte[66]; // 64 hex digits, LF, one overflow byte
                int length = 0;
                while (length < buffer.length) {
                    int n = output.read(buffer, length, buffer.length - length);
                    if (n < 0) break;
                    if (n == 0) return null;
                    length += n;
                }
                return cancelled ? null : parseResult(targetMode, Arrays.copyOf(buffer, length));
            }
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            return null;
        } catch (IOException | RuntimeException unavailable) {
            return null;
        } finally {
            if (child != null && child.isAlive()) {
                child.destroyForcibly();
                try { child.waitFor(1, TimeUnit.SECONDS); }
                catch (InterruptedException stop) { Thread.currentThread().interrupt(); }
            }
            synchronized (this) {
                running = null;
            }
        }
    }
}
