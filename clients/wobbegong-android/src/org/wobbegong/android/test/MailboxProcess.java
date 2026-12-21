package org.wobbegong.android.test;

import android.content.Context;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InterruptedIOException;
import java.io.OutputStream;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.concurrent.CancellationException;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/** One worker-thread request. Cancellation is permanent, including during start(). */
final class MailboxProcess {
    private static final Object PROFILE = new Object();
    private static final int SOCKET_TIMEOUT_MS = 4_000;
    private final boolean saveSealed;
    private FutureTask<String> task;
    private volatile boolean cancelled;
    private Process running;
    private Socket connection;

    interface WifiSocket {
        Socket open() throws IOException;
    }

    MailboxProcess() { this(false); }

    MailboxProcess(boolean saveSealed) { this.saveSealed = saveSealed; }

    String childMode(boolean targetMode) {
        if (targetMode) return "--mailbox-target";
        return saveSealed ? "--mailbox-copy-pipe" : "--mailbox-pipe";
    }

    static boolean validTarget(String value) {
        return value != null && value.length() == 64 && value.matches("[0-9a-f]{64}");
    }

    String parseResult(boolean targetMode, byte[] bytes) {
        if (bytes == null || bytes.length < 2 || bytes.length > 65
                || bytes[bytes.length - 1] != '\n') return null;
        String value = new String(bytes, 0, bytes.length - 1, StandardCharsets.US_ASCII);
        if (targetMode) return validTarget(value) ? value : null;
        return "waiting".equals(value) || "empty".equals(value)
            || (saveSealed && "copied".equals(value)) ? value : null;
    }

    String target(Context context) {
        return request(context, null, null);
    }

    String check(Context context, String approvedTarget, WifiSocket wifi) {
        if (wifi == null || !validTarget(approvedTarget)) return null;
        return request(context, approvedTarget, wifi);
    }

    // Only the native worker calls this after the Activity cancels any
    // in-flight check. Wait for the stopped profile's lease to be released.
    static void awaitProfile() {
        synchronized (PROFILE) { /* Check has exited or will see cancellation. */ }
    }

    void cancel() {
        Process child;
        Socket socket;
        FutureTask<String> work;
        synchronized (this) {
            if (cancelled) return;
            cancelled = true;
            child = running;
            socket = connection;
            work = task;
        }
        if (work != null) work.cancel(true);
        // Java interruption alone cannot wake a blocked pipe or socket write.
        // Close both off the main thread, including during connect().
        if (socket != null || child != null) new Thread(() -> {
            try {
                if (socket != null) socket.close();
            } catch (IOException ignored) {
                // The worker may already have closed the connection.
            } finally {
                if (child != null) child.destroyForcibly();
            }
        }, "Wobbegong mailbox stop").start();
    }

    private String request(Context context, String approvedTarget, WifiSocket wifi) {
        // One deadline covers startup, both directions of the pipe, network
        // I/O and process exit. The worker keeps the profile lease until cleanup.
        FutureTask<String> work = new FutureTask<>(() -> {
            if (wifi == null) return runChild(context, null, null);
            synchronized (PROFILE) {
                return runChild(context, approvedTarget, wifi);
            }
        });
        synchronized (this) {
            if (task != null || cancelled || Thread.currentThread().isInterrupted()) return null;
            task = work;
        }
        try {
            new Thread(work, "Wobbegong mailbox pipe").start();
            return work.get(10, TimeUnit.SECONDS);
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
        } catch (CancellationException | ExecutionException | TimeoutException unavailable) {
            // An interrupted check says nothing about the contents of a mailbox.
        } finally {
            if (!work.isDone()) cancel();
        }
        return null;
    }

    private String runChild(Context context, String approvedTarget, WifiSocket wifi) {
        boolean targetMode = wifi == null;
        Process child = null;
        try {
            File library = new File(context.getApplicationInfo().nativeLibraryDir);
            File storage = context.getNoBackupFilesDir();
            File files = context.getFilesDir();
            if (!library.isAbsolute() || !storage.isAbsolute() || !files.isAbsolute()
                    || cancelled || Thread.currentThread().isInterrupted()) return null;
            child = new ProcessBuilder(new File(library, "libwobbegong.so").getAbsolutePath(),
                new File(storage, "vault").getAbsolutePath(),
                childMode(targetMode))
                .directory(files)
                .redirectError(new File("/dev/null"))
                .start();
            synchronized (this) {
                if (cancelled) return null; // finally stops a child launched during cancellation
                running = child;
            }
            try (DataInputStream output = new DataInputStream(child.getInputStream())) {
                try (OutputStream input = child.getOutputStream()) {
                    if (!targetMode) exchange(approvedTarget, wifi, output, input);
                }
                if (cancelled || child.waitFor() != 0) return null;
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

    private void checkActive() throws InterruptedIOException {
        if (cancelled || Thread.currentThread().isInterrupted()) throw new InterruptedIOException();
    }

    private static InetSocketAddress readEndpoint(DataInputStream child) throws IOException {
        if (child.readInt() != 0x574d4231) throw new IOException(); // WMB1
        int family = child.readUnsignedByte();
        if (family != 4 && family != 6) throw new IOException();
        byte[] raw = new byte[family == 4 ? 4 : 16];
        child.readFully(raw);
        int port = child.readUnsignedShort();
        InetAddress address = InetAddress.getByAddress(raw);
        // Refuse mapped IPv4 addresses in IPv6 headers, link-local addresses
        // and names. Constructing the endpoint from bytes requires no DNS.
        boolean local = family == 4
            ? address.isLoopbackAddress() || address.isSiteLocalAddress()
            : address instanceof Inet6Address && (address.isLoopbackAddress() || (raw[0] & 0xfe) == 0xfc);
        if (!local || port == 0) throw new IOException();
        return new InetSocketAddress(address, port);
    }

    private void copyFrame(DataInputStream from, DataOutputStream to) throws IOException {
        checkActive();
        int size = from.readInt();
        if (size != 1024 && size != 4096 && size != 16384 && size != 65536 && size != 131072) {
            throw new IOException();
        }
        byte[] payload = new byte[size];
        from.readFully(payload);
        checkActive();
        to.writeInt(size);
        to.write(payload);
        to.flush();
    }

    void exchange(String target, WifiSocket wifi, DataInputStream child, OutputStream input) throws IOException {
        checkActive();
        if (!validTarget(target)) throw new IOException();
        DataOutputStream toChild = new DataOutputStream(input);
        toChild.writeBytes(target);
        toChild.writeByte('\n');
        toChild.flush();
        InetSocketAddress endpoint = readEndpoint(child);
        checkActive();
        try (Socket socket = wifi.open()) {
            synchronized (this) {
                checkActive();
                connection = socket;
            }
            socket.setSoTimeout(SOCKET_TIMEOUT_MS);
            socket.connect(endpoint, SOCKET_TIMEOUT_MS);
            DataInputStream fromRouter = new DataInputStream(socket.getInputStream());
            DataOutputStream toRouter = new DataOutputStream(socket.getOutputStream());
            for (int round = 0; round < 2; round++) {
                copyFrame(child, toRouter);
                copyFrame(fromRouter, toChild);
            }
        } finally {
            synchronized (this) { connection = null; }
        }
    }
}
