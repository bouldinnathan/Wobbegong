package org.wobbegong.android.test;

import android.app.Activity;
import android.app.AlertDialog;
import android.net.ConnectivityManager;
import android.net.LinkAddress;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.os.Handler;
import android.os.Looper;
import android.os.ParcelFileDescriptor;
import android.os.SystemClock;
import android.system.ErrnoException;
import android.system.Os;
import android.system.OsConstants;
import android.view.WindowManager;
import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.SocketTimeoutException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.function.BiConsumer;
import java.util.function.Consumer;
import java.util.function.LongConsumer;

/** One foreground LAN query. A reply is an address suggestion, never a router approval. */
final class WifiRouterScan {
    private static final byte[] MAGIC = "WBGLAN01".getBytes(StandardCharsets.US_ASCII);
    private static final int PORT = 19410;
    private static final int SIZE = 26;
    private final Activity activity;
    private final Handler main = new Handler(Looper.getMainLooper());
    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private Scan active;

    WifiRouterScan(Activity activity) {
        this.activity = activity;
    }

    static boolean eligible(boolean wifi, boolean cellular, boolean vpn, boolean notVpn) {
        return wifi && !cellular && !vpn && notVpn;
    }

    private static boolean eligible(NetworkCapabilities caps) {
        return caps != null && eligible(caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI),
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR),
            caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN),
            caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN))
            && !caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)
            && !caps.hasTransport(NetworkCapabilities.TRANSPORT_BLUETOOTH);
    }

    private static int ipv4(InetAddress address) {
        return ByteBuffer.wrap(address.getAddress()).getInt();
    }

    static boolean usable(InetAddress local, int prefixLength) {
        if (!(local instanceof Inet4Address) || !local.isSiteLocalAddress()) return false;
        int first = local.getAddress()[0] & 255;
        int minimum = first == 10 ? 8 : first == 172 ? 12 : 16;
        if (prefixLength < minimum || prefixLength > 30) return false;
        int hosts = -1 >>> prefixLength;
        int host = ipv4(local) & hosts;
        return host != 0 && host != hosts;
    }

    private static LinkAddress singleAddress(LinkProperties link) {
        if (link == null || link.getInterfaceName() == null
                || !link.getInterfaceName().matches("[a-zA-Z0-9_.-]{1,15}")) return null;
        LinkAddress found = null;
        for (LinkAddress candidate : link.getLinkAddresses()) {
            if (!(candidate.getAddress() instanceof Inet4Address)) continue;
            if (found != null || !usable(candidate.getAddress(), candidate.getPrefixLength())) return null;
            found = candidate;
        }
        return found;
    }

    static byte[] query(byte[] challenge) {
        if (challenge == null || challenge.length != 16) throw new IllegalArgumentException();
        return ByteBuffer.allocate(SIZE).put(MAGIC).put(challenge).array();
    }

    static String hint(byte[] request, byte[] reply, int length, InetAddress sender, int sourcePort,
                       InetAddress local, int prefixLength) {
        if (length != SIZE || request == null || request.length != SIZE
                || reply == null || reply.length < SIZE || sourcePort != PORT
                || !usable(local, prefixLength) || !usable(sender, prefixLength) || local.equals(sender)
                || ((ipv4(sender) ^ ipv4(local)) >>> (32 - prefixLength)) != 0) return null;
        for (int i = 0; i < SIZE - 2; i++) {
            if (reply[i] != request[i]) return null;
        }
        int port = ((reply[24] & 255) << 8) | (reply[25] & 255);
        return port == 0 ? null : sender.getHostAddress() + ":" + port;
    }

    void start(Consumer<Runnable> confirmCurrent, BiConsumer<String, List<String>> result) {
        if (active != null) active.results.replaceSuggestions();
        if (active != null || worker.isShutdown()) {
            result.accept("cancelled", Collections.emptyList());
            return;
        }
        try {
            ConnectivityManager cm = activity.getSystemService(ConnectivityManager.class);
            Network network = cm == null ? null : cm.getActiveNetwork();
            LinkProperties link = network == null ? null : cm.getLinkProperties(network);
            LinkAddress address = singleAddress(link);
            if (address != null && eligible(cm.getNetworkCapabilities(network))
                    && network.equals(cm.getActiveNetwork())) {
                active = new Scan(cm, network, link.getInterfaceName(), address, result);
                active.offer(confirmCurrent);
                return;
            }
        } catch (RuntimeException unavailable) {
            if (active != null) {
                active.results.finish("unavailable");
                return;
            }
        }
        result.accept("unavailable", Collections.emptyList());
    }

    void cancel() {
        if (active != null) active.results.finish("cancelled");
    }

    void onDestroy() {
        cancel();
        worker.shutdownNow();
    }

    // Main-thread transitions. Only the worker's cancellation check crosses threads.
    static final class ScanResults {
        private final BiConsumer<String, List<String>> result;
        private final LongConsumer watch;
        private final Runnable release;
        private boolean reviewing;
        private volatile boolean stopped;

        ScanResults(BiConsumer<String, List<String>> result, LongConsumer watch, Runnable release) {
            this.result = result;
            this.watch = watch;
            this.release = release;
        }

        void publish(List<String> hints) {
            if (stopped || reviewing) return;
            if (hints.isEmpty()) {
                finish("ok");
                return;
            }
            // The UDP socket is already closed. Keep observing the original
            // interface for the lifetime of the WebView's address suggestions.
            reviewing = true;
            watch.accept(30000);
            result.accept("ok", hints);
        }

        void replaceSuggestions() {
            if (reviewing) finish("cancelled");
        }

        void finish(String status) {
            if (stopped) return;
            stopped = true;
            release.run();
            result.accept(status, Collections.emptyList());
        }
    }

    private final class Scan extends ConnectivityManager.NetworkCallback {
        final ConnectivityManager cm;
        final Network network;
        final String name;
        final LinkAddress address;
        final ScanResults results;
        final long expires = SystemClock.elapsedRealtime() + 15000;
        final Runnable timeout;
        AlertDialog dialog;
        boolean registered;
        boolean started;
        volatile DatagramSocket socket;

        Scan(ConnectivityManager cm, Network network, String name, LinkAddress address,
             BiConsumer<String, List<String>> result) {
            this.cm = cm;
            this.network = network;
            this.name = name;
            this.address = address;
            results = new ScanResults(result, this::watch, this::release);
            timeout = () -> results.finish("cancelled");
        }

        void watch(long millis) {
            main.removeCallbacks(timeout);
            main.postDelayed(timeout, millis);
        }

        void offer(Consumer<Runnable> confirmCurrent) {
            cm.registerDefaultNetworkCallback(this, main);
            registered = true;
            watch(15000);
            dialog = new AlertDialog.Builder(activity)
                .setTitle("Look for Wobbegong routers on Wi-Fi?")
                .setMessage("Use " + name + " (" + address.getAddress().getHostAddress() + "). "
                    + "Nearby devices can see your local IP and that you use Wobbegong. "
                    + "One broadcast contains a random code and no account details. "
                    + "You decide whether to connect.")
                .setPositiveButton("Search once", (d, which) -> {
                    if (!results.stopped) confirmCurrent.accept(this::begin);
                })
                .setNegativeButton("Cancel", (d, which) -> timeout.run())
                .setOnCancelListener(d -> timeout.run())
                .create();
            dialog.getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
            dialog.show();
        }

        void begin() {
            if (results.stopped || started) return;
            if (SystemClock.elapsedRealtime() >= expires) {
                timeout.run();
                return;
            }
            started = true;
            worker.execute(this::scan);
        }

        void release() {
            if (active != this) return;
            active = null;
            DatagramSocket current = socket;
            if (current != null) current.close();
            main.removeCallbacks(timeout);
            if (dialog != null) dialog.dismiss();
            if (registered) {
                try {
                    cm.unregisterNetworkCallback(this);
                } catch (RuntimeException ignored) {
                    // The network service can disappear while the activity closes.
                }
            }
        }

        void changed() {
            results.finish("changed");
        }

        @Override public void onAvailable(Network other) {
            if (!network.equals(other)) changed();
        }

        @Override public void onLost(Network lost) {
            if (network.equals(lost)) changed();
        }

        @Override public void onCapabilitiesChanged(Network current, NetworkCapabilities caps) {
            if (!network.equals(current) || !eligible(caps)) changed();
        }

        @Override public void onLinkPropertiesChanged(Network current, LinkProperties link) {
            if (!network.equals(current) || !matches(link)) changed();
        }

        private boolean matches(LinkProperties link) {
            return address.equals(singleAddress(link)) && name.equals(link.getInterfaceName());
        }

        private boolean current() {
            try {
                return !results.stopped && network.equals(cm.getActiveNetwork())
                    && eligible(cm.getNetworkCapabilities(network)) && matches(cm.getLinkProperties(network))
                    && network.equals(cm.getActiveNetwork()) && !results.stopped;
            } catch (RuntimeException unavailable) {
                return false;
            }
        }

        private void scan() {
            if (!current()) {
                main.post(this::changed);
                return;
            }
            List<String> hints = new ArrayList<>();
            InetAddress local = address.getAddress();
            // Keep both handles open for the entire scan. Before Android 10
            // fromDatagramSocket shares the socket's original file descriptor.
            try (DatagramSocket udp = new DatagramSocket(new InetSocketAddress(local, 0));
                 ParcelFileDescriptor fd = ParcelFileDescriptor.fromDatagramSocket(udp)) {
                socket = udp;
                network.bindSocket(udp);
                udp.setBroadcast(true);
                Os.setsockoptInt(fd.getFileDescriptor(), OsConstants.IPPROTO_IP, OsConstants.IP_TTL, 1);
                byte[] nonce = new byte[16];
                new SecureRandom().nextBytes(nonce);
                byte[] request = query(nonce);
                InetAddress broadcast = InetAddress.getByAddress(new byte[] {-1, -1, -1, -1});
                if (!current() || SystemClock.elapsedRealtime() >= expires) {
                    main.post(this::changed);
                    return;
                }
                long deadline = SystemClock.elapsedRealtime() + 450;
                udp.send(new DatagramPacket(request, SIZE, broadcast, PORT));
                byte[] reply = new byte[SIZE + 1];
                for (int packets = 0; packets < 64 && hints.size() < 8 && !results.stopped; packets++) {
                    long remaining = deadline - SystemClock.elapsedRealtime();
                    if (remaining <= 0) break;
                    udp.setSoTimeout((int) remaining);
                    DatagramPacket packet = new DatagramPacket(reply, reply.length);
                    try {
                        udp.receive(packet);
                    } catch (SocketTimeoutException done) {
                        break;
                    }
                    if (SystemClock.elapsedRealtime() >= deadline) break;
                    String endpoint = hint(request, reply, packet.getLength(), packet.getAddress(),
                        packet.getPort(), local, address.getPrefixLength());
                    if (endpoint != null && !hints.contains(endpoint)) {
                        if (!current()) {
                            main.post(this::changed);
                            return;
                        }
                        hints.add(endpoint);
                    }
                }
            } catch (IOException | ErrnoException | RuntimeException failure) {
                main.post(() -> results.finish(current() ? "failed" : "changed"));
                return;
            } finally {
                socket = null;
            }
            main.post(() -> {
                if (current()) results.publish(hints);
                else changed();
            });
        }
    }
}
