/* Source-only Linux GTK experiment. No application ABI or display authority.
 * Only public C APIs; borrowed Wayland pointers/descriptors never escape the
 * synchronous observation below. Never read, dispatch, duplicate or close them.
 */
#define _GNU_SOURCE
#include <gtk/gtk.h>
#include <gdk/wayland/gdkwayland.h>
#include <wayland-client-core.h>
#include <stdbool.h>
#include <stdint.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#ifndef WBG_SOCKET
#error fixture socket required
#endif
#ifndef WBG_PEER
#error fixture compositor required
#endif
#ifndef WBG_CASE
#error fixture case required
#endif

struct observation {
    dev_t device;
    ino_t inode;
    pid_t peer;
    uid_t user;
    gid_t group;
};

static bool observe(GdkDisplay *display, pid_t expected,
                    struct observation *result)
{
    /* Caller retains the GdkDisplay on its GTK initialization thread. No
     * callback, event dispatch or pointer escape occurs across this borrow.
     * is_closed MUST precede the native pointer getter, including in ::closed.
     */
    if (display == NULL || gdk_display_is_closed(display) ||
        !GDK_IS_WAYLAND_DISPLAY(display))
        return false;
    struct wl_display *native = gdk_wayland_display_get_wl_display(display);
    if (native == NULL)
        return false;
    int fd = wl_display_get_fd(native);
    int type = 0;
    int domain = 0;
    socklen_t length = sizeof(type);
    if (fd < 0 || getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &length) != 0 ||
        length != sizeof(type) || type != SOCK_STREAM)
        return false;
    length = sizeof(domain);
    if (getsockopt(fd, SOL_SOCKET, SO_DOMAIN, &domain, &length) != 0 ||
        length != sizeof(domain) || domain != AF_UNIX)
        return false;
    struct sockaddr_un address = {0};
    length = sizeof(address);
    if (getpeername(fd, (struct sockaddr *)&address, &length) != 0 ||
        length > sizeof(address) || address.sun_family != AF_UNIX)
        return false;
    struct ucred credentials = {0};
    length = sizeof(credentials);
    struct stat info = {0};
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &credentials, &length) != 0 ||
        length != sizeof(credentials) || credentials.pid != expected ||
        credentials.uid != getuid() || credentials.gid != getgid() ||
        fstat(fd, &info) != 0 || !S_ISSOCK(info.st_mode))
        return false;
    *result = (struct observation){info.st_dev, info.st_ino, credentials.pid,
                                  credentials.uid, credentials.gid};
    return true;
}

static bool same(const struct observation *a, const struct observation *b)
{
    return a->device == b->device && a->inode == b->inode &&
           a->peer == b->peer && a->user == b->user && a->group == b->group;
}

static GdkDisplay *open_fixture(void)
{
    gdk_set_allowed_backends("");
    if (gtk_init_check() || gdk_display_get_default() != NULL)
        return NULL;
    GSList *displays = gdk_display_manager_list_displays(gdk_display_manager_get());
    bool empty = displays == NULL;
    g_slist_free(displays);
    if (!empty)
        return NULL;
    gdk_set_allowed_backends("wayland");
    GdkDisplay *display = gdk_display_open(WBG_SOCKET);
    if (display == NULL)
        return NULL;
    /* gdk_display_open is transfer-none; close drops GDK's reference. */
    g_object_ref(display);
    gdk_display_manager_set_default_display(gdk_display_manager_get(), display);
    if (!gtk_init_check()) {
        gdk_display_close(display);
        g_object_unref(display);
        return NULL;
    }
    return display;
}

struct close_state { unsigned calls; bool refused; };

static void on_closed(GdkDisplay *display, gboolean error, gpointer data)
{
    (void)error;
    struct close_state *state = data;
    struct observation ignored;
    state->calls++;
    state->refused = !observe(display, WBG_PEER, &ignored);
}

static bool cap(int kind, rlim_t maximum)
{
    struct rlimit limits;
    if (getrlimit(kind, &limits) != 0)
        return false;
    if (limits.rlim_cur < maximum)
        maximum = limits.rlim_cur;
    if (limits.rlim_max < maximum)
        maximum = limits.rlim_max;
    limits.rlim_cur = limits.rlim_max = maximum;
    return setrlimit(kind, &limits) == 0;
}

int main(int argc, char **argv, char **environment)
{
    (void)argv;
    if (argc != 1 || environment == NULL || environment[0] != NULL ||
        getuid() == 0 || !cap(RLIMIT_CORE, 0) || !cap(RLIMIT_CPU, 2) ||
        !cap(RLIMIT_AS, (rlim_t)1024 * 1024 * 1024) || !cap(RLIMIT_NOFILE, 128))
        return 71;
    /* A failed GLib type/lifetime assertion must never count as refusal. */
    g_log_set_always_fatal(G_LOG_FATAL_MASK | G_LOG_LEVEL_CRITICAL);
    GdkDisplay *display = open_fixture();
    if (display == NULL)
        return 71;
    int outcome = 71;
    struct observation original, current;
    struct close_state closing = {0};
    if (!observe(display, WBG_PEER, &original) ||
        !observe(display, WBG_PEER, &current) || !same(&original, &current))
        goto done;
    if (WBG_CASE == 1 && observe(display, getppid(), &current))
        goto done;
    if (WBG_CASE == 2) {
        GdkDisplay *second = gdk_display_open(WBG_SOCKET);
        if (second == NULL)
            goto done;
        g_object_ref(second);
        bool distinct = observe(second, WBG_PEER, &current) &&
                        !same(&original, &current) &&
                        gdk_display_get_default() == display;
        gdk_display_close(second);
        distinct = distinct && !observe(second, WBG_PEER, &current);
        g_object_unref(second);
        if (!distinct || !observe(display, WBG_PEER, &current) ||
            !same(&original, &current))
            goto done;
    }
    /* Fixed fixture timing only. Not a secure-bootstrap/readiness message. */
    if (write(STDOUT_FILENO, "O", 1) != 1)
        goto done;
    char command = 0;
    if (read(STDIN_FILENO, &command, 1) != 1 || command != 'C')
        goto done;
    if (!observe(display, WBG_PEER, &current) || !same(&original, &current))
        goto done;
    if (WBG_CASE == 3)
        g_signal_connect(display, "closed", G_CALLBACK(on_closed), &closing);
    gdk_display_close(display);
    if (observe(display, WBG_PEER, &current) ||
        (WBG_CASE == 3 && (closing.calls != 1 || !closing.refused)))
        goto done;
    outcome = 0;
done:
    if (!gdk_display_is_closed(display))
        gdk_display_close(display);
    g_object_unref(display);
    return outcome;
}
