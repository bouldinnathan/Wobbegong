/* Isolated GTK inherited-socket experiment, never application/display authority.
 * Public C APIs only. All FD/pointer observations remain synchronous and local.
 */
#define _GNU_SOURCE
#include <gtk/gtk.h>
#include <gdk/wayland/gdkwayland.h>
#include <wayland-client-core.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#if !defined(WBG_SOCKET) || !defined(WBG_PEER) || !defined(WBG_FD) || !defined(WBG_CASE)
#error fixed private fixture definitions required
#endif
#define WBG_TEXT_INNER(value) #value
#define WBG_TEXT(value) WBG_TEXT_INNER(value)

struct identity { dev_t device; ino_t inode; };

static bool same(struct identity a, struct identity b)
{
    return a.device == b.device && a.inode == b.inode;
}

static bool socket_identity(int fd, struct identity *identity)
{
    int type = 0, domain = 0;
    socklen_t length = sizeof(type);
    if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &length) != 0 ||
        length != sizeof(type) || type != SOCK_STREAM)
        return false;
    length = sizeof(domain);
    if (getsockopt(fd, SOL_SOCKET, SO_DOMAIN, &domain, &length) != 0 ||
        length != sizeof(domain) || domain != AF_UNIX)
        return false;
    struct sockaddr_un peer = {0};
    length = sizeof(peer);
    if (getpeername(fd, (struct sockaddr *)&peer, &length) != 0 ||
        length > sizeof(peer) || peer.sun_family != AF_UNIX)
        return false;
    struct ucred credentials = {0};
    length = sizeof(credentials);
    struct stat info = {0};
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &credentials, &length) != 0 ||
        length != sizeof(credentials) || credentials.pid != WBG_PEER ||
        credentials.uid != getuid() || credentials.gid != getgid() ||
        fstat(fd, &info) != 0 || !S_ISSOCK(info.st_mode))
        return false;
    *identity = (struct identity){info.st_dev, info.st_ino};
    return true;
}

static bool cap(int kind, rlim_t limit)
{
    struct rlimit old;
    if (getrlimit(kind, &old) != 0)
        return false;
    if (old.rlim_cur < limit)
        limit = old.rlim_cur;
    if (old.rlim_max < limit)
        limit = old.rlim_max;
    struct rlimit limits = {limit, limit};
    return setrlimit(kind, &limits) == 0;
}

static bool exact_entry(char **environment)
{
    const char *expected = WBG_CASE == 1 ? "WAYLAND_SOCKET=-1" :
        "WAYLAND_SOCKET=" WBG_TEXT(WBG_FD);
    char cwd[4] = {0};
    if (environment == NULL || environment[0] == NULL || environment[1] == NULL ||
        environment[2] != NULL || strcmp(environment[1], "GSK_RENDERER=cairo") != 0 ||
        strnlen(environment[0], 64) != strlen(expected) ||
        strcmp(environment[0], expected) != 0 ||
        getcwd(cwd, sizeof(cwd)) == NULL || strcmp(cwd, "/") != 0 ||
        WBG_FD <= 2 || WBG_FD >= 64)
        return false;
    DIR *directory = opendir("/proc/self/fd");
    if (directory == NULL)
        return false;
    bool valid = true;
    unsigned count = 0;
    struct dirent *entry;
    errno = 0;
    while ((entry = readdir(directory)) != NULL) {
        if (entry->d_name[0] == '.')
            continue;
        char *end = NULL;
        long fd = strtol(entry->d_name, &end, 10);
        if (++count > 6 || end == entry->d_name || *end != '\0' ||
            fd < 0 || (fd > 2 && fd != WBG_FD && fd != dirfd(directory))) {
            valid = false;
            break;
        }
    }
    valid = valid && errno == 0;
    if (closedir(directory) != 0)
        valid = false;
    return valid;
}

static bool observe(GdkDisplay *display, struct identity *identity)
{
    if (display == NULL || gdk_display_is_closed(display) || !GDK_IS_WAYLAND_DISPLAY(display))
        return false;
    struct wl_display *native = gdk_wayland_display_get_wl_display(display);
    if (native == NULL)
        return false;
    int fd = wl_display_get_fd(native);
    int flags = fcntl(fd, F_GETFD);
    return flags >= 0 && (flags & FD_CLOEXEC) != 0 && socket_identity(fd, identity);
}

static bool aliases(struct identity wanted, unsigned expected)
{
    unsigned found = 0;
    /* Native GTK runs under the independently checked 128-descriptor ceiling.
     * Do not use, close, duplicate or dispatch any GTK-borrowed descriptor.
     */
    for (int fd = 0; fd < 128; fd++) {
        struct stat info = {0};
        if (fstat(fd, &info) == 0 && S_ISSOCK(info.st_mode) &&
            same(wanted, (struct identity){info.st_dev, info.st_ino}))
            found++;
    }
    return found == expected;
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
    g_object_ref(display);
    gdk_display_manager_set_default_display(gdk_display_manager_get(), display);
    if (!gtk_init_check()) {
        gdk_display_close(display);
        g_object_unref(display);
        return NULL;
    }
    return display;
}

int main(int argc, char **argv, char **environment)
{
    (void)argv;
    struct identity supplied = {0}, observed = {0};
    if (argc != 1 || getuid() == 0 || getuid() != geteuid() || getgid() != getegid() ||
        !exact_entry(environment) || !socket_identity(WBG_FD, &supplied))
        return 72; /* Distinct PRE-GTK guarded refusal, never a later GTK error. */
    if (!cap(RLIMIT_CORE, 0) || !cap(RLIMIT_CPU, 2) ||
        !cap(RLIMIT_AS, (rlim_t)1024 * 1024 * 1024) || !cap(RLIMIT_NOFILE, 128))
        return 73;
    /* This is still OUR retained inherited fd, before GTK is initialized.
     * GTK 4.22's direct path does not supply libwayland connect()'s CLOEXEC step.
     */
    int flags = fcntl(WBG_FD, F_GETFD);
    if (flags < 0 || fcntl(WBG_FD, F_SETFD, flags | FD_CLOEXEC) != 0)
        return 73;
    if (WBG_CASE == 1 && close(WBG_FD) != 0)
        return 73;
    g_log_set_always_fatal(G_LOG_FATAL_MASK | G_LOG_LEVEL_CRITICAL);
    GdkDisplay *display = open_fixture();
    if (display == NULL)
        return 74;
    int result = 71;
    GtkWidget *window = NULL;
    if (getenv("WAYLAND_SOCKET") != NULL || !observe(display, &observed) ||
        (WBG_CASE == 1 ? same(supplied, observed) : !same(supplied, observed)) ||
        !aliases(observed, 1))
        goto done;
    window = gtk_window_new();
    g_object_ref(window);
    gtk_window_set_display(GTK_WINDOW(window), display);
    gtk_window_set_title(GTK_WINDOW(window), "Wobbegong inherited display experiment");
    gtk_window_set_default_size(GTK_WINDOW(window), 480, 180);
    gtk_window_set_child(GTK_WINDOW(window), gtk_label_new("Synthetic display test - no private data"));
    gtk_window_present(GTK_WINDOW(window));
    gint64 deadline = g_get_monotonic_time() + 3000000;
    while (!gtk_widget_get_mapped(window)) {
        if (g_get_monotonic_time() >= deadline || !observe(display, &observed))
            goto done;
        g_main_context_iteration(NULL, FALSE);
        g_usleep(1000);
    }
    if (g_get_monotonic_time() >= deadline)
        goto done;
    GdkSurface *surface = gtk_native_get_surface(GTK_NATIVE(window));
    struct identity after = {0};
    if (surface == NULL || gdk_surface_is_destroyed(surface) ||
        gdk_surface_get_display(surface) != display || !observe(display, &after) ||
        !same(observed, after))
        goto done;
    /* Exact fixed test observation only. F demonstrates fallback, not adoption. */
    if (write(STDOUT_FILENO, WBG_CASE == 1 ? "F" : "O", 1) != 1)
        goto done;
    char command = 0;
    if (read(STDIN_FILENO, &command, 1) != 1 || command != 'C')
        goto done;
    gtk_window_destroy(GTK_WINDOW(window));
    g_object_unref(window);
    window = NULL;
    gdk_display_close(display);
    if (observe(display, &after) || !aliases(observed, 0))
        goto done;
    result = 0;
done:
    if (window != NULL) {
        gtk_window_destroy(GTK_WINDOW(window));
        g_object_unref(window);
    }
    if (!gdk_display_is_closed(display))
        gdk_display_close(display);
    g_object_unref(display);
    return result;
}
