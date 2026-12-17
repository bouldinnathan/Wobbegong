/* Private source-build GTK owned-fd experiment, never display authority.
 * Includes a distinctly named proposed public API, NOT available upstream.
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

#if !defined(WBG_PEER) || !defined(WBG_FD) || !defined(WBG_CASE)
#error fixed private fixture definitions required
#endif

struct identity { dev_t device; ino_t inode; mode_t kind; };

static bool same(struct identity a, struct identity b)
{
    return a.device == b.device && a.inode == b.inode && a.kind == b.kind;
}

static bool file_identity(int fd, struct identity *identity)
{
    struct stat info = {0};
    if (fstat(fd, &info) != 0)
        return false;
    *identity = (struct identity){info.st_dev, info.st_ino, info.st_mode & S_IFMT};
    return true;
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
    *identity = (struct identity){info.st_dev, info.st_ino, info.st_mode & S_IFMT};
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
    char cwd[4] = {0};
    if (environment == NULL || environment[0] != NULL ||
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
    if (wanted.kind != S_IFSOCK && wanted.kind != S_IFIFO)
        return false;
    unsigned found = 0;
    /* Native GTK runs under the independently checked 128-descriptor ceiling.
     * Do not use, close, duplicate or dispatch any GTK-borrowed descriptor.
     */
    for (int fd = 0; fd < 128; fd++) {
        struct stat info = {0};
        if (fstat(fd, &info) != 0) {
            if (errno == EBADF)
                continue;
            return false;
        }
        if (same(wanted, (struct identity){info.st_dev, info.st_ino, info.st_mode & S_IFMT}))
            found++;
    }
    return found == expected;
}

static unsigned closed_during_open;

static void close_opened(GdkDisplayManager *manager, GdkDisplay *display, gpointer data)
{
    (void)manager;
    (void)data;
    closed_during_open++;
    gdk_display_close(display);
}

static bool initialized_without_display(void)
{
    gdk_set_allowed_backends("");
    if (gtk_init_check() || gdk_display_get_default() != NULL)
        return false;
    GSList *displays = gdk_display_manager_list_displays(gdk_display_manager_get());
    bool empty = displays == NULL;
    g_slist_free(displays);
    return empty;
}

static bool handshake(char observation)
{
    char command = 0;
    return write(STDOUT_FILENO, &observation, 1) == 1 &&
        read(STDIN_FILENO, &command, 1) == 1 && command == 'C';
}

static void after_frame(GdkFrameClock *clock, gpointer data)
{
    (void)clock;
    bool *painted = data;
    *painted = true;
}

static bool cairo_renderer(GskRenderer *renderer, GdkSurface *surface, GdkDisplay *display)
{
    if (!GSK_IS_CAIRO_RENDERER(renderer) || !gsk_renderer_is_realized(renderer) ||
        gdk_display_is_closed(display) || surface == NULL || gdk_surface_is_destroyed(surface) ||
        gdk_surface_get_display(surface) != display ||
        gsk_renderer_get_surface(renderer) != surface)
        return false;
    /* Actual bounded synthetic raster output, not physical-pixel evidence. */
    const GdkRGBA color = {1.0f, 1.0f, 1.0f, 1.0f};
    const graphene_rect_t bounds = GRAPHENE_RECT_INIT(0, 0, 2, 2);
    GskRenderNode *node = gsk_color_node_new(&color, &bounds);
    GdkTexture *texture = gsk_renderer_render_texture(renderer, node, &bounds);
    gsk_render_node_unref(node);
    if (texture == NULL)
        return false;
    bool valid = gdk_texture_get_width(texture) == 2 && gdk_texture_get_height(texture) == 2;
    unsigned char pixels[16] = {0};
    if (valid) {
        gdk_texture_download(texture, pixels, 8);
        for (size_t index = 0; index < sizeof(pixels); index++)
            valid = valid && pixels[index] == 255;
    }
    g_object_unref(texture);
    return valid;
}

static bool cairo_native(GtkWidget *widget, GdkDisplay *display)
{
    return cairo_renderer(gtk_native_get_renderer(GTK_NATIVE(widget)),
                          gtk_native_get_surface(GTK_NATIVE(widget)), display);
}

struct renderer_cut {
    GdkDisplay *display;
    unsigned last_seen, active_seen;
    bool armed, valid;
};

static void renderer_reference(gpointer data, GObject *object, gboolean is_last)
{
    struct renderer_cut *cut = data;
    if (is_last) {
        cut->last_seen++;
        return;
    }
    if (!cut->armed)
        return;
    cut->armed = false; /* Disarm before any nested reference or close callback. */
    cut->active_seen++;
    cut->valid = GDK_IS_SURFACE(object) && !gdk_display_is_closed(cut->display) &&
        !gdk_surface_is_destroyed(GDK_SURFACE(object)) &&
        gdk_surface_get_display(GDK_SURFACE(object)) == cut->display &&
        !gsk_renderer_require_cairo_for_display_wbg_v1(cut->display);
    if (!cut->valid)
        return;
    if (WBG_CASE == 13) {
        /* destroy consumes a reference: supply our own, not the factory's. */
        gdk_surface_destroy(g_object_ref(GDK_SURFACE(object)));
    } else if (WBG_CASE == 14) {
        gdk_display_close(cut->display);
    }
}

static void finalized(gpointer data, GObject *object)
{
    (void)object;
    bool *gone = data;
    *gone = true;
}

static int renderer_reference_case(GdkDisplay *display, struct identity supplied)
{
    GdkSurface *surface = gdk_surface_new_toplevel(display);
    if (surface == NULL)
        return 71;
    struct renderer_cut cut = {.display = display};
    bool gone = false;
    g_object_weak_ref(G_OBJECT(surface), finalized, &gone);
    g_object_add_toggle_ref(G_OBJECT(surface), renderer_reference, &cut);
    g_object_unref(surface); /* The test keeps only its owned toggle reference. */
    GskRenderer *renderer = NULL;
    bool stale = false;
    bool valid = cut.last_seen == 1 && cut.active_seen == 0 && !gone;
    if (valid) {
        cut.armed = true;
        renderer = gsk_renderer_new_for_surface(surface);
        valid = !cut.armed && cut.active_seen == 1 && cut.valid && !gone &&
            !gsk_renderer_require_cairo_for_display_wbg_v1(display);
        stale = valid && WBG_CASE != 12 && renderer != NULL &&
            gsk_renderer_is_realized(renderer) && gdk_surface_is_destroyed(surface);
        if (WBG_CASE == 12)
            valid = valid && cairo_renderer(renderer, surface, display) && aliases(supplied, 1);
        else
            valid = valid && renderer == NULL && gdk_surface_is_destroyed(surface) &&
                gdk_display_is_closed(display) == (WBG_CASE == 14) &&
                aliases(supplied, WBG_CASE == 14 ? 0 : 1);
    }
    cut.armed = false;
    if (valid)
        valid = handshake('Q');
    if (renderer != NULL) {
        gsk_renderer_unrealize(renderer);
        g_object_unref(renderer);
    }
    if (!gdk_surface_is_destroyed(surface))
        gdk_surface_destroy(g_object_ref(surface));
    if (!gdk_display_is_closed(display))
        gdk_display_close(display);
    g_object_remove_toggle_ref(G_OBJECT(surface), renderer_reference, &cut);
    /* Weak callback storage must not outlive this stack on a retention failure. */
    if (!gone)
        g_object_weak_unref(G_OBJECT(surface), finalized, &gone);
    return valid && gone && aliases(supplied, 0) ? 0 : (stale ? 76 : 71);
}

static bool map_cairo(GtkWidget *widget, GdkDisplay *display, gint64 deadline)
{
    bool popup = GTK_IS_POPOVER(widget);
    GtkWidget *parent = popup ? gtk_widget_get_parent(widget) : NULL;
    if (popup && !GTK_IS_MENU_BUTTON(parent))
        return false;
    if (!popup) {
        gtk_widget_realize(widget);
        if (!cairo_native(widget, display))
            return false;
    }
    /* A Wayland popup shares its parent's frame clock. Let normal public
     * presentation realize the popup; do not manually map or allocate it.
     */
    GtkNative *native = popup ? gtk_widget_get_native(parent) : GTK_NATIVE(widget);
    GdkSurface *surface = native == NULL ? NULL : gtk_native_get_surface(native);
    if (surface == NULL || (popup && !gdk_surface_get_mapped(surface)))
        return false;
    GdkFrameClock *clock = gdk_surface_get_frame_clock(surface);
    g_object_ref(clock);
    bool painted = false;
    gulong handler = g_signal_connect(clock, "after-paint", G_CALLBACK(after_frame), &painted);
    if (popup)
        gtk_menu_button_popup(GTK_MENU_BUTTON(parent));
    else
        gtk_window_present(GTK_WINDOW(widget));
    while ((!gtk_widget_get_mapped(widget) || !painted) &&
           g_get_monotonic_time() < deadline && !gdk_display_is_closed(display)) {
        g_main_context_iteration(NULL, FALSE);
        g_usleep(1000);
    }
    g_signal_handler_disconnect(clock, handler);
    g_object_unref(clock);
    surface = gtk_native_get_surface(GTK_NATIVE(widget));
    return g_get_monotonic_time() < deadline && painted && gtk_widget_get_mapped(widget) &&
        surface != NULL && gdk_surface_get_mapped(surface) &&
        !gdk_display_is_closed(display) && cairo_native(widget, display);
}

int main(int argc, char **argv, char **environment)
{
    (void)argv;
    struct identity supplied = {0}, observed = {0};
    if (argc != 1 || getuid() == 0 || getuid() != geteuid() || getgid() != getegid() ||
        !exact_entry(environment) || !file_identity(WBG_FD, &supplied) ||
        (WBG_CASE != 3 && !socket_identity(WBG_FD, &supplied)))
        return 72; /* Distinct PRE-GTK guarded refusal, never a later GTK error. */
    int input_fd = WBG_FD;
    if (WBG_CASE == 2) {
        /* Before GTK creates threads, reserve the future descriptor ceiling.
         * After lowering the limit and closing this owned duplicate, its
         * number cannot be reused by a toolkit worker during this test.
         */
        input_fd = fcntl(WBG_FD, F_DUPFD_CLOEXEC, 128);
        if (input_fd != 128 || close(WBG_FD) != 0)
            return 73;
    }
    if (!cap(RLIMIT_CORE, 0) || !cap(RLIMIT_CPU, 2) ||
        !cap(RLIMIT_AS, (rlim_t)1024 * 1024 * 1024) || !cap(RLIMIT_NOFILE, 128))
        return 73;
    /* Parent retires every alias before releasing this fixture-only barrier. */
    char released = 0;
    if (read(STDIN_FILENO, &released, 1) != 1 || released != 'B')
        return 73;
    if (write(STDOUT_FILENO, "I", 1) != 1)
        return 73; /* Entry/caps/barrier passed, toolkit not yet initialized. */
    if (WBG_CASE == 2 && close(input_fd) != 0)
        return 73;
    g_log_set_always_fatal(G_LOG_FATAL_MASK | G_LOG_LEVEL_CRITICAL);
    if (!initialized_without_display())
        return 74;
    if (WBG_CASE == 1 && close(WBG_FD) != 0)
        return 73;
    if (WBG_CASE == 4)
        g_signal_connect(gdk_display_manager_get(), "display-opened", G_CALLBACK(close_opened), NULL);
    /* This call consumes fd even on failure. Never close/dispatch it afterward.
     * The constructor itself must set CLOEXEC: the fixture does not mask that.
     */
    GdkDisplay *display = gdk_wayland_display_open_owned_fd_wbg_v1(WBG_CASE == 1 ? -1 : input_fd);
    if (WBG_CASE >= 1 && WBG_CASE <= 5) {
        /* Consumption concerns the original object, not its reusable number.
         * This bounded observation is not an atomic process-wide proof.
         */
        if (display != NULL || !aliases(supplied, 0) ||
            (WBG_CASE == 4 && closed_during_open != 1))
            return 75;
        return handshake('R') ? 0 : 75;
    }
    if (display == NULL)
        return 74;
    if (WBG_CASE == 10) {
        gdk_display_close(display);
        bool refused = !gsk_renderer_require_cairo_for_display_wbg_v1(display) && aliases(supplied, 0);
        g_object_unref(display);
        return refused && handshake('R') ? 0 : 75;
    }
    gdk_display_manager_set_default_display(gdk_display_manager_get(), display);
    int result = 71;
    GtkWidget *window = NULL;
    if (!observe(display, &observed) || !same(supplied, observed) ||
        !aliases(observed, 1) || write(STDOUT_FILENO, "A", 1) != 1)
        goto done;
    if (WBG_CASE >= 6 && (!gsk_renderer_require_cairo_for_display_wbg_v1(display) ||
                         !gsk_renderer_require_cairo_for_display_wbg_v1(display)))
        goto done;
    if (WBG_CASE >= 12 && WBG_CASE <= 14) {
        result = renderer_reference_case(display, observed);
        goto done;
    }
    window = gtk_window_new();
    g_object_ref(window);
    gtk_window_set_display(GTK_WINDOW(window), display);
    gtk_window_set_title(GTK_WINDOW(window), "Wobbegong owned display experiment");
    gtk_window_set_default_size(GTK_WINDOW(window), 480, 180);
    GtkWidget *popover = NULL;
    if (WBG_CASE == 8) {
        GtkWidget *button = gtk_menu_button_new();
        /* A full-window anchor has no room above/below in the kiosk fixture;
         * GTK correctly dismisses a popup constrained below its minimum size.
         */
        gtk_widget_set_halign(button, GTK_ALIGN_CENTER);
        gtk_widget_set_valign(button, GTK_ALIGN_CENTER);
        popover = gtk_popover_new();
        gtk_popover_set_autohide(GTK_POPOVER(popover), FALSE);
        gtk_popover_set_child(GTK_POPOVER(popover), gtk_label_new("Synthetic popover"));
        gtk_menu_button_set_popover(GTK_MENU_BUTTON(button), popover);
        gtk_window_set_child(GTK_WINDOW(window), button);
    } else {
        gtk_window_set_child(GTK_WINDOW(window), gtk_label_new("Synthetic display test - no private data"));
    }
    /* Configuration is not presentation: realization can fault inside EGL. */
    if (write(STDOUT_FILENO, "W", 1) != 1)
        goto done;
    gint64 deadline;
    if (WBG_CASE >= 6) {
        deadline = g_get_monotonic_time() + 3000000;
        if (!map_cairo(window, display, deadline))
            goto done;
    } else {
        gtk_window_present(GTK_WINDOW(window));
        deadline = g_get_monotonic_time() + 3000000;
        while (!gtk_widget_get_mapped(window)) {
            if (g_get_monotonic_time() >= deadline || !observe(display, &observed))
                goto done;
            g_main_context_iteration(NULL, FALSE);
            g_usleep(1000);
        }
    }
    if (WBG_CASE == 7) {
        GskRenderer *old = gtk_native_get_renderer(GTK_NATIVE(window));
        g_object_ref(old);
        gtk_widget_set_visible(window, FALSE);
        gtk_widget_unrealize(window);
        bool retired = !gsk_renderer_is_realized(old) &&
            gsk_renderer_get_surface(old) == NULL &&
            !gsk_renderer_require_cairo_for_display_wbg_v1(display);
        bool remapped = retired && map_cairo(window, display, deadline) &&
            gtk_native_get_renderer(GTK_NATIVE(window)) != old;
        g_object_unref(old);
        if (!remapped)
            goto done;
    }
    if (WBG_CASE == 8 && !map_cairo(popover, display, deadline))
        goto done;
    if (WBG_CASE == 9 && gsk_renderer_require_cairo_for_display_wbg_v1(display))
        goto done;
    if (WBG_CASE == 11) {
        gtk_window_destroy(GTK_WINDOW(window));
        g_object_unref(window);
        window = gtk_window_new();
        g_object_ref(window);
        gtk_window_set_display(GTK_WINDOW(window), display);
        gtk_window_set_default_size(GTK_WINDOW(window), 480, 180);
        gtk_window_set_child(GTK_WINDOW(window), gtk_label_new("Synthetic replacement window"));
        if (gsk_renderer_require_cairo_for_display_wbg_v1(display) ||
            !map_cairo(window, display, deadline))
            goto done;
    }
    if (g_get_monotonic_time() >= deadline)
        goto done;
    GdkSurface *surface = gtk_native_get_surface(GTK_NATIVE(window));
    struct identity after = {0};
    if (surface == NULL || gdk_surface_is_destroyed(surface) ||
        gdk_surface_get_display(surface) != display || !observe(display, &after) ||
        !same(observed, after))
        goto done;
    if (write(STDOUT_FILENO, "M", 1) != 1 || !handshake('O'))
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
    if (result == 0 && write(STDOUT_FILENO, "T", 1) != 1)
        return 71;
    return result;
}
