/* Source-only private Weston fixture. Never an application or installed module.
 * One wrong-title control and one exact-child close; replies acknowledge only
 * the compositor request, never application completion or private authority.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <sys/types.h>

#define PUBLIC_TITLE "Wobbegong — encrypted profiles"
#define MAGIC UINT32_C(0x57424731)

static pid_t request_pid(const uint32_t words[4], size_t size)
{
    if (size != 4 * sizeof(uint32_t) || ntohl(words[0]) != MAGIC ||
        ntohl(words[1]) != 1 || words[3] != 0 || ntohl(words[2]) == 0 ||
        ntohl(words[2]) > INT_MAX)
        return 0;
    return (pid_t)ntohl(words[2]);
}

static bool target_matches(pid_t actual, const char *title, pid_t requested)
{
    return requested > 0 && actual == requested && title != NULL &&
        strncmp(title, PUBLIC_TITLE, sizeof(PUBLIC_TITLE)) == 0;
}

#ifdef WBG_CLOSE_SELF_TEST
#include <assert.h>

int main(void)
{
    uint32_t good[4] = {htonl(MAGIC), htonl(1), htonl(1234), 0};
    uint32_t changed[4];
    assert(request_pid(good, sizeof(good)) == 1234);
    for (size_t size = 0; size <= 32; ++size) {
        if (size != sizeof(good))
            assert(request_pid(good, size) == 0);
    }
    for (size_t index = 0; index < 4; ++index) {
        memcpy(changed, good, sizeof(good));
        changed[index] = htonl(UINT32_MAX);
        assert(request_pid(changed, sizeof(changed)) == 0);
    }
    memcpy(changed, good, sizeof(good));
    changed[2] = 0;
    assert(request_pid(changed, sizeof(changed)) == 0);
    changed[2] = htonl(INT_MAX);
    assert(request_pid(changed, sizeof(changed)) == INT_MAX);
    assert(target_matches(1234, PUBLIC_TITLE, 1234));
    assert(!target_matches(12340, PUBLIC_TITLE, 1234));
    assert(!target_matches(1234, PUBLIC_TITLE " suffix", 1234));
    assert(!target_matches(1234, "prefix " PUBLIC_TITLE, 1234));
    assert(!target_matches(1234, "simple-shm", 1234));
    assert(!target_matches(1234, NULL, 1234));
    assert(!target_matches(0, PUBLIC_TITLE, 0));
    return 0;
}
#else
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#include <libweston/desktop.h>

struct owner {
    struct weston_compositor *compositor;
    struct wl_event_source *input;
    struct wl_event_source *timer;
    struct wl_listener destroy;
    struct timespec expires;
    int fd;
    unsigned int requests;
};

static void retire(struct owner *state)
{
    if (state->input != NULL) {
        wl_event_source_remove(state->input);
        state->input = NULL;
    }
    if (state->timer != NULL) {
        wl_event_source_remove(state->timer);
        state->timer = NULL;
    }
    if (state->fd >= 0) {
        close(state->fd);
        state->fd = -1;
    }
}

static bool expired(const struct owner *state)
{
    struct timespec now;
    return clock_gettime(CLOCK_MONOTONIC, &now) != 0 ||
        now.tv_sec > state->expires.tv_sec ||
        (now.tv_sec == state->expires.tv_sec && now.tv_nsec >= state->expires.tv_nsec);
}

static int timeout(void *data)
{
    retire(data);
    return 0;
}

static void destroyed(struct wl_listener *listener, void *data)
{
    struct owner *state = wl_container_of(listener, state, destroy);
    (void)data;
    retire(state);
    wl_list_remove(&state->destroy.link);
    free(state);
}

static int receive(int fd, uint32_t mask, void *data)
{
    struct owner *state = data;
    uint32_t words[4];
    if (fd != state->fd || (mask & (WL_EVENT_HANGUP | WL_EVENT_ERROR)) != 0 ||
        state->requests >= 2 || expired(state)) {
        retire(state);
        return 0;
    }
    ssize_t size = recv(fd, words, sizeof(words), MSG_DONTWAIT | MSG_TRUNC);
    if (size < 0 && (errno == EAGAIN || errno == EINTR))
        return 0;
    pid_t pid = size > 0 ? request_pid(words, (size_t)size) : 0;
    if (pid == 0) {
        retire(state);
        return 0;
    }
    ++state->requests;
    unsigned int examined = 0;
    unsigned int matches = 0;
    struct weston_desktop_surface *target = NULL;
    struct weston_view *view;
    wl_list_for_each(view, &state->compositor->view_list, link) {
        if (++examined > 64) {
            retire(state);
            return 0;
        }
        if (!weston_view_is_mapped(view) || !weston_surface_is_mapped(view->surface) ||
            !weston_surface_is_desktop_surface(view->surface))
            continue;
        struct weston_desktop_surface *surface = weston_surface_get_desktop_surface(view->surface);
        if (target_matches(weston_desktop_surface_get_pid(surface),
                           weston_desktop_surface_get_title(surface), pid)) {
            target = surface;
            ++matches;
        }
    }
    char reply = 'R';
    if (matches == 1 && !expired(state)) {
        weston_desktop_surface_close(target);
        reply = 'C';
    }
    if (send(fd, &reply, sizeof(reply), MSG_DONTWAIT | MSG_NOSIGNAL) != sizeof(reply) ||
        state->requests == 2)
        retire(state);
    return 0;
}

WL_EXPORT int wet_module_init(struct weston_compositor *compositor, int *argc, char *argv[]);
WL_EXPORT int wet_module_init(struct weston_compositor *compositor, int *argc, char *argv[])
{
    (void)argc;
    (void)argv;
    const char *text = getenv("WBG_NATIVE_CLOSE_FD");
    if (text == NULL || strnlen(text, 11) > 10 || *text < '1' || *text > '9' ||
        getppid() != 1 || getuid() == 0 || getuid() != geteuid())
        return -1;
    char *end;
    errno = 0;
    long parsed = strtol(text, &end, 10);
    if (errno != 0 || *end != '\0' || parsed < 3 || parsed > INT_MAX)
        return -1;
    int fd = (int)parsed;
    struct ucred peer;
    socklen_t length = sizeof(peer);
    int kind;
    socklen_t kind_length = sizeof(kind);
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &peer, &length) != 0 ||
        length != sizeof(peer) || peer.pid != 1 || peer.uid != 0 ||
        getsockopt(fd, SOL_SOCKET, SO_TYPE, &kind, &kind_length) != 0 ||
        kind_length != sizeof(kind) || kind != SOCK_SEQPACKET)
        return -1;
    struct owner *state = calloc(1, sizeof(*state));
    if (state == NULL)
        return -1;
    state->fd = fd;
    state->compositor = compositor;
    int flags = fcntl(fd, F_GETFL);
    if (flags < 0 || (flags & O_NONBLOCK) == 0 || fcntl(fd, F_SETFD, FD_CLOEXEC) != 0 ||
        unsetenv("WBG_NATIVE_CLOSE_FD") != 0 || clock_gettime(CLOCK_MONOTONIC, &state->expires) != 0)
        goto failure;
    state->expires.tv_sec += 30;
    struct wl_event_loop *loop = wl_display_get_event_loop(compositor->wl_display);
    state->input = wl_event_loop_add_fd(loop, fd, WL_EVENT_READABLE, receive, state);
    state->timer = wl_event_loop_add_timer(loop, timeout, state);
    if (state->input == NULL || state->timer == NULL || wl_event_source_timer_update(state->timer, 30000) != 0)
        goto failure;
    state->destroy.notify = destroyed;
    wl_signal_add(&compositor->destroy_signal, &state->destroy);
    return 0;
failure:
    retire(state);
    free(state);
    return -1;
}
#endif
