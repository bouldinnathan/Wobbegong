/* Source-only private Weston 15.0.1 keyboard fixture. Never install this module.
 * Tab, Backtab and Space; separately opted-in fixed public dummy submission.
 * No caller-supplied text, real credential, path or command payload.
 * A reply acknowledges event delivery, not application completion or consent.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <sys/types.h>

#define PUBLIC_TITLE "Wobbegong — encrypted profiles"
#define PROMPT_TITLE "Wobbegong — local authentication"
#define MAGIC UINT32_C(0x57424b31)
#define MAX_REQUESTS 8U
#define AUTH_REQUESTS 24U
enum action { TAB = 1, BACKTAB = 2, SPACE = 3, PUBLIC_DUMMY = 4 };

static bool request(const uint32_t words[4], size_t size, pid_t *pid,
                    enum action *action)
{
    *pid = 0;
    if (size != 4 * sizeof(uint32_t) || ntohl(words[0]) != MAGIC ||
        ntohl(words[1]) != 1 || ntohl(words[2]) <= 1 ||
        ntohl(words[2]) > INT_MAX || ntohl(words[3]) < TAB ||
        ntohl(words[3]) > PUBLIC_DUMMY)
        return false;
    *pid = (pid_t)ntohl(words[2]);
    *action = (enum action)ntohl(words[3]);
    return true;
}

static bool target_matches(pid_t actual, const char *title, pid_t requested, enum action action)
{
    const char *expected = action == PUBLIC_DUMMY ? PROMPT_TITLE : PUBLIC_TITLE;
    return requested > 1 && actual == requested && title != NULL &&
        strncmp(title, expected, strlen(expected) + 1) == 0;
}

#ifdef WBG_INPUT_SELF_TEST
#include <assert.h>

int main(void)
{
    uint32_t good[4] = {htonl(MAGIC), htonl(1), htonl(1234), htonl(TAB)};
    uint32_t changed[4];
    pid_t pid = 0;
    enum action action = TAB;
    for (uint32_t code = TAB; code <= PUBLIC_DUMMY; ++code) {
        good[3] = htonl(code);
        assert(request(good, sizeof(good), &pid, &action));
        assert(pid == 1234 && (uint32_t)action == code);
    }
    for (size_t size = 0; size <= 32; ++size) {
        if (size != sizeof(good)) {
            assert(!request(good, size, &pid, &action));
            assert(pid == 0);
        }
    }
    for (size_t index = 0; index < 4; ++index) {
        memcpy(changed, good, sizeof(good));
        changed[index] = htonl(UINT32_MAX);
        assert(!request(changed, sizeof(changed), &pid, &action));
        changed[index] = 0;
        assert(!request(changed, sizeof(changed), &pid, &action));
    }
    good[2] = htonl(1);
    assert(!request(good, sizeof(good), &pid, &action));
    good[2] = htonl(INT_MAX);
    assert(request(good, sizeof(good), &pid, &action) && pid == INT_MAX);
    good[3] = htonl(PUBLIC_DUMMY + 1);
    assert(!request(good, sizeof(good), &pid, &action));
    assert(target_matches(1234, PUBLIC_TITLE, 1234, TAB));
    assert(!target_matches(12340, PUBLIC_TITLE, 1234, TAB));
    assert(!target_matches(1234, PUBLIC_TITLE " suffix", 1234, TAB));
    assert(!target_matches(1234, "prefix " PUBLIC_TITLE, 1234, TAB));
    assert(!target_matches(1234, "simple-shm", 1234, TAB));
    assert(!target_matches(1234, NULL, 1234, TAB));
    assert(!target_matches(1, PUBLIC_TITLE, 1, TAB));
    assert(!target_matches(1234, PUBLIC_TITLE, 1234, PUBLIC_DUMMY));
    assert(!target_matches(1234, PROMPT_TITLE, 1234, TAB));
    assert(target_matches(1234, PROMPT_TITLE, 1234, PUBLIC_DUMMY));
    return 0;
}
#else
#include <errno.h>
#include <fcntl.h>
#include <linux/input-event-codes.h>
#include <poll.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
#include <libweston/desktop.h>
#include <libweston/version.h>

#if WESTON_VERSION_MAJOR != 15 || WESTON_VERSION_MINOR != 0 || WESTON_VERSION_MICRO != 1
#error This fixture is pinned to the independently admitted Weston 15.0.1 build.
#endif
/* These four backend-only exports are not installed in the public headers.
 * Exact declarations checked against upstream tag 15.0.1:
 * libweston/libweston-internal.h and libweston/backend.h. No ABI guessing,
 * dlopen fallback, downloaded header/code compilation or runtime symbol search.
 */
void weston_seat_init(struct weston_seat *, struct weston_compositor *, const char *);
int weston_seat_init_keyboard(struct weston_seat *, struct xkb_keymap *);
void weston_seat_release(struct weston_seat *);
void notify_key(struct weston_seat *, const struct timespec *, uint32_t,
                enum wl_keyboard_key_state, enum weston_key_state_update);

struct owner {
    struct weston_compositor *compositor;
    struct weston_seat seat;
    bool seat_initialized;
    struct wl_event_source *input;
    struct wl_event_source *timer;
    struct wl_listener destroy;
    struct timespec expires;
    int fd;
    int target_fd[2];
    pid_t target_pid[2];
    bool authentication;
    bool submitted;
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
    if (state->seat_initialized) {
        weston_seat_release(&state->seat);
        state->seat_initialized = false;
    }
    for (unsigned int i = 0; i < 2; ++i) {
        if (state->target_fd[i] >= 0) {
            close(state->target_fd[i]);
            state->target_fd[i] = -1;
        }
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

static bool live_target(struct owner *state, pid_t pid, unsigned int index)
{
    if (state->target_pid[index] != 0 && state->target_pid[index] != pid)
        return false;
    if (state->target_fd[index] < 0) {
        long descriptor = syscall(SYS_pidfd_open, pid, 0);
        if (descriptor < 0 || descriptor > INT_MAX)
            return false;
        state->target_fd[index] = (int)descriptor;
        state->target_pid[index] = pid;
    }
    struct pollfd descriptor = { .fd = state->target_fd[index], .events = POLLIN };
    return poll(&descriptor, 1, 0) == 0 && descriptor.revents == 0;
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

static bool deliver(struct owner *state, struct weston_surface *surface,
                    pid_t pid, enum action action)
{
    struct timespec now;
    unsigned int index = action == PUBLIC_DUMMY ? 1U : 0U;
    if ((action == PUBLIC_DUMMY && (!state->authentication || state->submitted)) ||
        expired(state) || !live_target(state, pid, index) ||
        weston_seat_get_keyboard(&state->seat) == NULL ||
        clock_gettime(CLOCK_MONOTONIC, &now) != 0)
        return false;
    weston_seat_set_keyboard_focus(&state->seat, surface);
    if (expired(state) || !live_target(state, pid, index))
        return false;
    if (action == PUBLIC_DUMMY) {
        /* Only the public literal in testing/native_pam_transaction/module.c.
         * No supplied string, clipboard, credential file or arbitrary keycode.
         * Native fixture uses the default US keymap. All key pairs are released.
         */
        static const uint32_t keys[] = { KEY_P, KEY_U, KEY_B, KEY_L, KEY_I, KEY_C,
            KEY_MINUS, KEY_F, KEY_I, KEY_X, KEY_T, KEY_U, KEY_R, KEY_E, KEY_MINUS,
            KEY_P, KEY_A, KEY_S, KEY_S, KEY_W, KEY_O, KEY_R, KEY_D, KEY_ENTER };
        state->submitted = true;
        for (size_t i = 0; i < sizeof(keys) / sizeof(keys[0]); ++i) {
            if (expired(state) || !live_target(state, pid, index))
                return false;
            notify_key(&state->seat, &now, keys[i], WL_KEYBOARD_KEY_STATE_PRESSED, STATE_UPDATE_AUTOMATIC);
            notify_key(&state->seat, &now, keys[i], WL_KEYBOARD_KEY_STATE_RELEASED, STATE_UPDATE_AUTOMATIC);
        }
        return !expired(state);
    }
    /* Paired releases are unconditional after a press. No held modifier/key
     * survives an action, even when the final deadline fence refuses its reply.
     */
    uint32_t key = action == SPACE ? KEY_SPACE : KEY_TAB;
    if (action == BACKTAB)
        notify_key(&state->seat, &now, KEY_LEFTSHIFT, WL_KEYBOARD_KEY_STATE_PRESSED,
                   STATE_UPDATE_AUTOMATIC);
    notify_key(&state->seat, &now, key, WL_KEYBOARD_KEY_STATE_PRESSED, STATE_UPDATE_AUTOMATIC);
    notify_key(&state->seat, &now, key, WL_KEYBOARD_KEY_STATE_RELEASED, STATE_UPDATE_AUTOMATIC);
    if (action == BACKTAB)
        notify_key(&state->seat, &now, KEY_LEFTSHIFT, WL_KEYBOARD_KEY_STATE_RELEASED,
                   STATE_UPDATE_AUTOMATIC);
    return !expired(state);
}

static int receive(int fd, uint32_t mask, void *data)
{
    struct owner *state = data;
    uint32_t words[4];
    if (fd != state->fd || (mask & (WL_EVENT_HANGUP | WL_EVENT_ERROR)) != 0 ||
        state->requests >= (state->authentication ? AUTH_REQUESTS : MAX_REQUESTS) || expired(state)) {
        retire(state);
        return 0;
    }
    ssize_t size = recv(fd, words, sizeof(words), MSG_DONTWAIT | MSG_TRUNC);
    if (size < 0 && (errno == EAGAIN || errno == EINTR))
        return 0;
    pid_t pid;
    enum action action;
    if (size <= 0 || !request(words, (size_t)size, &pid, &action) ||
        (action == PUBLIC_DUMMY && !state->authentication)) {
        retire(state);
        return 0;
    }
    ++state->requests;
    unsigned int examined = 0, matches = 0;
    struct weston_surface *target = NULL;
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
                           weston_desktop_surface_get_title(surface), pid, action)) {
            target = view->surface;
            ++matches;
        }
    }
    char reply = 'R';
    if (matches == 1 && deliver(state, target, pid, action))
        reply = 'K';
    if (send(fd, &reply, sizeof(reply), MSG_DONTWAIT | MSG_NOSIGNAL) != sizeof(reply) ||
        state->requests == (state->authentication ? AUTH_REQUESTS : MAX_REQUESTS) || expired(state))
        retire(state);
    return 0;
}

WL_EXPORT int wet_module_init(struct weston_compositor *compositor, int *argc, char *argv[]);
WL_EXPORT int wet_module_init(struct weston_compositor *compositor, int *argc, char *argv[])
{
    (void)argc;
    (void)argv;
    const char *text = getenv("WBG_NATIVE_INPUT_FD");
    if (text == NULL || strnlen(text, 11) > 10 || *text < '1' || *text > '9' ||
        getppid() != 1 || getuid() == 0 || getuid() != geteuid() || getgid() != getegid())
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
        length != sizeof(peer) || peer.pid != 1 || peer.uid != 0 || peer.gid != 0 ||
        getsockopt(fd, SOL_SOCKET, SO_TYPE, &kind, &kind_length) != 0 ||
        kind_length != sizeof(kind) || kind != SOCK_SEQPACKET)
        return -1;
    struct owner *state = calloc(1, sizeof(*state));
    if (state == NULL)
        return -1;
    state->fd = fd;
    state->target_fd[0] = -1;
    state->target_fd[1] = -1;
    const char *authentication = getenv("WBG_NATIVE_INPUT_AUTH");
    if (authentication != NULL && strcmp(authentication, "1") != 0)
        goto failure;
    state->authentication = authentication != NULL;
    if (unsetenv("WBG_NATIVE_INPUT_AUTH") != 0)
        goto failure;
    state->compositor = compositor;
    int flags = fcntl(fd, F_GETFL);
    if (flags < 0 || (flags & O_NONBLOCK) == 0 || fcntl(fd, F_SETFD, FD_CLOEXEC) != 0 ||
        unsetenv("WBG_NATIVE_INPUT_FD") != 0 || clock_gettime(CLOCK_MONOTONIC, &state->expires) != 0)
        goto failure;
    state->expires.tv_sec += 30;
    weston_seat_init(&state->seat, compositor, "wobbegong-test-input");
    state->seat_initialized = true;
    if (weston_seat_init_keyboard(&state->seat, NULL) != 0)
        goto failure;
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
