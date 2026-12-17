/* Linux/glibc-only deallocation observer for a fixed, public test marker.
 * Loaded only into the isolated fixture; it never prints allocation contents.
 * The marker is not a password, key, message or production secret.
 */
#define _GNU_SOURCE
#include <malloc.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

extern void __libc_free(void *pointer);
static _Atomic unsigned long matches;
static const unsigned char marker[] =
    "WOBBEGONG_PUBLIC_PICKLE_CLEANUP_MARKER_20261016_0123456789";

void free(void *pointer) {
    if (pointer != NULL) {
        const size_t length = malloc_usable_size(pointer);
        /* Every fixture plaintext is below 64 KiB. Bounded unsigned-char reads
         * occur while the allocation is still live, never after libc frees it.
         */
        if (length >= sizeof(marker) - 1 && length <= 1024 * 1024) {
            const unsigned char *bytes = pointer;
            for (size_t i = 0; i <= length - (sizeof(marker) - 1); ++i) {
                if (memcmp(bytes + i, marker, sizeof(marker) - 1) == 0) {
                    atomic_fetch_add_explicit(&matches, 1, memory_order_relaxed);
                    break;
                }
            }
        }
    }
    __libc_free(pointer);
}

__attribute__((destructor)) static void report(void) {
    dprintf(STDERR_FILENO, "WOBBEGONG_PICKLE_CLEANUP_MATCHES=%lu\n",
            atomic_load_explicit(&matches, memory_order_relaxed));
}
