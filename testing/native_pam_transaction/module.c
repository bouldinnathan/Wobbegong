/* Synthetic test module, NEVER an installed pam_unix replacement.
 * Only public fixture bytes and fixed event codes; no account lookup/helpers.
 * Loaded only by the owned chroot runner with its exact two-line policy.
 */
#define _POSIX_C_SOURCE 200809L
#include <security/pam_modules.h>
#include <security/pam_appl.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static int event(char value) {
    int fd = open("/pam-events", O_WRONLY | O_APPEND | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return PAM_SYSTEM_ERR;
    int ok = write(fd, &value, 1) == 1;
    if (close(fd) != 0) ok = 0;
    return ok ? PAM_SUCCESS : PAM_SYSTEM_ERR;
}

static void cleanup(pam_handle_t *handle, void *data, int status) {
    (void)handle; (void)data; (void)status;
    (void)event('D');
}

static int prompt(pam_handle_t *handle, int style) {
    const void *item = NULL;
    if (event('P') != PAM_SUCCESS || pam_get_item(handle, PAM_CONV, &item) != PAM_SUCCESS || !item)
        return PAM_SYSTEM_ERR;
    const struct pam_conv *conv = item;
    const struct pam_message message = {style, "public fixture prompt"};
    const struct pam_message *messages[] = {&message};
    struct pam_response *response = NULL;
    int result = conv->conv(1, messages, &response, conv->appdata_ptr);
    if (result == PAM_SUCCESS && style == PAM_PROMPT_ECHO_OFF
        && (!response || !response[0].resp || response[0].resp_retcode != 0
            || strcmp(response[0].resp, "public-fixture-password") != 0))
        result = PAM_AUTH_ERR;
    if (response) {
        if (response[0].resp) {
            volatile char *bytes = response[0].resp;
            size_t count = strlen(response[0].resp);
            while (count) bytes[--count] = 0;
            free(response[0].resp);
        }
        free(response);
    }
    return result;
}

static void slow(void) {
    struct timespec duration = {0, 100000000};
    while (nanosleep(&duration, &duration) != 0) {}
}

PAM_EXTERN int pam_sm_authenticate(pam_handle_t *handle, int flags, int argc, const char **argv) {
    (void)argv;
    const void *item = NULL;
    if (argc != 0 || flags != (PAM_DISALLOW_NULL_AUTHTOK | PAM_SILENT)
        || event('A') != PAM_SUCCESS
        || pam_get_item(handle, PAM_USER, &item) != PAM_SUCCESS || !item
        || pam_set_data(handle, "public-fixture", NULL, cleanup) != PAM_SUCCESS)
        return PAM_SYSTEM_ERR;
    const char *user = item;
    if (strcmp(user, "noprompt") == 0) return PAM_SUCCESS;
    if (strcmp(user, "echoon") == 0) { (void)prompt(handle, PAM_PROMPT_ECHO_ON); return PAM_SUCCESS; }
    if (strcmp(user, "info") == 0) { (void)prompt(handle, PAM_TEXT_INFO); return PAM_SUCCESS; }
    if (strcmp(user, "error") == 0) { (void)prompt(handle, PAM_ERROR_MSG); return PAM_SUCCESS; }
    int result = prompt(handle, PAM_PROMPT_ECHO_OFF);
    if (result != PAM_SUCCESS) return result;
    if (strcmp(user, "repeat") == 0) { (void)prompt(handle, PAM_PROMPT_ECHO_OFF); return PAM_SUCCESS; }
    if (strcmp(user, "changedauth") == 0) return pam_set_item(handle, PAM_USER, "other-fixture");
    if (strcmp(user, "changedservice") == 0) return pam_set_item(handle, PAM_SERVICE, "other-fixture");
    if (strcmp(user, "authdeny") == 0) return PAM_AUTH_ERR;
    if (strcmp(user, "authincomplete") == 0) return PAM_INCOMPLETE;
    if (strcmp(user, "slowauth") == 0) slow();
    /* Owned supervised-worker fixture only; parent must kill/reap this call. */
    if (strcmp(user, "authstall") == 0) {
        struct timespec stalled = {30, 0};
        while (nanosleep(&stalled, &stalled) != 0) {}
    }
    return PAM_SUCCESS;
}

PAM_EXTERN int pam_sm_acct_mgmt(pam_handle_t *handle, int flags, int argc, const char **argv) {
    (void)argv;
    const void *item = NULL;
    if (argc != 0 || flags != (PAM_DISALLOW_NULL_AUTHTOK | PAM_SILENT)
        || event('C') != PAM_SUCCESS
        || pam_get_item(handle, PAM_USER, &item) != PAM_SUCCESS || !item)
        return PAM_SYSTEM_ERR;
    const char *user = item;
    if (strcmp(user, "accountdeny") == 0) return PAM_PERM_DENIED;
    if (strcmp(user, "accountexpired") == 0) return PAM_ACCT_EXPIRED;
    if (strcmp(user, "newtoken") == 0) return PAM_NEW_AUTHTOK_REQD;
    if (strcmp(user, "accountincomplete") == 0) return PAM_INCOMPLETE;
    if (strcmp(user, "changedaccount") == 0) return pam_set_item(handle, PAM_USER, "other-fixture");
    if (strcmp(user, "accountprompt") == 0) { (void)prompt(handle, PAM_PROMPT_ECHO_OFF); return PAM_SUCCESS; }
    if (strcmp(user, "slowaccount") == 0) slow();
    return PAM_SUCCESS;
}
