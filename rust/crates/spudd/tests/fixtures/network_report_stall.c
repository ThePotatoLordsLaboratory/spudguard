/* Linux integration fixture for console_live.rs. The mount namespace supplies /fixture.
 * Pause only the descriptor-relative open of the synthetic, read-only daily document. */
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdarg.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

static int report_open(int dirfd, const char *name, int flags, mode_t mode) {
    if (dirfd != AT_FDCWD && !strcmp(name, "2023-11-13.json")
        && (flags & O_NOFOLLOW) && access("/fixture/stall", F_OK) == 0) {
        int marker = syscall(SYS_openat, AT_FDCWD, "/fixture/at-report-open",
                             O_WRONLY | O_CREAT | O_CLOEXEC, 0600);
        if (marker >= 0) close(marker);
        while (access("/fixture/stall", F_OK) == 0) usleep(10000);
    }
    return syscall(SYS_openat, dirfd, name, flags, mode);
}

#define OPEN_WRAPPER(symbol) \
int symbol(int dirfd, const char *name, int flags, ...) { \
    mode_t mode = 0; \
    if ((flags & O_CREAT) || (flags & O_TMPFILE) == O_TMPFILE) { \
        va_list args; va_start(args, flags); mode = va_arg(args, mode_t); va_end(args); \
    } \
    return report_open(dirfd, name, flags, mode); \
}
OPEN_WRAPPER(openat)
OPEN_WRAPPER(openat64)
