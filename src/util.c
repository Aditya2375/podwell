#define _GNU_SOURCE
#include "podwell.h"
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>

void pw_die(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    fputs("podwell: ", stderr);
    vfprintf(stderr, fmt, ap);
    fputc('\n', stderr);
    va_end(ap);
    exit(1);
}

void pw_die_errno(const char *what) {
    pw_die("%s: %s", what, strerror(errno));
}

void *pw_xmalloc(size_t n) {
    void *p = malloc(n ? n : 1);
    if (!p) pw_die("out of memory");
    return p;
}

void pw_write_file(const char *path, const char *data) {
    int fd = open(path, O_WRONLY | O_CLOEXEC);
    if (fd < 0) pw_die_errno(path);
    size_t len = strlen(data), off = 0;
    while (off < len) {
        ssize_t w = write(fd, data + off, len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            int e = errno;
            close(fd);
            errno = e;
            pw_die_errno(path);
        }
        off += (size_t)w;
    }
    if (close(fd) < 0) pw_die_errno(path);
}

int pw_path_safe(const char *path) {
    if (!path || path[0] != '/') return 0;
    size_t n = strlen(path);
    if (n == 0 || n >= PODWELL_MAX_PATH) return 0;
    /* reject any ".." path element */
    const char *p = path;
    while (*p) {
        while (*p == '/') p++;
        const char *start = p;
        while (*p && *p != '/') p++;
        if ((size_t)(p - start) == 2 && start[0] == '.' && start[1] == '.') return 0;
    }
    return 1;
}

void pw_gen_id(char out[PODWELL_ID_LEN + 1]) {
    static const char alphabet[] = "abcdefghijklmnopqrstuvwxyz0123456789";
    unsigned char buf[PODWELL_ID_LEN];
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0) pw_die_errno("/dev/urandom");
    size_t off = 0;
    while (off < sizeof buf) {
        ssize_t r = read(fd, buf + off, sizeof buf - off);
        if (r <= 0) pw_die_errno("read /dev/urandom");
        off += (size_t)r;
    }
    close(fd);
    for (size_t i = 0; i < sizeof buf; i++) out[i] = alphabet[buf[i] % 36];
    out[PODWELL_ID_LEN] = '\0';
}
