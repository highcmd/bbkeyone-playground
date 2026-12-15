#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <poll.h>
#include <time.h>
#include <linux/input.h>
#include <sys/ioctl.h>

#define MAXDEV 32
static int fds[MAXDEV];
static char names[MAXDEV][64];
static int logfd = -1;

static void logline(const char *s) {
    if (logfd < 0) {
        logfd = open("/haret_sd/haret-lineage/input.log", O_WRONLY|O_CREAT|O_APPEND, 0644);
        if (logfd < 0) return;
    }
    write(logfd, s, strlen(s));
}

static long long now_ms(void) {
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long long)ts.tv_sec*1000 + ts.tv_nsec/1000000;
}

static void rescan(void) {
    char path[64], name[64];
    for (int i = 0; i < MAXDEV; i++) {
        if (fds[i] >= 0) continue;
        snprintf(path, sizeof path, "/dev/input/event%d", i);
        int fd = open(path, O_RDONLY|O_NONBLOCK|O_CLOEXEC);
        if (fd < 0) continue;
        memset(name, 0, sizeof name);
        ioctl(fd, EVIOCGNAME(sizeof name - 1), name);
        fds[i] = fd;
        snprintf(names[i], sizeof names[i], "%s", name);
        char b[256];
        snprintf(b, sizeof b, "%lld [IN] open event%d name='%s'\n", now_ms(), i, name);
        logline(b);
    }
}

int main(void) {
    for (int i = 0; i < MAXDEV; i++) fds[i] = -1;
    char hdr[128];
    snprintf(hdr, sizeof hdr, "%lld [IN] haret_input start pid=%d\n", now_ms(), getpid());
    logline(hdr);
    for (;;) {
        rescan();
        struct pollfd pfds[MAXDEV];
        int map[MAXDEV], n = 0;
        for (int i = 0; i < MAXDEV; i++) {
            if (fds[i] >= 0) {
                pfds[n].fd = fds[i]; pfds[n].events = POLLIN; pfds[n].revents = 0;
                map[n] = i; n++;
            }
        }
        int r = poll(pfds, n, 1000);
        if (r > 0) {
            for (int k = 0; k < n; k++) {
                if (!(pfds[k].revents & (POLLIN|POLLERR|POLLHUP))) continue;
                int idx = map[k];
                struct input_event ev[32];
                ssize_t rd;
                while ((rd = read(fds[idx], ev, sizeof ev)) > 0) {
                    int cnt = rd / sizeof(struct input_event);
                    for (int j = 0; j < cnt; j++) {
                        if (ev[j].type == EV_SYN) continue;
                        char b[192];
                        snprintf(b, sizeof b, "%lld ev%d(%s) t=%u c=%u v=%d\n",
                                 now_ms(), idx, names[idx], ev[j].type, ev[j].code, ev[j].value);
                        logline(b);
                    }
                    if (logfd >= 0) fdatasync(logfd);
                }
            }
        }
    }
    return 0;
}
