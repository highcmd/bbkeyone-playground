#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <sys/stat.h>
#include <sys/mount.h>
#include <sys/sysmacros.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <sys/syscall.h>
#include <linux/loop.h>

static int kfd = -1;

static void klog(const char *fmt, ...)
{
    char b[512];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(b, sizeof b, fmt, ap);
    va_end(ap);
    if (kfd < 0) kfd = open("/dev/kmsg", O_WRONLY);
    if (kfd >= 0 && n > 0) {
        char t[640];
        int m = snprintf(t, sizeof t, "<6>haret-lin: %s\n", b);
        if (m > 0) { ssize_t wr = write(kfd, t, m); (void)wr; }
    }
}

static void mknode(const char *path, mode_t mode, dev_t dev)
{
    unlink(path);
    if (mknod(path, mode, dev) != 0)
        klog("mknod %s errno=%d", path, errno);
}

static int find_sd(char *devpath, size_t sz)
{
    FILE *f = fopen("/proc/partitions", "r");
    if (!f) { klog("open /proc/partitions errno=%d", errno); return -1; }
    char line[256], name[64];
    int maj, mi;
    unsigned long blocks;
    while (fgets(line, sizeof line, f)) {
        if (sscanf(line, "%d %d %lu %63s", &maj, &mi, &blocks, name) == 4) {
            if (strncmp(name, "mmcblk", 6) == 0 && strchr(name, 'p') && blocks > 10000000UL) {
                snprintf(devpath, sz, "/dev/%s", name);
                mknode(devpath, S_IFBLK | 0600, makedev(maj, mi));
                klog("sd partition %s maj=%d min=%d blocks=%lu", name, maj, mi, blocks);
                fclose(f);
                return 0;
            }
        }
    }
    fclose(f);
    return -1;
}

int main(void)
{
    mkdir("/dev", 0755);
    mkdir("/proc", 0755);
    mkdir("/sys", 0755);
    mkdir("/mnt", 0755);
    mkdir("/haret_sd", 0755);
    mknode("/dev/console", S_IFCHR | 0600, makedev(5, 1));
    mknode("/dev/kmsg", S_IFCHR | 0600, makedev(1, 11));
    klog("init wrapper starting");

    if (mount("proc", "/proc", "proc", 0, NULL) != 0)
        klog("mount proc errno=%d", errno);
    if (mount("sysfs", "/sys", "sysfs", 0, NULL) != 0)
        klog("mount sysfs errno=%d", errno);

    char sddev[64] = {0};
    int found = -1;
    for (int i = 0; i < 100; i++) {
        if (find_sd(sddev, sizeof sddev) == 0) { found = 0; break; }
        usleep(100000);
    }
    if (found != 0) {
        klog("no SD partition found, continuing with no loops");
    } else {
        errno = 0;
        int mr = mount(sddev, "/haret_sd", "exfat", 0, NULL);
        if (mr != 0) {
            int e1 = errno;
            errno = 0;
            mr = mount(sddev, "/haret_sd", "vfat", 0, NULL);
            klog("mount exfat rc=%d/%d vfat rc=%d errno=%d", e1, 0, mr, errno);
        } else {
            klog("mounted SD exfat");
        }
        const char *files[3] = { "system.raw.img", "vendor.raw.img", "data.img" };
        for (int i = 0; i < 3; i++) {
            char path[256];
            snprintf(path, sizeof path, "/haret_sd/haret-lineage/%s", files[i]);
            int rw = (i == 2);
            int bfd = open(path, rw ? O_RDWR : O_RDONLY);
            if (bfd < 0) {
                klog("open %s errno=%d", path, errno);
                continue;
            }
            char lpath[32];
            snprintf(lpath, sizeof lpath, "/dev/loop%d", i);
            mknode(lpath, S_IFBLK | 0600, makedev(7, i));
            int lfd = open(lpath, O_RDWR);
            if (lfd < 0) {
                klog("open %s errno=%d", lpath, errno);
                close(bfd);
                continue;
            }
            errno = 0;
            int rc = ioctl(lfd, LOOP_SET_FD, bfd);
            klog("loop%d <- %s rc=%d errno=%d", i, files[i], rc, errno);
            close(lfd);
            close(bfd);
        }
        /* Expose the stock /firmware/image copy (on SD) as /firmware so
         * userspace QSEEComApps and firmware loaders find their .mdt files
         * without touching the eMMC firmware partition. */
        mkdir("/firmware", 0755);
        errno = 0;
        if (mount("/haret_sd/haret-lineage/firmware", "/firmware", NULL, MS_BIND, NULL) != 0)
            klog("bind firmware errno=%d", errno);
        else
            klog("bind-mounted firmware from SD");
    }

    /* HARET: no auto-reboot here; haret-ctl in init.rc controls the session timeout. */

    klog("exec /init");
    char *argv[] = { "/init", NULL };
    execve("/init", argv, environ);
    klog("execve init failed errno=%d", errno);
    for (;;) pause();
    return 0;
}
