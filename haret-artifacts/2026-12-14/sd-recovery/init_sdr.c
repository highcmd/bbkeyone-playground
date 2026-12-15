#define _GNU_SOURCE
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/reboot.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <linux/fb.h>
#include <linux/input.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <poll.h>
#include <errno.h>

static int kfd = -1;
static void kmsg(const char *s){ if(kfd<0) kfd=open("/dev/kmsg",O_WRONLY); if(kfd>=0){ write(kfd,s,strlen(s)); } }
static void wfile(const char *path, const char *val){
    int f = open(path, O_WRONLY);
    if (f >= 0) { write(f, val, strlen(val)); close(f); }
}

static void load_module(const char *path)
{
    int f = open(path, O_RDONLY);
    if (f < 0) { kmsg("haret-t2: module open failed\n"); return; }
    off_t sz = lseek(f, 0, SEEK_END);
    lseek(f, 0, SEEK_SET);
    void *buf = malloc(sz > 0 ? sz : 1);
    ssize_t n = read(f, buf, sz);
    close(f);
    long r = -1;
    if (n == sz)
        r = syscall(SYS_init_module, buf, (unsigned long)sz, "");
    char b[96]; int m = snprintf(b, sizeof b,
        "haret-t2: insmod rc=%ld sz=%ld\n", r, (long)sz); if (m > 0) kmsg(b);
    free(buf);
}

static void dump_grep(const char *path, const char *tag, const char *needle){
    int f = open(path, O_RDONLY);
    if (f < 0) return;
    char buf[4096]; int n;
    while ((n = read(f, buf, sizeof buf - 1)) > 0) {
        buf[n] = 0;
        char *p2 = buf, *nl;
        while ((nl = strchr(p2, '\n'))) {
            *nl = 0;
            if (*p2 && strstr(p2, needle)) {
                char l[220]; int m=snprintf(l,sizeof l,"haret-t2: %s: %s\n",tag,p2); if(m>0)kmsg(l);
            }
            p2 = nl + 1;
        }
    }
    close(f);
}
static void dump_file(const char *path, const char *tag){
    int f = open(path, O_RDONLY);
    if (f < 0) { char b[96]; int n=snprintf(b,sizeof b,"haret-t2: DUMP %s open fail\n",tag); if(n>0)kmsg(b); return; }
    char buf[2048]; int n;
    while ((n = read(f, buf, sizeof buf - 1)) > 0) {
        buf[n] = 0;
        char *p2 = buf, *nl;
        while ((nl = strchr(p2, '\n'))) {
            *nl = 0;
            if (*p2) { char l[220]; int m=snprintf(l,sizeof l,"haret-t2: %s: %s\n",tag,p2); if(m>0)kmsg(l); }
            p2 = nl + 1;
        }
    }
    close(f);
}

static int mount_cache(void)
{
    FILE *f = fopen("/proc/partitions", "r");
    char line[256], name[64];
    int maj, min; unsigned long blocks;
    if (f) {
        while (fgets(line, sizeof line, f)) {
            if (sscanf(line, "%d %d %lu %63s", &maj, &min, &blocks, name) == 4 &&
                strcmp(name, "mmcblk0p55") == 0) {
                unlink("/dev/cachedev");
                mknod("/dev/cachedev", S_IFBLK|0600, makedev(maj, min));
                if (mount("/dev/cachedev", "/cache", "ext4", 0, "") == 0) { fclose(f); return 0; }
                char b[96]; int n=snprintf(b,sizeof b,"haret-t2: cache mount err %d\n", errno); if(n>0)kmsg(b);
            }
        }
        fclose(f);
    }
    unlink("/dev/cachedev");
    mknod("/dev/cachedev", S_IFBLK|0600, makedev(179,55));
    return mount("/dev/cachedev", "/cache", "ext4", 0, "");
}

static void dump_kmsg(const char *path)
{
    int in = open("/dev/kmsg", O_RDONLY|O_NONBLOCK);
    int out = open(path, O_WRONLY|O_CREAT|O_TRUNC, 0644);
    char b[4096]; int n, total=0;
    if (in < 0 || out < 0) { kmsg("haret-t2: kmsg dump open failed\n"); if(in>=0)close(in); if(out>=0)close(out); return; }
    while ((n = read(in, b, sizeof b)) > 0) { write(out, b, n); total += n; if (total > (4<<20)) break; }
    close(in); close(out);
    char m[96]; int l = snprintf(m,sizeof m,"haret-t2: kmsg dumped %d bytes\n", total); if(l>0) kmsg(m);
}


#include <dirent.h>

static void say(const char *s)
{
    int t = open("/dev/tty0", O_WRONLY);
    if (t >= 0) { write(t, s, strlen(s)); close(t); }
}

static pid_t start_prog(const char *path)
{
    pid_t p = fork();
    if (p == 0) { execl(path, path, (char *)NULL); _exit(127); }
    return p;
}

static pid_t start_on_tty(const char *path, char *const argv[])
{
    pid_t p = fork();
    if (p == 0) {
        int t;
        setsid();
        t = open("/dev/tty0", O_RDWR);
        if (t >= 0) { ioctl(t, 0x540E, 0); dup2(t,0); dup2(t,1); dup2(t,2); if (t > 2) close(t); }
        execv(path, argv);
        _exit(127);
    }
    return p;
}

static int find_sd(int *maj, int *min, char *names, int namesz)
{
    FILE *f = fopen("/proc/partitions", "r");
    char line[256], name[64];
    int ma, mi, got_part = 0, got_disk = 0, disk_maj = 0, disk_min = 0;
    unsigned long blocks;
    names[0] = 0;
    if (!f) return 0;
    while (fgets(line, sizeof line, f)) {
        if (sscanf(line, "%d %d %lu %63s", &ma, &mi, &blocks, name) == 4) {
            if (strlen(names) + strlen(name) + 2 < (size_t)namesz) { strcat(names, name); strcat(names, " "); }
            if (strncmp(name, "mmcblk", 6) == 0) {
                if (strchr(name, 'p')) {
                    if (!got_part || strstr(name, "p1")) { *maj = ma; *min = mi; got_part = 1; }
                } else {
                    if (!got_disk) { disk_maj = ma; disk_min = mi; got_disk = 1; }
                }
            }
        }
    }
    fclose(f);
    if (!got_part && got_disk) { *maj = disk_maj; *min = disk_min; }
    return got_part ? 1 : (got_disk ? 2 : 0);
}

static void dump_kmsg_path(const char *path)
{
    int in = open("/dev/kmsg", O_RDONLY|O_NONBLOCK);
    int out = open(path, O_WRONLY|O_CREAT|O_TRUNC, 0644);
    char b[4096]; int n, total=0;
    if (in < 0 || out < 0) { if(in>=0)close(in); if(out>=0)close(out); return; }
    while ((n = read(in, b, sizeof b)) > 0) { write(out, b, n); total += n; if (total > (4<<20)) break; }
    close(in); close(out);
}

int main(void)
{
    int fd, i, rc, maj = 0, min = 0;
    char names[512];
    int sdmounted = 0;
    mkdir("/dev",0755); mkdir("/proc",0755); mkdir("/sys",0755); mkdir("/tmp",0755); mkdir("/sdcard",0755);
    mount("proc","/proc","proc",0,NULL);
    mount("sysfs","/sys","sysfs",0,NULL);
    mount("tmpfs","/tmp","tmpfs",0,NULL);
    mknod("/dev/kmsg", S_IFCHR|0600, makedev(1,11));
    mknod("/dev/null", S_IFCHR|0666, makedev(1,3));
    mknod("/dev/console", S_IFCHR|0600, makedev(5,1));
    mknod("/dev/tty0", S_IFCHR|0600, makedev(4,0));
    mknod("/dev/vcsa0", S_IFCHR|0600, makedev(7,128));
    mknod("/dev/fb0", S_IFCHR|0600, makedev(29,0));
    mknod("/dev/i2c-8", S_IFCHR|0600, makedev(89,8));
    mknod("/dev/uinput", S_IFCHR|0600, makedev(10,223));
    kmsg("haret-sdr: SD recovery init running\n");
    for (i = 0; i < 40; i++) { fd = open("/dev/fb0", O_RDWR); if (fd >= 0) break; usleep(200000); }
    if (fd >= 0) { ioctl(fd, FBIOBLANK, FB_BLANK_UNBLANK); close(fd); wfile("/sys/class/leds/lcd-backlight/brightness","255\n"); }

    start_prog("/con");
    usleep(300000);
    for (i = 0; i < 75; i++) { if (find_sd(&maj, &min, names, sizeof names)) break; usleep(200000); }
    if (maj) {
        unlink("/dev/sdblk");
        mknod("/dev/sdblk", S_IFBLK|0600, makedev(maj, min));
        rc = -1;
        for (i = 0; i < 20 && rc != 0; i++) {
            rc = mount("/dev/sdblk", "/sdcard", "vfat", 0, "");
            if (rc != 0) rc = mount("/dev/sdblk", "/sdcard", "exfat", 0, "");
            if (rc != 0) usleep(250000);
        }
        if (rc == 0) {
            sdmounted = 1;
            kmsg("haret-sdr: SD mounted at /sdcard\n");
            dump_kmsg_path("/sdcard/haret_kmsg.log");
            {
                int out = open("/sdcard/haret_boot.txt", O_WRONLY|O_CREAT|O_APPEND, 0644);
                if (out >= 0) { const char *m = "haret sd recovery boot OK\n"; write(out, m, strlen(m)); close(out); }
            }
        }
    }
    if (!sdmounted) {
        char b[200]; int n = snprintf(b, sizeof b, "SD mount failed (maj=%d min=%d parts=%s)\n", maj, min, names);
        if (n > 0) { say(b); kmsg(b); }
    }
    start_prog("/kbd");
    usleep(300000);
    if (sdmounted) {
        say("\nHARET SD RECOVERY ready. eMMC is DISABLED in DTB; SD at /sdcard\n");
        char *argv[] = { "/bin/sh", "/menu.sh", NULL };
        start_on_tty("/bin/sh", argv);
    } else {
        say("\nHARET SD RECOVERY: NO SD CARD MOUNTED. Dropping to shell.\n");
        char *argv[] = { "/bin/sh", "-i", NULL };
        start_on_tty("/bin/sh", argv);
    }
    kmsg("haret-sdr: menu shell started (no auto-reboot)\n");
    for (;;) pause();
}
