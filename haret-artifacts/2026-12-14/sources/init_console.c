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


int main(void)
{
    int fd, i, rc = -1;
    mkdir("/dev",0755); mkdir("/proc",0755); mkdir("/sys",0755); mkdir("/cache",0755); mkdir("/tmp",0755);
    mount("proc","/proc","proc",0,NULL);
    mount("sysfs","/sys","sysfs",0,NULL);
    mount("tmpfs","/tmp","tmpfs",0,NULL);
    mknod("/dev/kmsg", S_IFCHR|0600, makedev(1,11));
    mknod("/dev/null", S_IFCHR|0666, makedev(1,3));
    mknod("/dev/console", S_IFCHR|0600, makedev(5,1));
    mknod("/dev/tty0", S_IFCHR|0600, makedev(4,0));
    mknod("/dev/tty1", S_IFCHR|0600, makedev(4,1));
    mknod("/dev/vcsa0", S_IFCHR|0600, makedev(7,128));
    mknod("/dev/fb0", S_IFCHR|0600, makedev(29,0));
    kmsg("haret-con: init running\n");

    for (i = 0; i < 40; i++) { fd = open("/dev/fb0", O_RDWR); if (fd >= 0) break; usleep(200000); }
    if (fd >= 0) { ioctl(fd, FBIOBLANK, FB_BLANK_UNBLANK); close(fd);
        wfile("/sys/class/leds/lcd-backlight/brightness","255\n"); }

    for (i = 0; i < 20; i++) { rc = mount_cache(); if (rc == 0) break; usleep(250000); }
    if (rc != 0) { kmsg("haret-con: cache mount failed\n"); reboot(RB_AUTOBOOT); for(;;) pause(); }
    kmsg("haret-con: cache mounted\n");
    chmod("/cache", 0755); mkdir("/cache/haret", 0777); chmod("/cache/haret", 0777);

    fd = open("/dev/tty0", O_RDWR);
    if (fd >= 0) {
        const char *banner =
            "\033[2J\033[H"
            "HARET CONSOLE TEST\n"
            "Alpine warm-boot: VT/fbcon\n"
            "line3: 0123456789 ABCDEFGHIJKLMNOPQRSTUVWXYZ\n"
            "line4: klawiatura test pozniej\n";
        write(fd, banner, strlen(banner));
        close(fd);
        kmsg("haret-con: banner written to /dev/tty0\n");
    } else kmsg("haret-con: open tty0 failed\n");

    { /* vtconsole bind state */
        int out = open("/cache/haret/vtcon.txt", O_WRONLY|O_CREAT|O_TRUNC, 0644);
        if (out >= 0) {
            const char *files[] = {"/sys/class/vtconsole/vtcon0/name","/sys/class/vtconsole/vtcon0/bind",
                                   "/sys/class/vtconsole/vtcon1/name","/sys/class/vtconsole/vtcon1/bind"};
            for (i = 0; i < 4; i++) {
                int f = open(files[i], O_RDONLY); char b[256]; int n;
                if (f >= 0) { n = read(f, b, sizeof b - 1); if (n > 0) { write(out, files[i], strlen(files[i])); write(out, ": ", 2); write(out, b, n); write(out,"\n",1);} close(f); }
            }
            close(out);
        }
    }

    usleep(300000);
    fd = open("/dev/vcsa0", O_RDONLY);
    if (fd >= 0) {
        unsigned char hdr[4]; int n = read(fd, hdr, 4);
        if (n == 4) {
            int rows = hdr[0], cols = hdr[1];
            size_t sz = (size_t)rows * cols * 2;
            unsigned char *buf = malloc(sz);
            n = read(fd, buf, sz);
            if (n > 0) {
                int out = open("/cache/haret/console.txt", O_WRONLY|O_CREAT|O_TRUNC, 0644);
                int outb = open("/cache/haret/vcsa.bin", O_WRONLY|O_CREAT|O_TRUNC, 0644);
                if (outb >= 0) { write(outb, hdr, 4); write(outb, buf, n); close(outb); }
                if (out >= 0) {
                    char lb[256];
                    int m = snprintf(lb, sizeof lb, "vcsa rows=%d cols=%d\n", rows, cols);
                    write(out, lb, m);
                    for (int r = 0; r < rows && r < 60; r++) {
                        int len = 0;
                        for (int c = 0; c < cols; c++) {
                            unsigned char ch = buf[(r*cols + c)*2];
                            if (!ch) ch = ' ';
                            if (len < (int)sizeof(lb)-2) lb[len++] = ch;
                        }
                        while (len > 0 && lb[len-1] == ' ') len--;
                        lb[len++] = '\n';
                        write(out, lb, len);
                    }
                    close(out);
                }
                { char b[96]; int m = snprintf(b,sizeof b,"haret-con: vcsa %dx%d read %d bytes\n", rows, cols, n); if (m>0) kmsg(b); }
            }
        }
        close(fd);
    } else kmsg("haret-con: open vcsa0 failed\n");

    dump_kmsg("/cache/haret/console_kmsg.log");
    sync();
    umount("/cache");
    sync();
    usleep(500000);
    kmsg("haret-con: rebooting\n");
    reboot(RB_AUTOBOOT);
    for (;;) pause();
}
