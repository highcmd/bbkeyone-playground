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
    mkdir("/dev", 0755);
    mkdir("/proc", 0755);
    mkdir("/cache", 0755);
    mount("proc","/proc","proc",0,NULL);
    mkdir("/sys", 0755);
    mount("sysfs","/sys","sysfs",0,NULL);
    mkdir("/sys/kernel/debug", 0755);
    mount("debugfs","/sys/kernel/debug","debugfs",0,NULL);
    mknod("/dev/kmsg", S_IFCHR|0600, makedev(1,11));
    mknod("/dev/fb0", S_IFCHR|0600, makedev(29,0));
    kmsg("haret-t2: init running\n");

    int fd = -1;
    for (int t = 0; t < 40 && fd < 0; t++) {
        fd = open("/dev/fb0", O_RDWR);
        if (fd < 0) { usleep(200000); }
    }
    if (fd >= 0) {
        ioctl(fd, FBIOBLANK, FB_BLANK_UNBLANK);
        struct fb_var_screeninfo vi; struct fb_fix_screeninfo fi;
        if (ioctl(fd, FBIOGET_VSCREENINFO, &vi)==0 && ioctl(fd, FBIOGET_FSCREENINFO, &fi)==0) {
            size_t sz = (size_t)fi.line_length * vi.yres;
            uint8_t *p = mmap(NULL, sz, PROT_READ|PROT_WRITE, MAP_SHARED, fd, 0);
            if (p != MAP_FAILED) {
                uint32_t *pp = (uint32_t *)p;
                uint32_t colors[3] = {0x00FF0000u, 0x0000FF00u, 0x000000FFu}; /* ARGB: red, green, blue */
                size_t px = sz / 4, band = px / 3;
                for (size_t i = 0; i < px; i++)
                    pp[i] = colors[i < band ? 0 : (i < 2*band ? 1 : 2)];
                vi.yoffset = 0; vi.activate = FB_ACTIVATE_NOW;
                int prc = ioctl(fd, FBIOPAN_DISPLAY, &vi);
                wfile("/sys/class/leds/lcd-backlight/brightness", "255\n");
                char b[160]; int n=snprintf(b,sizeof b,
                    "haret-t2: BANDS painted %ux%u bpp=%u stride=%u pan rc=%d\n",
                    vi.xres,vi.yres,vi.bits_per_pixel,fi.line_length,prc); if(n>0)kmsg(b);
                dump_file("/proc/bus/input/devices", "INDEV");
                dump_file("/proc/interrupts", "IRQ1");
                wfile("/sys/class/leds/lcd-backlight/brightness", "255\n");
                load_module("/haretdiag.ko");
                dump_file("/proc/interrupts", "IRQ2");
                munmap(p, sz);
            } else kmsg("haret-t2: mmap fb failed\n");
        } else kmsg("haret-t2: fb ioctl failed\n");
        close(fd);
    } else kmsg("haret-t2: open fb0 failed\n");

    int mc = -1;
    for (int t = 0; t < 20 && mc != 0; t++) {
        mc = mount_cache();
        if (mc != 0) usleep(250000);
    }
    if (mc==0) {
        kmsg("haret-t2: cache mounted\n");
        dump_kmsg("/cache/test.log");
        int f = open("/cache/HAret_OK", O_WRONLY|O_CREAT|O_TRUNC, 0644);
        if (f >= 0) { write(f, "haret-t2 init reached\n", 22); close(f); kmsg("haret-t2: proof written\n"); }
        sync();
        umount("/cache");
        kmsg("haret-t2: cache unmounted\n");
    } else {
        kmsg("haret-t2: cache mount failed\n");
        dump_kmsg("/test.log");
    }
    sync();
    usleep(1000000);
    kmsg("haret-t2: rebooting\n");
    reboot(RB_AUTOBOOT);
    for(;;) pause();
}
