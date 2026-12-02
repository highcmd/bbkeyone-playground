// km_probe.c - raw keymaster TA sender (aarch64, vendor libQSEEComAPI).
//
// Single:  km_probe <request.bin> <rsp_len> [req_len]
// Cases:   km_probe --cases <cases.bin>
//   case record: u32 req_len, u32 rsp_len, request bytes (padded to 4)
//
// The target is the vendored gatekeeper surface in the keymaster TA:
// 0x1001 ENROLL / 0x1002 VERIFY (cmd_len >= 0x20) and 0x1003/0x1004.
// This tool only transports; request generation lives in gk_cases.py.
//
// Build:
//   aarch64-linux-android27-clang -O2 -o km_probe km_probe.c \
//     -L<pull> -l:libQSEEComAPI.so -llog -Wl,--allow-shlib-undefined \
//     -Wl,-rpath,/vendor/lib64
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

struct QSEECom_handle;
extern int QSEECom_start_app(struct QSEECom_handle **handle, const char *path,
                             const char *app_name, uint32_t size);
extern int QSEECom_send_cmd(struct QSEECom_handle *handle, void *send_buf,
                            uint32_t sbuf_len, void *rcv_buf, uint32_t rbuf_len);
extern int QSEECom_shutdown_app(struct QSEECom_handle **handle);

#define START_SIZE 0xA000
#define MAX_REQ 0x2000
#define MAX_RSP 0x4000

static void dump_rsp(const uint8_t *r, uint32_t n)
{
    int lim = n < 0x100 ? (int)n : 0x100;
    for (int i = 0; i < lim; i += 16) {
        printf("  %04x:", i);
        for (int j = 0; j < 16 && i + j < lim; j++)
            printf(" %02x", r[i + j]);
        printf("  ");
        for (int j = 0; j < 16 && i + j < lim; j++) {
            unsigned char c = r[i + j];
            putchar(c >= 0x20 && c < 0x7f ? c : '.');
        }
        putchar('\n');
    }
}

static int send_one(struct QSEECom_handle *h, uint32_t idx,
                    const uint8_t *req, uint32_t req_len, uint32_t rsp_len)
{
    static uint8_t rsp[MAX_RSP];
    static uint8_t sb[MAX_REQ];
    if (req_len > MAX_REQ || rsp_len > MAX_RSP) {
        printf("case %u: length too large\n", idx);
        return -1;
    }
    memset(sb, 0, req_len);
    memcpy(sb, req, req_len);
    memset(rsp, 0, rsp_len);

    errno = 0;
    int rc = QSEECom_send_cmd(h, sb, req_len, rsp, rsp_len);
    uint32_t w0 = *(uint32_t *)rsp;
    uint32_t w1 = rsp_len >= 8 ? *(uint32_t *)(rsp + 4) : 0;
    uint32_t w2 = rsp_len >= 12 ? *(uint32_t *)(rsp + 8) : 0;
    uint32_t w3 = rsp_len >= 16 ? *(uint32_t *)(rsp + 12) : 0;
    printf("case %u req_len=%u rsp_len=%u rc=%d errno=%d w0=%08x w1=%08x "
           "w2=%08x w3=%08x\n", idx, req_len, rsp_len, rc, errno, w0, w1, w2, w3);
    if (getenv("KM_DUMP"))
        dump_rsp(rsp, rsp_len);
    fflush(NULL);
    return rc;
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "usage: %s <request.bin> <rsp_len> [req_len]\n"
                        "       %s --cases <cases.bin>\n", argv[0], argv[0]);
        return 2;
    }

    struct QSEECom_handle *h = NULL;
    int sr = QSEECom_start_app(&h, "/firmware/image", "keymaster", START_SIZE);
    printf("start_app keymaster rc=%d h=%p errno=%d\n", sr, (void *)h, errno);
    if (sr != 0 || !h)
        return 1;

    if (!strcmp(argv[1], "--cases")) {
        if (argc < 3) return 2;
        FILE *f = fopen(argv[2], "rb");
        if (!f) { perror(argv[2]); return 1; }
        uint32_t hdr[2];
        unsigned idx = 0;
        static uint8_t req[MAX_REQ];
        while (fread(hdr, sizeof(hdr), 1, f) == 1) {
            uint32_t rl = hdr[0], sl = hdr[1];
            if (rl > MAX_REQ || sl > MAX_RSP) {
                printf("case %u: bad lengths %u/%u\n", idx, rl, sl);
                break;
            }
            if (fread(req, 1, rl, f) != rl)
                break;
            if (rl & 3) {
                uint8_t pad[4];
                if (fread(pad, 1, 4 - (rl & 3), f) != 4 - (rl & 3))
                    break;
            }
            if (send_one(h, idx, req, rl, sl) != 0) {
                printf("transport error, stopping\n");
                break;
            }
            idx++;
        }
        fclose(f);
        printf("cases: %u done\n", idx);
        QSEECom_shutdown_app(&h);
        return 0;
    }

    if (argc < 3) return 2;
    uint32_t rsp_len = (uint32_t)strtoul(argv[2], NULL, 0);
    uint32_t req_len = argc > 3 ? (uint32_t)strtoul(argv[3], NULL, 0) : 0;
    static uint8_t req[MAX_REQ];
    int fd = open(argv[1], O_RDONLY);
    if (fd < 0) { perror(argv[1]); return 1; }
    ssize_t n = read(fd, req, sizeof(req));
    close(fd);
    if (n <= 0) { printf("empty request\n"); return 1; }
    if (!req_len) req_len = (uint32_t)n;
    int rc = send_one(h, 0, req, req_len, rsp_len);
    QSEECom_shutdown_app(&h);
    return rc == 0 ? 0 : 1;
}
