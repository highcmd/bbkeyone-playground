// haret con: render VT screen (/dev/vcsa0) to /dev/fb0 with 8x16 font + pan
#define _GNU_SOURCE
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <linux/fb.h>
#include <linux/vt.h>
#include "font8x16.h"

static const uint32_t vga[16] = {
    0x000000, 0xAA0000, 0x00AA00, 0xAA5500, 0x0000AA, 0xAA00AA, 0x00AAAA, 0xAAAAAA,
    0x555555, 0xFF5555, 0x55FF55, 0xFFFF55, 0x5555FF, 0xFF55FF, 0x55FFFF, 0xFFFFFF
};

int main(void)
{
    int fb, tty, vcs;
    struct fb_var_screeninfo vi;
    struct fb_fix_screeninfo fi;
    uint8_t *fbp = NULL;
    size_t fbsz = 0;
    uint32_t *pp = NULL;
    unsigned char *prev = NULL;
    int prev_rows = -1, prev_cols = -1, prev_cx = -1, prev_cy = -1;
    int dumps = 0;

    fb = open("/dev/fb0", O_RDWR);
    if (fb < 0) return 1;
    ioctl(fb, FBIOBLANK, FB_BLANK_UNBLANK);
    if (ioctl(fb, FBIOGET_VSCREENINFO, &vi) || ioctl(fb, FBIOGET_FSCREENINFO, &fi)) return 1;
    fbsz = (size_t)fi.line_length * vi.yres;
    fbp = mmap(NULL, fbsz, PROT_READ|PROT_WRITE, MAP_SHARED, fb, 0);
    if (fbp == MAP_FAILED) return 1;
    pp = (uint32_t *)fbp;

    tty = open("/dev/tty0", O_RDWR);
    if (tty >= 0) {
        struct vt_sizes sz;
        memset(&sz, 0, sizeof sz);
        sz.v_rows = 45; sz.v_cols = 60;
        if (ioctl(tty, VT_RESIZE, &sz) == 0) dprintf(2, "con: VT_RESIZE 60x45 ok\n");
        else dprintf(2, "con: VT_RESIZE failed errno=%d\n", errno);
    }

    vcs = open("/dev/vcsa0", O_RDONLY);
    if (vcs < 0) return 1;

    for (;;) {
        unsigned char hdr[4];
        if (pread(vcs, hdr, 4, 0) != 4) { usleep(50000); continue; }
        int rows = hdr[0], cols = hdr[1], cx = hdr[2], cy = hdr[3];
        if (rows <= 0 || cols <= 0 || rows > 200 || cols > 300) { usleep(50000); continue; }
        size_t sz = (size_t)rows * cols * 2;
        unsigned char *cur = malloc(sz);
        if (!cur) { usleep(50000); continue; }
        if (pread(vcs, cur, sz, 4) != (ssize_t)sz) { free(cur); usleep(50000); continue; }

        int changed = (cur && (!prev || rows != prev_rows || cols != prev_cols ||
                       cx != prev_cx || cy != prev_cy || memcmp(cur, prev, sz)));
        if (changed) {
            if (changed) {
                int scale = (cols * 16 <= (int)vi.xres && rows * 32 <= (int)vi.yres) ? 2 : 1;
                memset(fbp, 0, fbsz);
                int cw = 8 * scale, chh = 16 * scale;
                for (int r = 0; r < rows; r++) {
                    for (int c = 0; c < cols; c++) {
                        unsigned char ch = cur[(r*cols + c)*2];
                        unsigned char at = cur[(r*cols + c)*2 + 1];
                        uint32_t fg = vga[at & 0x0f];
                        uint32_t bg = vga[(at >> 4) & 0x07];
                        int x0 = c * cw, y0 = r * chh;
                        for (int fy = 0; fy < 16; fy++) {
                            unsigned char bits = font8x16[ch * 16 + fy];
                            for (int fy2 = 0; fy2 < scale; fy2++) {
                                int y = y0 + fy * scale + fy2;
                                if (y >= (int)vi.yres) continue;
                                uint32_t *line = (uint32_t *)((uint8_t *)pp + (size_t)y * fi.line_length);
                                for (int fx = 0; fx < 8; fx++) {
                                    uint32_t col = (bits & (0x80 >> fx)) ? fg : bg;
                                    int x = x0 + fx * scale;
                                    for (int fx2 = 0; fx2 < scale; fx2++) {
                                        if (x + fx2 < (int)vi.xres) line[x + fx2] = col;
                                    }
                                }
                            }
                        }
                    }
                }
                /* cursor: underline */
                if (cy < rows && cx < cols) {
                    uint32_t fg = 0xFFFFFF;
                    int x0 = cx * cw, y0 = cy * chh;
                    for (int fy = 14*scale; fy < 16*scale; fy++) {
                        int y = y0 + fy;
                        if (y >= (int)vi.yres) continue;
                        uint32_t *line = (uint32_t *)((uint8_t *)pp + (size_t)y * fi.line_length);
                        for (int x = x0; x < x0 + cw && x < (int)vi.xres; x++) line[x] = fg;
                    }
                }
                vi.activate = FB_ACTIVATE_NOW;
                ioctl(fb, FBIOPAN_DISPLAY, &vi);
            }
            free(prev);
            prev = cur;
            prev_rows = rows; prev_cols = cols; prev_cx = cx; prev_cy = cy;
        } else {
            free(cur);
        }
        /* periodic refresh kick */
        if ((++dumps % 40) == 0) {
            vi.activate = FB_ACTIVATE_NOW;
            ioctl(fb, FBIOPAN_DISPLAY, &vi);
        }
        usleep(50000);
    }
    return 0;
}
