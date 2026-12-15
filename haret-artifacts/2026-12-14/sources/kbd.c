// haret kbd: poll STMPE1601 KPC_DATA over /dev/i2c-8, inject keys via /dev/uinput
#define _GNU_SOURCE
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <sys/ioctl.h>
#include <linux/i2c.h>
#include <linux/i2c-dev.h>
#include <linux/uinput.h>
#include <linux/input.h>

/* matrix keymap from t2h.dts (MATRIX_KEY(row,col,code) = row<<24|col<<16|code) */
static const uint32_t keymap[] = {
    0x3010010, 0x3070011, 0x4010012, 0x5010013, 0x5040014, 0x6040015,
    0x6010016, 0x7040017, 0x7010018, 0x4020019, 0x304001e, 0x407001f,
    0x4040020, 0x5050021, 0x5070022, 0x6070023, 0x6050024, 0x7050025,
    0x7070026, 0x702000e, 0x3060038, 0x400002c, 0x406002d, 0x500002e,
    0x506002f, 0x6060030, 0x6000031, 0x7000032, 0x7060005, 0x602001c,
    0x405002a, 0x305000b, 0x3000039, 0x3020064, 0x5020036,
};

static int i2c_fd = -1, ui_fd = -1, logfd = -1;
static unsigned char pressed[KEY_CNT];

static void logmsg(const char *s) { if (logfd >= 0) write(logfd, s, strlen(s)); }

#define REG_KPC_DATA 0x3a
#define REG_KPC_CMD  0x36
#define REG_KPC_CTRL_LOW 0x33
#define REG_CHIP_ID 0x00

static int i2c_rd(unsigned char reg, unsigned char *d, int n)
{
    struct i2c_msg msgs[2] = {
        { .addr = 0x40, .flags = 0,        .len = 1, .buf = &reg },
        { .addr = 0x40, .flags = I2C_M_RD, .len = n, .buf = d },
    };
    struct i2c_rdwr_ioctl_data x = { .msgs = msgs, .nmsgs = 2 };
    return ioctl(i2c_fd, I2C_RDWR, &x) == 2 ? 0 : -1;
}

static int i2c_wr(unsigned char reg, unsigned char val)
{
    unsigned char b[2] = { reg, val };
    struct i2c_msg m = { .addr = 0x40, .flags = 0, .len = 2, .buf = b };
    struct i2c_rdwr_ioctl_data x = { .msgs = &m, .nmsgs = 1 };
    return ioctl(i2c_fd, I2C_RDWR, &x) == 1 ? 0 : -1;
}

static int kpc_read(unsigned char *d) { return i2c_rd(REG_KPC_DATA, d, 5); }

static int lookup(int row, int col)
{
    uint32_t k = ((uint32_t)row << 24) | ((uint32_t)col << 16);
    for (unsigned i = 0; i < sizeof(keymap)/sizeof(keymap[0]); i++)
        if ((keymap[i] & 0xffff0000u) == k)
            return (int)(keymap[i] & 0xffff);
    return -1;
}

static void emit(int code, int val)
{
    struct input_event ev;
    memset(&ev, 0, sizeof ev);
    ev.type = EV_KEY; ev.code = code; ev.value = val;
    if (write(ui_fd, &ev, sizeof ev) < 0) logmsg("uinput write fail\n");
    memset(&ev, 0, sizeof ev);
    ev.type = EV_SYN; ev.code = SYN_REPORT; ev.value = 0;
    write(ui_fd, &ev, sizeof ev);
}

static void inject_str(const char *s)
{
    for (; *s; s++) {
        int code;
        char c = *s;
        if (c >= 'a' && c <= 'z') code = KEY_A + (c - 'a');
        else if (c >= 'A' && c <= 'Z') { /* shift not handled; use lower */ code = KEY_A + (c - 'A'); }
        else if (c == ' ') code = KEY_SPACE;
        else if (c == '\n') code = KEY_ENTER;
        else if (c == '-') code = KEY_MINUS;
        else continue;
        logmsg("SELFTEST inject code\n");
        emit(code, 1); usleep(25000); emit(code, 0); usleep(25000);
    }
}

int main(int argc, char **argv)
{
    int i, nfail = 0, t;
    unsigned char prev[5] = {0}, d[5];
    const char *logpath = "/cache/haret/kbd.log";

    for (i = 0; i < 40; i++) {
        i2c_fd = open("/dev/i2c-8", O_RDWR);
        if (i2c_fd >= 0) break;
        usleep(200000);
    }
    logfd = open(logpath, O_WRONLY|O_CREAT|O_APPEND, 0644);
    if (i2c_fd < 0) { logmsg("kbd: open i2c-8 failed\n"); return 1; }
    if (ioctl(i2c_fd, I2C_SLAVE_FORCE, 0x40) < 0) { char e[64]; snprintf(e,sizeof e,"kbd: I2C_SLAVE_FORCE failed errno=%d\n",errno); logmsg(e); return 1; }
    logmsg("kbd: i2c-8 ok\n");
    {
        unsigned char id = 0, cmd = 0, ctl = 0;
        char b[128];
        int r1 = i2c_rd(REG_CHIP_ID, &id, 1);
        int r2 = i2c_rd(REG_KPC_CMD, &cmd, 1);
        int r3 = i2c_rd(REG_KPC_CTRL_LOW, &ctl, 1);
        snprintf(b, sizeof b, "kbd: id=%02x(rc%d) cmd=%02x(rc%d) ctrl_lo=%02x(rc%d)\n", id, r1, cmd, r2, ctl, r3);
        logmsg(b);
        if (r2 == 0 && !(cmd & 1)) {
            int w = i2c_wr(REG_KPC_CMD, 1);
            snprintf(b, sizeof b, "kbd: scan was off, enable rc=%d\n", w);
            logmsg(b);
        }
    }

    if (!(argc > 1 && strcmp(argv[1], "raw") == 0)) {
        ui_fd = open("/dev/uinput", O_WRONLY | O_NONBLOCK);
        if (ui_fd < 0) { logmsg("kbd: open uinput failed\n"); return 1; }
        ioctl(ui_fd, UI_SET_EVBIT, EV_KEY);
        for (i = 0; i < (int)(sizeof(keymap)/sizeof(keymap[0])); i++)
            ioctl(ui_fd, UI_SET_KEYBIT, keymap[i] & 0xffff);
        {
            struct uinput_user_dev uidev;
            memset(&uidev, 0, sizeof uidev);
            snprintf(uidev.name, UINPUT_MAX_NAME_SIZE, "haret-keypad");
            uidev.id.bustype = BUS_VIRTUAL;
            uidev.id.vendor = 0x1234;
            uidev.id.product = 0x5678;
            if (write(ui_fd, &uidev, sizeof uidev) < 0) logmsg("kbd: uidev write failed\n");
            if (ioctl(ui_fd, UI_DEV_CREATE) < 0) logmsg("kbd: UI_DEV_CREATE failed\n");
        }
        logmsg("kbd: uinput created\n");
    } else logmsg("kbd: raw mode, no uinput\n");

    if (argc > 1 && strcmp(argv[1], "selftest") == 0) {
        sleep(3);
        logmsg("kbd: selftest injecting\n");
        inject_str("echo UINPUT-OK\n");
    }

    /* poll forever; log every state change and a raw heartbeat every 2s */
    for (t = 0; ; t++) {
        if (kpc_read(d) == 0) {
            if (memcmp(d, prev, 5) != 0) {
                char b[160];
                int m = snprintf(b, sizeof b, "kbd: RAW %02x %02x %02x %02x %02x\n", d[0], d[1], d[2], d[3], d[4]);
                if (m > 0) logmsg(b);
                memcpy(prev, d, 5);
            }
            for (i = 0; i < 3; i++) {
                unsigned char b = d[i];
                int row, col, up, code;
                if ((b & 0x78) == 0x78) continue;
                row = b & 0x7; col = (b >> 3) & 0xf; up = (b >> 7) & 1;
                code = lookup(row, col);
                if (code < 0 || code >= KEY_CNT) continue;
                if (!up && !pressed[code]) {
                    pressed[code] = 1;
                    { char s[96]; int m = snprintf(s, sizeof s, "kbd: PRESS r%d c%d code=%d (0x%02x)\n", row, col, code, b); if (m>0) logmsg(s); }
                    if (ui_fd >= 0) emit(code, 1);
                } else if (up && pressed[code]) {
                    pressed[code] = 0;
                    { char s[96]; int m = snprintf(s, sizeof s, "kbd: RELEASE r%d c%d code=%d (0x%02x)\n", row, col, code, b); if (m>0) logmsg(s); }
                    if (ui_fd >= 0) emit(code, 0);
                }
            }
        } else nfail++;
        if ((t % 100) == 99) {
            char b[128];
            unsigned char cmd = 0, ctl = 0;
            i2c_rd(REG_KPC_CMD, &cmd, 1); i2c_rd(REG_KPC_CTRL_LOW, &ctl, 1);
            int m = snprintf(b, sizeof b, "kbd: HB raw=%02x %02x %02x %02x %02x nfail=%d cmd=%02x ctl=%02x\n", d[0], d[1], d[2], d[3], d[4], nfail, cmd, ctl);
            if (m > 0) logmsg(b);
        }
        usleep(20000);
    }
    return 0;
}
