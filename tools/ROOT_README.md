# Persistent root-only tooling (KEYone BBB100-2 / ABT975)

This kit automates the GhostLock exploit across reboots and, on a successful
run, exposes a **transient uid=0 shell** on the device's `127.0.0.1:4444`
(reachable through `adb forward`). It does **not** unlock the bootloader: that
is blocked by the keymaster TA's software-fuse gate
(`km_check_is_sw_fuse_blown`), as documented in the memory note
`keyone-unlock-blocked`.

## Pieces

On-device (persists in `/data/local/tmp` across reboots):

| file | purpose |
|---|---|
| `ghostlock-selinux` | stage 1: zero-write `selinux_enforcing` (permissive) |
| `ghostlock-rootsh`  | stage 2: empty `security_hook_heads.capable`, then serve a root shell on 127.0.0.1:4444 |
| `ghostlock-rootsh2` | same, second trigger path for an in-boot retry |
| `wait_mem.sh`       | buddyinfo gate before stage 1 |
| `root_tools.sh`     | on-device root helpers (run via `tools/keyone-tools.sh ...`) |

Host-side (`tools/`):

| file | purpose |
|---|---|
| `kone.py` | root-shell client: `--check`, one-shot commands, `--shell` |
| `keyone-tools.sh` | run the on-device root toolkit through the live window |
| `keyone-install.sh` | push the on-device artifacts |
| `keyone-rootd.sh` | persistent daemon: cycle until a root window, then hold/re-arm |
| `keyone-root.sh` | foreground: arm, then interactive root line shell |
| `keyone-rootd.service` | systemd user unit for autostart |

## Quick start

```bash
cd /home/dev/deeps/keyone-re
bash tools/keyone-install.sh          # push artifacts (idempotent)

# one-shot: cycle until root, run a command, exit
bash tools/keyone-rootd.sh --once --run 'id; sh -s info < /data/local/tmp/root_tools.sh'
bash tools/keyone-tools.sh info

# interactive root line shell
bash tools/keyone-root.sh

# daemon: keep re-arming forever, log to /tmp/keyone-rootd.log
bash tools/keyone-rootd.sh
```

Connect manually to a live window:

```bash
adb forward tcp:4444 tcp:4444
python3 tools/kone.py --check          # prints id, exit 0 iff uid=0
python3 tools/kone.py 'getenforce'
python3 tools/kone.py --shell
```

## Autostart on the host (systemd user unit)

```bash
mkdir -p ~/.config/systemd/user
cp tools/keyone-rootd.service ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now keyone-rootd.service
journalctl --user -u keyone-rootd -f
```

Without systemd: `nohup tools/keyone-rootd.sh >/dev/null 2>&1 &`.

## How it works

Each cycle: reboot → wait for boot → wait for the buddyinfo gate → run stage 1
until `getenforce` reads `Permissive` → run the capable stage 2 in the
background → poll `adb forward` port 4444 for a uid=0 shell. If stage 2 misses
and the device is still alive, a second path (`.rootsh2`) is tried in the same
boot. Successful windows are logged; the daemon then either runs `--run`,
drops into `--shell`, exits (`--once`), or holds and re-arms when the window
dies.

## Limitations (important)

- **Transient only.** The root window lives until the kernel panics/reboots;
  the exploit is stochastic (~1/3 per stage), so a window can take several
  cycles and minutes.
- **No exec from `/data` after root.** The emptied `capable` list makes
  BlackBerry's pathtrust deny exec from non-trusted mounts, including scripts
  by path (`sh /data/local/tmp/root_tools.sh` -> EPERM). Use **system binaries
  only** and feed scripts on stdin:
  `sh -s <args> < /data/local/tmp/root_tools.sh` (or `tools/keyone-tools.sh`).
- **SELinux is permissive during the window** and reset on reboot. All changes
  outside `/data` are lost on reboot; nothing persistent is written to system
  partitions.
- **The phone is rebooted repeatedly while arming.** Do not use it during that
  time.
- The root shell is a raw socket (no pty): line-oriented commands, no job
  control. `kone.py --shell` provides a line-mode prompt.
- Bootloader unlock / LineageOS remains impossible on this unit via software
  (TEE software-fuse gate).

## root_tools.sh examples (from the root shell)

```
sh -s id     < /data/local/tmp/root_tools.sh
sh -s info   < /data/local/tmp/root_tools.sh
sh -s dump boot         < /data/local/tmp/root_tools.sh   # -> /data/local/tmp/boot.img
sh -s cat devinfo 64    < /data/local/tmp/root_tools.sh
sh -s dmesg 100         < /data/local/tmp/root_tools.sh
sh -s sh 'getprop ro.boot.flash.locked' < /data/local/tmp/root_tools.sh

# or from the host, against a live window:
bash tools/keyone-tools.sh info
```
