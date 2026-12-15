# KEYone warm-boot — stan na 2026-12-14 (handoff)

Telefon: BlackBerry KEYone BBB100-2 (MSM8953, kernel vendor 3.18.71 `abY299`,
locked AuthBoot). Metoda: GhostLock (kgsl) → root w Androidzie →
`insmod st3` → trampolina kopiuje nasze Image/DTB/initramfs do RAM i skacze
na nowe jądro bez unlocka i bez flashowania.

Dokument zbiera **cały dzisiejszy dorobek, procedury i pułapki**, żeby jutro
zacząć od razu od testu klawiatury. Szczegółowa kronika:
`haret-stage0-2026-12-10.md`. Artefakty: `haret-artifacts/2026-12-14/`.

---

## 1. Co już działa (potwierdzone na telefonie)

1. **Alpine 3.25.0 startuje** jako userspace warm-bootu:
   - initramfs = `alpine-minirootfs-3.25.0-aarch64.tar.gz` + `/init` (static C musl);
   - `/init` montuje proc/sys/tmpfs, mknod (jądro **nie ma DEVTMPFS**), montuje
     `/cache` (mmcblk0p55, ext4), robi `fork+execve("/bin/sh","/test.sh")`,
     dumpuje kmsg, zapisuje proof i `reboot(RB_AUTOBOOT)`;
   - dowód: `/cache/haret/alpine_shell.out` — `HELLO FROM ALPINE 3.25.0`,
     `Linux (none) 3.18.71-perf-g0f5ce2e`, `BusyBox v1.38.0`, 309 apletów,
     `apk-tools 3.0.11-r0`, `SHELL-OK`.

2. **Konsola tekstowa na fizycznym ekranie (VT + fbcon)** — build #85:
   `.config`: `CONFIG_VT=y`, `CONFIG_VT_CONSOLE=y`,
   `CONFIG_FRAMEBUFFER_CONSOLE=y`, `CONFIG_FONT_8x16=y`; bootargs
   `console=tty0`. Dowód: `/dev/vcsa0` (80×25) zawiera log jądra i prompt
   `~ #`; zrzuty w `/cache/haret/console2.txt`, `live_console.txt`.

3. **Klodka wejściowa działa end-to-end**: poller STMPE + `/dev/uinput`
   (`CONFIG_INPUT_UINPUT=y`) tworzy `haret-keypad`; VT `kbd_handler`
   podpina się do niego; wstrzyknięte EV_KEY dotarły do powłoki na tty0
   (run #158: shell wykonał wstrzyknięty tekst — literały były przekręcone
   przez błąd mapowania w samotestcie, ale ścieżka EV_KEY→VT→tty→shell→exec
   jest potwierdzona).
   - poller czyta I2C-8 (adres 0x40) — **`I2C_SLAVE` daje EBUSY** (klient
     stmpe już zajmuje adres), trzeba **`I2C_SLAVE_FORCE`**.

4. **WDT APCS da się wyłączyć**: `haret_wdt_disable()` pisze `EN=0`
   (`0xB017008`) i sesja przeżyła 45 s+ (run #155, `WDT-SURVIVED-45S`).
   Od builda **#86** jest to bramkowane bootargiem **`haret_nowdt=1`**;
   bez niego WDT zostaje uzbrojony jako bezpiecznik (~32 s auto-reset).
   UWAGA: z `EN=0` zwis jądra = telefon wisi do długiego power-press.

5. **PathTrust**: bootarg **`pathtrust=0`** (jest `__setup`) pozwala
   `init_module` z initramfs (wcześniej audit „denied anonymous module loading").

6. **Moduły podpisane kluczem drzewa** ładują się w naszym jądrze
   (`CONFIG_MODULE_SIG_FORCE`), po warunkach z sekcji 5 (eh_frame!).

---

## 2. Architektura skoku (skrót)

- `st3_sig.ko` ładowany w Androidzie (`insmod … dry=0`); czyta z
  `/data/local/tmp/haret/`: `Image`, `t2.dtb`, `initrd.gz`.
- Miejsca docelowe: Image `0x40080000`, DTB `0x42F00000`,
  initramfs `0x43080000`; `/chosen linux,initrd-start/end` w DTB muszą
  pasować do **rzeczywistego rozmiaru** initramfs.
- Trampolina: markery **A=`0x41`, B=`0x42`, C=`0x43`** pod `0xA00F0000`
  (0, 8, 16); marker C = branch do nowego jądra wykonany.
- Markery jądra: strona `0x9FF00000` (8 B/slot, magic `0x48415244` „HARET”),
  slot 141 = tuż przed `do_execve("/init")`; surowy `__log_buf` zapisywany
  pod `0x9FF01000` w `run_init_process()`.
- `st3`: `RD_MAX` podniesiony do **`0x800000`** (Alpine initramfs ~4,1 MB),
  moduł przebudowany i podpisany (`haret-artifacts/.../modules/st3_sig.ko`).

---

## 3. Najważniejsze odkrycia dzisiejszej sesji

1. **`.eh_frame` wysypywał loader modułów**: komunikat
   `module X: overflow in relocation type 261 val …` (R_AARCH64_PREL32).
   To drzewo nie ma `-fno-asynchronous-unwind-tables` w KBUILD_CFLAGS;
   GCC zostawia `.eh_frame`, a loader 3.18 + grsec nie trawi tego PREL32.
   Fix: `ccflags-y += -fno-asynchronous-unwind-tables -fno-unwind-tables`
   przy budowie modułu.
2. **PathTrust `pathtrust=0`** — patrz wyżej.
3. **PID1 nie ma fd 0/1/2**: `open()` może zwrócić 1; `dup2(out,1)` to
   wtedy no-op, a `close(out)` zamyka fd 1 → `sh: write error: Bad file
   descriptor`. Wzór: po `open` zrób `dup2`, zamykaj tylko gdy `fd > 2`,
   stdin z `/dev/null`.
4. **BBRY keypad ma inną mapę rejestrów niż mainline STMPE**
   (`drivers/input/keyboard/stmpe-keypad-bbry.c`):
   - `CHIP_ID=0x00` (oczekiwane `0xC1`), `INT_STA=0x08`,
     `KPC_CTRL_LOW=0x33`, `KPC_CMD=0x36` (bit0 = scan enable),
     **`KPC_DATA=0x3A` (5 B, driver skanuje pierwsze 3)**;
   - bajt danych: bit7 = UP, bity 6:3 = **col**, bity 2:0 = **row**,
     `(b & 0x78)==0x78` = brak klawisza;
   - wcześniejsze czytanie `0x68` (mapa STMPE1601) dawało same zera.
5. **WDT**: wcześniejsza teza „pety nie działają” dotyczyła tylko `RST`;
   `EN/BITE` są zapisywalne, a nasz self-test sam pisał `EN=1`. `EN=0`
   wyłącza WDT (patrz §1.4).
6. **Odczyt wyników wymaga roota**: Android przywraca `0770` na `/cache`,
   SELinux blokuje `shell`, `/data` jest dm-crypt, pstore dla shell
   zablokowany. Każdy odczyt = nowe okno exploita (loteria), chyba że
   uda się cold-boot z bootloadera (poprawia skuteczność).
7. **Losowe wczesne śmierci jądra** (flaky): trampolina ma A/B/C, a strona
   markerów jest pusta → jądro padło przed `start_kernel`; pomaga zwykła
   powtórka skoku.
8. **`read_cold.sh` miał zawieszenie**: `fastboot reboot` bez timeoutu;
   poprawione (`timeout 20 fastboot reboot`).

---

## 4. Historia runów (13/14.12, najważniejsze)

| run | jump (host) | obraz | co się stało |
|-----|-------------|-------|--------------|
| 148 | 22:01 | 83 | init_module rc=-1; PathTrust `denied anonymous module` |
| 149 | 22:07 | 83 | po `pathtrust=0`: rc=-1; loader: PREL32 overflow (.eh_frame) |
| 150 | 22:25 | 84* | moduł ładuje się (`rc=0`), I2C-8 czyta STMPE, ale zły rejestr (0x3A było tam błędnie interpretowane → v3 czytał 0x68) |
| 152 | 22:40 | 83 | Alpine bez C-init: brak dowodu (inicjator skryptowy nie zapisał) |
| 153 | 22:48 | 83 | C-init + fd bug: pliki są, shell nie pisał (EBADF) |
| 154 | 23:12 | 83 | **ALPINE DZIAŁA** (`alpine_shell.out`, SHELL-OK) |
| 155 | 23:18 | 84 | **WDT EN=0**: 45 s heartbeatów, survived |
| 156 | 23:26 | 85 | **VT/fbcon**: vcsa 80×25 z logiem i promptem; kbd: EBUSY |
| 157 | 23:30 | 85(+force) | nieudany skok/flake; telefon zawisł (USB martwe) |
| 158 | 00:11 | 85 | **uinput→VT→shell**: `input: haret-keypad`, shell wykonał wstrzyknięty tekst; I2C idle `00×5` |
| 159 | 00:20 | 86 | live 90 s: konsola OK, `kbd.log` bez PRESS (czytał 0x68) |
| 160 | 00:26 | 86+nowdt | flake: A/B/C, puste markery; szybki reset; pliki nieodświeżone |

\*Numery buildów: #83 (STMPE v2/pathtrust), #84 (WDT disable), #85 (VT/fbcon),
#86 (`haret_nowdt` gate). md5: #84 `523588f3…`, #85 `4baf120a…`,
#86 `9a1e069b…` (kopie w `builds/84..86/`).

---

## 5. Procedury (jutro krok po kroku)

### 5.1 Build jądra
```
export PATH=/home/dev/deeps/keyone-re/tools/aarch64-linux-musl-cross/bin:$PATH
cd /home/dev/deeps/keyone-re/kernel/abY299
make -j8 ARCH=arm64 CROSS_COMPILE=aarch64-linux-musl- \
     CC=aarch64-linux-musl-gcc HOSTCFLAGS=-fcommon LOCALVERSION= \
     CONFIG_NO_ERROR_ON_MISMATCH=y Image
# sprawdź rc=0 i md5 zanim skopiujesz: pipe do tail maskuje błąd make!
cp .config /home/dev/deeps/keyone-re/builds/NN/config
```
(`python2` nie istnieje na hoście — dlatego trzeba podawać `CC=…` zamiast
wrapppera `scripts/gcc-wrapper.py`.)

### 5.2 Build modułu (st3 / kbd-kernel)
```
export PATH=…/tools/aarch64-linux-musl-cross/bin:$PATH
make -C kernel/abY299 ARCH=arm64 CROSS_COMPILE=aarch64-linux-musl- \
     CC=aarch64-linux-musl-gcc M=/tmp/st3mod modules
scripts/sign-file sha512 signing_key.priv signing_key.x509 st3.ko
```
Moduły: obowiązkowo `-fno-asynchronous-unwind-tables -fno-unwind-tables`.

### 5.3 Initramfs i DTB
- Alpine rootfs: rozpakowany minirootfs 3.25.0 + `/init` + `/kbd` + `/test.sh`.
- Pakowanie: `cd root && find . | cpio -o -H newc | gzip -9 > initramfs.cpio.gz`.
- DTB: skopiuj `t2h.dts`/`consoletest.dts`; `linux,initrd-end =
  0x43080000 + rozmiar pliku`; `bootargs` zawiera `pathtrust=0`,
  `console=tty0`, a dla długiej sesji `haret_nowdt=1`;
  kompilacja `scripts/dtc/dtc -I dts -O dtb`.

### 5.4 Skok z istniejącego okna roota (bez loterii)
```
bash /tmp/jump_existing_root.sh <DTB> <INITRAMFS>
# push Image/DTB/st3/initrd, prw zeruje markery, insmod st3 dry=0
```
Z nowego bootu: `/tmp/jump_fix_initrd.sh` (sam czeka na boot, robi exploit,
sprawdza prologue `a9b67bfd`).

### 5.5 Odczyt wyników
```
bash /tmp/manual_root_read2.sh     # boot-wait + 60 s + exploit + zrzuty
# albo /tmp/read_cold.sh (z timeoutem na fastboot)
python3 tools/kone.py --timeout 25 'ls -la /cache/haret/; cat /cache/haret/kbd.log'
```
Markery: `prd.ko pa=0x9FF00000 len=2208`; trampolina `pa=0xA00F0000 len=64`
(grep `"prd: "` **bez** prefiksu adresu!).

### 5.6 Recovery telefonu
- Telefon znika z USB po nieudanym skoku → **długi power-press (~10–15 s)**.
- W bootloaderze: `fastboot reboot`.
- Jeśli `lsusb` nie widzi go, a bus żyje: (sudo na hoście)
  `sudo sh -c 'echo -n 0000:67:00.4 > /sys/bus/pci/drivers/xhci_hcd/unbind;
   sleep 1; echo -n 0000:67:00.4 > /sys/bus/pci/drivers/xhci_hcd/bind'`.
- Przy `adb offline` po skoku: to normalny stan „stary 8042” po
  `haret_usb_off`; poczekaj na reboot jądra; nie `adb reconnect` w kółko.

---

## 6. Pułapki (symptom → fix)

| objaw | przyczyna | fix |
|---|---|---|
| `init_module rc=-1`, audit pathtrust | PathTrust | `pathtrust=0` w bootargs |
| `overflow in relocation type 261` | `.eh_frame` PREL32 | `-fno-asynchronous-unwind-tables -fno-unwind-tables` |
| `sh: write error: Bad file descriptor` | PID1 bez fd 0/1/2 | dup2 po open; zamykaj tylko fd>2 |
| `kbd: I2C_SLAVE failed` | adres 0x40 zajęty przez klienta stmpe | `I2C_SLAVE_FORCE` |
| KPC_DATA same zera | zły rejestr (0x68) | mapa BBRY: **0x3A**, 5 B, 3 skanowane |
| wciskane klawisze nic | scan wyłączony / zła interpretacja bitów | czytać 0x36 bit0; row=b&7, col=(b>>3)&0xF |
| brak zapisów na /cache | mount ext4 nieudany / SELinux / przywrócone 0770 | mknod urządzenia, sprawdzić mount; odczyt tylko jako root |
| Android `shell` nie czyta /cache | SELinux/DAC | odczyt przez okno exploita |
| losowy szybki reset | flake wczesnego bootu jądra | powtórzyć skok (A/B/C + puste markery = flake) |
| telefon wisi bez USB | zwis jądra przy EN=0 | długi power-press; rozważyć test bez `haret_nowdt` |
| host nie widzi telefonu | martwy xHCI hosta | sudo unbind/bind `0000:67:00.4` |
| `prd: File exists` | moduł prd już załadowany | `rmmod prd` przed insmod |

---

## 7. Inwentarz artefaktów (`haret-artifacts/2026-12-14/`)

- `images/`: `config-85` (VT/fbcon), `main-86.c` (gating WDT); pełne Image
  w `builds/84`, `builds/85`, `builds/86`.
- `initramfs/`: `live-initramfs.cpio.gz` (Alpine + kbd v3 + init_live,
  4166459 B, md5 `63112ea3…`), `live.dtb` (console=tty0, pathtrust=0,
  haret_nowdt=1, initrd-end 0x4347933b, md5 `a1aa75e1…`),
  `alpine-initramfs*.cpio.gz`, `kbdonly*`, `wdttest*`.
- `sources/`: `kbd.c` (poller v3), `init_live.c`, `init_consolekbd.c`,
  `init_kbdonly.c`, `init_console.c`, `init.c` (bazowy), `init_alpine.c`,
  `init_wdt.c`, `alpine-test.sh`, `t2h.dts`.
- `modules/`: `st3.c` + `st3_sig.ko` (RD_MAX 0x800000), `kbd`, `init_live`.
- `scripts/`: `jump_existing_root.sh`, `jump_fix_initrd.sh`, `jump_alpine.sh`,
  `manual_root_read2.sh`, `readback2.sh`, `read_cold.sh` (z timeoutem),
  `dump_console.sh`.
- `logs/`: logi jumpów 149–160, odczytów 152/158/159/160, `test*.log`.

---

## 8. Plan na jutro (kolejność)

1. **Powtórzyć live test klawiatury**: `live.dtb` + `live-initramfs.cpio.gz`
   (kbd v3 czyta 0x3A, sprawdza CHIP_ID/CMD/CTRL, włącza scan).
   - Po JUMP: ~90 s na pisanie (`echo abc123` + Enter, kilka różnych klawiszy).
   - Odczyt: `/cache/haret/kbd.log` (id/cmd/ctrl, HB z raw+cmd+ctl,
     PRESS/RELEASE) oraz `live_console.txt`.
2. Jeśli w `kbd.log` widać `id=c1`, `cmd=01`, a PRESS/RELEASE rosną —
   klawiatura działa; sprawdzić, czy znaki na ekranie są poprawne
   (keymapa z DTS).
3. Jeśli `id`/`cmd` śmieciowe — zweryfikować adres urządzenia (może 0x40
   nie jest STMPE; sprawdzić `i2c-8` w /sys, `8-0040`).
4. Jeśli scan wyłączony lub dane się nie zmieniają — porównać z driverem
   BBRY (KPC_CTRL_LOW/MID/HIGH, ROW/COL) i ewentualnie dodać zapis
   konfiguracji jak w `stmpe_keypad_chip_init()`.
5. Po klawiaturze: dotyk (synaptics, I2C-6) i WiFi (WCNSS; wymaga
   przywrócenia smp2p/PIL) — zgodnie z priorytetem użytkownika.
6. Stabilność: przy każdym nieudanym skoku (A/B/C + puste markery) po prostu
   powtórzyć; przy testach automatycznych nie dodawać `haret_nowdt`
   (WDT ~32 s jako bezpiecznik), przy interaktywnych — dodawać.

## 9. Uwagi końcowe

- Telefon zostaje odłączony na noc (rozładowanie) — po podłączeniu naładuje
  się i wstanie w Androidzie; jeśli trafi do fastboot: `fastboot reboot`.
- Nie zmieniać `msm_iommu_sec_init` w blackliście (MDSS attach!).
- `qcom,rpm-smd` w DTB musi być `status="okay"` (inaczej zegary nie wstają).
- Przy każdej zmianie initramfs **zaktualizować `linux,initrd-end`** w DTB.
- Buildy: zawsze sprawdzać `make rc` przed kopiowaniem Image (pipe do tail
  maskuje błędy).

---

## 10. AKTUALIZACJA 2026-12-14 11:40 — KLAWIATURA DZIAŁA (run #161)

Jump #161 (live.dtb + live-initramfs z kbd v3) z użytkownikiem przy klawiaturze:
- `/cache/haret/kbd.log`: `kbd: id=c1(rc0) cmd=01(rc0) ctrl_lo=20(rc0)` —
  CHIP_ID 0xC1, scan enable=1, CTRL_LOW=0x20 (scan_count=2 z DTS);
- 41× PRESS i 41× RELEASE (np. `RAW 3e` → `PRESS r6 c7 code=35` KEY_H,
  `RAW be` → RELEASE; `RAW 24` r4 c4 code=32 KEY_D; `RAW 2d` r5 c5 code=33
  KEY_F) — keymapa z DTS dekoduje się poprawnie;
- `/cache/haret/live_console.txt`: na konsoli `~ #` pojawiło się ~40 liter
  wpisanych fizyczną klawiaturą (zgodnie z PRESS), m.in. ciągi
  `dfhbjfhnjfnfncxbnfdhwed` i `jhuewhjrfdxfhfdhdf`;
- init zrobił dump i czysty reboot; Android wrócił po ~2 min.

STATUS: ekran (fb0 + VT/fbcon), klawiatura (STMPE 0x3A → uinput → VT),
Alpine shell, WDT EN=0 (gated `haret_nowdt=1`) — DZIAŁAJĄ.
Następne wg priorytetu: dotyk (synaptics I2C-6), potem WiFi (WCNSS).
Log tej sesji: /tmp/kbd161.log, /tmp/live161.txt (skopiować do artefaktów).

---

## 11. 2026-12-14 12:33 — Konsola widoczna: userland renderer (vcsa0→fb0); druga opinia Claude

Run #165 (Image #86 z builds/86, live3.dtb z haret_nowdt=1, init_live3:
/con + /kbd + sh -i na tty0, okno 120 s):
- **UŻYTKOWNIK WIDZI dmesg na ekranie i klawiatura reaguje (wpisywane znaki
  widać)**. `con` (static C: vcsa0→fb0, font 8x16 z jądra, skalowanie 2×,
  VT_RESIZE 60×45, pan na zmianę + co 2 s) działa.
- To zamyka temat ekranu: nie potrzebujemy fbcona. Klawiatura + shell +
  renderer = pełna widoczna konsola.

Diagnoza fbcon (markery build #88, run #164):
- 270=fb_console_init ran, 271=fb_register_client 0, 272=fbcon_fb_registered
  (idx0,num2), 274=fbcon_startup (num2,idx0), 275=fb_open(info,0)=0,
  273=takeover ret -19 (-ENODEV) — ale w #164 init nie wystartował (brak
  świeżych plików), więc prawdopodobnie fbcon_startup po fb_open zrobił coś
  złego (np. rysowanie na NULL screen_base przed pierwszym mmap, bo mdss
  alokuje fb-memory leniwie w mmap; albo lock/pan) → hang/panic w
  late_initcall (WDT wyłączony przez haret_nowdt → telefon wisi do resetu).
- Druga opinia (claude CLI, /tmp/opinion/answer.txt): -19 najpewniej z
  wcześniejszego wywołania notyfikatora w trakcie probe mdss (fb_open fail
  przed gotowością panelu); bezpieczniejszy bind późny to mmap fb0 z
  userlandu + FBIOPUT_CON2FBMAP (wywoła do_fbcon_takeover z poprawnym
  console_lock). Ale renderer userland jest uznany za słuszną alternatywę.
- Renderer: trzymać fb0 otwarte (mdss release przy ref_cnt=0 gasi panel),
  pan po zmianie, polling vcsa 30–50 ms, zmiana rozmiaru przez
  `stty -F /dev/tty0 rows/cols` (TIOCSWINSZ) zamiast VT_RESIZE.

TWRP/SD (druga opinia):
- Preferować (a): nasz kernel + ramdisk/UI, nie ciepły skok w gotowy
  boot.img TWRP (stock-like kernel = powrót problemów warm-handoff: SMSM,
  smp2p, IPA, dwc3; nieznany DTB; WDT).
- „Nie dotykać eMMC" jako gwarancja w jądrze: `status="disabled"` na
  `sdhci@7824900` (eMMC) w DTB; przed skokiem sync+remount ro Androida.
  UWAGA: mount ext4 rw odtwarza journal (czyli pisze) — dla SD-only nie
  montować /cache ani eMMC.
- TWRP init to Android init (ueventd, property service, SELinux permissive,
  androidboot.hardware=qcom); nie wymaga ściśle DEVTMPFS. W ramdisku:
  fstab tylko /external_sd, usunąć /cache,/misc,/data, adbd, mtp; minui na
  msm używa MSMFB_OVERLAY_* (mdss ma). Dotyk: sprawdzić reprobe po skoku.
- Alternatywa: własny lekki UI fbdev+evdev na Alpine (LVGL-like) zamiast
  pełnego TWRP, jeśli celem są operacje na SD.

## 12. 2026-12-14 12:45 — SD-ONLY DZIAŁA (eMMC wyłączone w DTB; odczyt bez roota)

Run #168 (Image #86, sdtest3.dtb: `sdhci@7824900 status="disabled"`,
`sdhci@7864900 status="ok"`, haret_nowdt=1, console=tty0; init_sd3:
find_sd akceptuje dowolny `mmcblk*`, mount vfat→exfat, /con + /kbd + sh):
- /proc/partitions w warm-boot: TYLKO `mmcblk0` i `mmcblk0p1` (karta SD;
  eMMC nieobecne — bez 7824900 SD dostaje numer mmc0/mmcblk0).
- karta jest exFAT: vfat odrzuca ("bogus number of reserved sectors"),
  EXFAT montuje OK.
- pliki zapisane na SD: haret_sd_test.txt, haret_console.txt, haret_kmsg.log;
  czytelne z Androida przez `adb shell cat /storage/6B67-F25C/...` BEZ ROOTA.
- wniosek: platforma pod recovery/UI tylko na SD:
  kernel nie ma eMMC w DTB (gwarancja), SD rw, renderer fbdev na ekranie,
  klawiatura STMPE→uinput, Alpine shell, logi/odczyt przez SD.
- UWAGA: przy eMMC włączonym SD to mmcblk1, a mmcblk0p1 to partycja eMMC —
  find_sd w trybie mieszanym musi rozróżniać po rozmiarze/nazwie.
- Przy okazji: ramoops console jest nadpisywany przez Androida po rebocie;
  diagnostykę jądra odczytujemy ze zrzutu __log_buf @0x9FF01000 (prd,
  kawałki 8 KB; dmesg -c między kawałkami), nie z pstore.

## 13. 2026-12-14 14:09 — ŚRODOWISKO SD RECOVERY DZIAŁA (run #172)

Jump #172 (builds/86/Image, sdrecover.dtb = sdtest3 + nowy initrd-end,
sdr-initramfs = Alpine + init_sdr + con + kbd + menu.sh):
- UŻYTKOWNIK POTWIERDZA: menu działa na ekranie.
- init_sdr: montuje SD (exFAT/vfat), zapisuje /sdcard/haret_boot.txt i
  /sdcard/haret_kmsg.log, startuje con + kbd, uruchamia na tty0
  /bin/sh /menu.sh; PID1 zostaje w pause() — BRAK auto-rebootu.
- menu: 1) sh -i, 2) ls SD, 3) /proc/partitions + df, 4) cp -a na SD,
  5) reboot -f, 6) clear.
- Artefakty: haret-artifacts/2026-12-14/sd-recovery/ (init_sdr.c, menu.sh, con.c, kbd.c, font8x16.h, sdrecover.dts/.dtb, sdr-initramfs.cpio.gz).
- Uwaga o flakach: #169, #170, #171 padły jako wczesne flake (trampolina
  A/B/C, zero markerów jądra, kopia Image/DTB zweryfikowana sumami 1:1);
  #172 zadziałał za pierwszym razem po prostu przez powtórzenie.

## 14. 2026-12-14 14:15 — WiFi: plan i zebrane artefakty (Alpine+WiFi zamiast LineageOS)

Decyzja użytkownika: najpierw Alpine + WiFi (research przyda się do LineageOS).
- Klawiatura KEYone ma w keymapie tylko KEY_0 (0x0b) i KEY_4 (0x05) + litery —
  brak fizycznych cyfr 1–9. Menu SD recovery przerobione na litery
  (s/l/p/c/r/x); nowa wersja: /tmp/haret/sdr-initramfs2.cpio.gz (wymaga
  nowego initrd-end w DTB).
- WiFi w naszym configu było wyłączone (CFG80211/WLAN/WCNSS). Defconfig
  bbryqc8953 ma: CFG80211=y, CFG80211_INTERNAL_REGDB=y, WCNSS_CORE=y,
  WCNSS_CORE_PRONTO=y, WCNSS_REGISTER_DUMP_ON_BITE=y, WCNSS_MEM_PRE_ALLOC=y,
  CNSS_CRYPTO=y, ICNSS=y. Włączone -> build #89 (fbcon.c cofnięty do
  czystego stanu, bez late_initcall!).
- 802.11 HDD driver (prima/qcacld) NIE MA w drzewie — stock ma prebuilt
  /system/vendor/lib/modules/pronto/pronto_wlan.ko (6.5 MB), vermagic
  IDENTYCZNY jak nasze moduły (3.18.71-perf-g0f5ce2e SMP preempt mod_unload
  modversions aarch64 REFCOUNT GRSEC), podpisany kluczem drzewa. Test:
  insmod w naszym kernelu #89 (wymaga CFG80211 symboli z CRC zgodnych;
  MODVERSIONS=y).
- Firmware WCNSS ze stocka zgrane na host (/tmp/wififw) i na kartę SD
  /storage/6B67-F25C/haret-wifi/ : wcnss.mdt + b00,b01,b02,b04,b06,b09,
  b10,b11,b12 (z /firmware/image) oraz wlan/prima/{WCNSS_cfg.dat,
  WCNSS_qcom_cfg.ini, WCNSS_qcom_wlan_nv.bin, WCNSS_wlan_dictionary.dat}
  (z /system/vendor/firmware i /system/etc/firmware); tam też
  pronto_wlan.ko.
- Nowy init_wifi: (SD-only DTB!) montuje SD, kopiuje firmware do
  /lib/firmware[/wlan/prima], robi insmod /sdcard/haret-wifi/pronto_wlan.ko,
  loguje rc + /sys/class/net + przefiltrowany kmsg do /sdcard/haret_wifi.log,
  potem /con + /kbd + menu. Wymaga eMMC disabled DTB (sdtest3/sdrecover base).
- Do zrobienia po pierwszym sukcesie: wpa_supplicant + libnl (Alpine apk na
  hosta -> do rootfs), iw/udhcpc; ewentualnie smp2p-wcnss w DTB jeśli WCNSS
  go potrzebuje.

## Aktualizacja 2026-12-14 20:30 (CMA, moduły, WCNSS/PIL)

- Warm-jump anon fault reset SoC: `alloc_zeroed_user_highpage_movable`
  w `include/linux/highmem.h` brał `__GFP_MOVABLE|__GFP_CMA`; po warm-jump
  w buddy zostały TZ-protected secure-CMA strony i `dc zva` w clear_page
  resetował SoC. Fix: tylko `__GFP_MOVABLE` (build #96/#97, zweryfikowane
  605 faultów + 30 s + reboot). Notatka w memory: keyone-warmjump-cma-crash.
- Moduły: `CONFIG_MODULE_SIG_FORCE=y`, SHA512. Stock `pronto_wlan.ko`
  podpisany vendor key -> zdjąć podpis (scripts/sign-file -s? strip) i
  podpisać kluczem drzewa (`signing_key.priv/x509` w root drzewa):
  `/tmp/pronto_self.ko` (6,512,532 B) na SD w haret-wifi/.
- Bug loadera arm64 (GCC UB): `arch/arm64/kernel/module.c reloc_data`:
  `(1 << len) - 1` źle składało się dla len=32 i odrzucało ujemne
  R_AARCH64_PREL32 (typ 261, `overflow ... val ffffffbffc...`).
  Fix: `(1ULL << len) - 1` (build #98). Moduł się ładował.
- DT (`wifi16.dts`): z `qcom,pronto@a21b000` usunięto 5 props
  `qcom,gpio-err-fatal/err-ready/proxy-unvote/stop-ack/force-stop`
  (phandles 0x12f/0x130 do wyłączonych kontrolerów GPIO -> subsys-pil-tz
  probe fail). `wifi17.dts`: dodatkowo `status="disabled"` na
  `qcom,ipc_router_q6_xprt` i `qcom,ipc_router_wcnss_xprt` (wczesne
  subsystem_get("wcnss") -> request_firmware przed unpack initramfs ->
  60 s FW_LOADER_USER_HELPER_FALLBACK stall). Pamiętać: po każdej zmianie
  initramfs aktualizować `linux,initrd-end = 0x43080000 + size`.
- `pronto_self.ko` init: najpierw "WCNSS driver not ready" (errno 19) bo
  penv->nv_downloaded=0; potem otwarcie /dev/wcnss_wlan w init_wifi17
  uruchamia trigger -> wcnss_trigger_config -> subsystem_get("wcnss") ->
  notifier SUBSYS_PROXY_VOTE -> wcnss_wlan_power(ON) -> configure_iris_xo
  -> wcnss_iris_reset: HANG na WCNSS_PMU_CFG_IRIS_RESET_STS (bit8 nigdy
  nie znika, val=0x000001b0). Przyczyna: WCNSS jest już ONLINE po
  poprzedniej sesji stockowego Androida (warm jump nie resetuje WCNSS).
- Plan/build #100: bootarg `haret_wcnss_nopil=1` — w wcnss_trigger_config
  pomija subsystem_get (pil=NULL), zamiast wcnss_wlan_power woła nowe
  `wcnss_haret_vregs_on()` (regulatory core+iris, xo clk, NVBIN_DLND_BIT)
  bez resetu IRIS. Potem ręczny bind platform devices z SMD:
  `WLAN_CTRL.*` i `WCNSS_CTRL.*` przez
  /sys/bus/platform/drivers/{WLAN_CTRL,WCNSS_CTRL}/bind (dev names z
  /sys/bus/platform/devices; pdev.name = ch->name, id=6 -> "NAZWA.6"),
  handshake WCNSS_CTRL (version/NV) nad działającym WCNSS po SMD, potem
  insmod pronto_self.ko. init_wifi18 + wifi18.dts/dtb (initrd-end
  0x43487B30). Stan drzewa: #97 CMA + #98 1ULL + #99 vreg debug prints +
  #100 nopil/haret_vregs_on.

## Aktualizacja 2026-12-14 22:35 (WiFi działa: driver + skan + 5GHz fix gotowy)

- Rootcause 1. (SMD): po warm-jumpie kanały WCNSS_CTRL (ch5) i WLAN_CTRL (ch6)
  w SMEM mają stan OPENED po poprzednim Androidzie. `smd_named_open_on_edge`
  nie wysyłał OPENING (bo get_state(send)==OPENED), więc SMD_EVENT_OPEN nie
  leciał i NV handshake wisiał. Fix w smd.c: jeśli send/recv == OPENED, reuse:
  ustaw head(send)=tail(send), tail(recv)=head(recv), fSTATE=0, wywołaj
  SMD_EVENT_OPEN (bez ścieżki OPENING). Build #101+. Log: "reuse stale OPENED".
- Rootcause 2. (PIL): WCNSS zostaje ONLINE po Androidzie; `subsystem_get`
  w trigger_config wchodzi w wcnss_iris_reset i wisi na IRIS_RESET_STS.
  Bootarg `haret_wcnss_nopil=1` (wcnss_wlan.c) pomija subsystem_get,
  zamiast wcnss_wlan_power woła `wcnss_haret_vregs_on()` (regulatory
  core+iris, xo clk, NVBIN_BIT, iris_id=WCN3660B) i ustawia
  `wcnss_set_iris_xo_mode(WCNSS_XO_48MHZ)` (WAŻNE: hdd_is_5g_supported()
  sprawdza == 1 == WCNSS_XO_48MHZ; bez tego HDD wymusza nBandCapability=1
  i wiphy ma tylko 2.4GHz - to był powód braku 5GHz!). `wcnss_cbc_complete()`
  zwraca true przy nopil (fw nie wyśle CBC_COMPLETE_IND po reattach; bez
  tego moduł czeka 10 s). `wcnss_nvbin_dnld_main` przy nopil pomija NV
  download (fw ma NV z Androida; NVBIN_DNLD_RSP i tak dawał fw_status=2).
- Wifi 2.4GHz działa: pronto_self.ko ładuje się (init_module rc=0),
  wlan0+p2p0 powstają, wpa_supplicant 2.12 (Alpine apk: wpa_supplicant, iw,
  libnl3 w rootfs) skanuje 8 BSS (2.4GHz), ale 5GHz brakowało → WONDERWALL
  (5GHz ch36) nie był widoczny. Po fixie #106 (iris_xo_mode=48MHz) należy
  zretestować: init_wifi27 (stock cfg z initramfs /stock_cfg.ini zamiast SD,
  bez fb0 unblank/backoff — flaky hang mdss przy starcie init; poprawiony
  też bug waitpid: break po wyjściu childa, bo inaczej init czekał 43 s).
- Root window: `get_window_now.sh` czasem fałszywie GOOD (stary expN1.out);
  używaj sprawdzenia kone --check + prologue=a9b67bfd. KGSL okno bywa
  "cred-only" (odrzucać). Po kilku nieudanych próbach rootscan/rebootów
  telefon potrafi wpaść w adb offline (0fca:8042 nadal w lsusb) — pomaga
  USBDEVFS_RESET (ioctl 0x5514) na /dev/bus/usb/001/NNN, ewentualnie
  power-cycle fizyczny.
- st3: przy większym initramfs (6.8 MB) vmalloc-owane strony źródłowe
  potrafią trafić w RD_DST 0x43080000.. → nowy st3.c (bounce pages,
  alloc_page poza destination) + ponowne podpisanie kluczem drzewa.
  (`/tmp/st3mod/st3.c`, `st3_sig.ko`; backup st3_sig_4308.ko).
- Pliki: wifi27.dtb / wifi27-initramfs.cpio.gz, build #106 (d1db5f8c...).
  init_wifi27: ładuje /stock_cfg.ini (stock cfg.ini w initramfs), nie
  rusza fb0//con, test: wpa_supplicant WONDERWALL (5GHz ch36) + udhcpc.
- Uwaga: na SD /storage/6B67-F25C/haret-wifi/wlan/prima/WCNSS_qcom_cfg.ini
  był podmieniony na testowy trim BandCapability=2 — wifi27 go nie używa.
