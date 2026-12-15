# LineageOS 15.1 warm-boot bring-up — 2026-12-15

SD-only warm-jump boot of LineageOS 15.1 (Android 8.1, SDK 27) on KEYone BBB100-2.
Kernel: `lineage/out/kernel-15.1/arch/arm64/boot/Image` (kernel #7, md5
`49911b28562a04991096a122fffa7d25`). SD root: `/storage/6B67-F25C/haret-lineage`
(stock) / `/haret_sd/haret-lineage` (Lineage).

## Working milestones reached

- SELinux init domain fixed (`rdinit=/init.wrapper`, real init at `/init`,
  symlinks `/sbin/ueventd`, `/sbin/watchdogd`).
- `/firmware/image` copied from stock to SD and bind-mounted on `/firmware`
  by `init.wrapper` (`lin_init.c`, ramdisk12+).
- Keymaster/gatekeeper: `qseecomd` previously died on RPMB+SSD init and never set
  `sys.listeners.registered=true`, so keymaster HAL looped waiting for that prop.
  Patched `/vendor/bin/qseecomd` on SD `vendor.raw.img`:
  - raw offset `0x1b7b238` (VA/file 0x1238): `c0000034` -> `06000014` (`b 0x1250`, skip RPMB fatal check)
  - raw offset `0x1b7b25c` (VA/file 0x125c): `c0000034` -> `06000014` (`b 0x1274`, skip SSD fatal check)
  Result: qseecomd logs `QSEECOM DAEMON RUNNING`; keymaster logs
  `App is already loaded QSEE and app id = 65537`, `Keymaster Initialized`,
  `Registration complete for android.hardware.keymaster@3.0::IKeymasterDevice/default`;
  gatekeeper likewise `Gatekeeper initialized`. (TAs are built into TZ; no keymaster.mdt on /firmware.)
- Health/battery: vendor `android.hardware.health@1.0-impl.so` `healthd_board_init`
  polled `/sys/class/power_supply/bms/soc_reporting_ready` in a 200x200ms loop when BMS
  not ready, delaying `healthd_mode_android_init` (and `batteryproperties`) by 40 s,
  so `BatteryService` crashed system_server with NPE IKeystoreService-like registrar null.
  Patched `/vendor/lib64/hw/android.hardware.health@1.0-impl.so` in `vendor.raw.img`:
  - raw offset `0x2b5a3f30` (file/VA 0x4f30): `cc020054` (`b.gt 0x4f88`) -> `16000014` (`b 0x4f88`)
  Result: `healthd_msm: Not notifying BMS` immediately; `StartBatteryService` succeeds;
  `system_server` stable, SystemUI + launcher + SetupWizard start.
- Display confirmed by user: boot animation shown; SurfaceFlinger/HWC 1080x1620 Adreno 506.
- Input devices detected in Lineage: `stmpe_keypad` (physical keyboard, keylayout
  `/system/usr/keylayout/stmpe.kl`, `/system/usr/keychars/stmpe.kcm`),
  `fts_input_device_B` (touch), `gpio-keys`, `qpnp_pon`, `touch_keypad`, `hbtp_vm`.
- WiFi fix prepared (not yet verified): `libwifi-hal.so` hardcodes insmod
  `/system/vendor/lib/modules/wlan.ko`; prima is built into our kernel (module name `wlan`,
  `/sys/module/wlan/parameters/fwpath`). Patched `vendor.raw.img`
  `/lib64/libwifi-hal.so` raw offset `0x3c41a704` (file offset 0x30704, VA 0x34704):
  `530000f0` (adrp x19) -> `18000014` (`b 0x34764`, jump to property_set("wlan.driver.status","ok")+return 0).
  Also prepared SD `/haret_sd/haret-lineage/persist/{WCNSS_qcom_wlan_nv.bin,WCNSS_wlan_dictionary.dat}`;
  init.rc `on post-fs-data` copies them to `/persist`; init.qcom.rc copies
  `/vendor/etc/wifi/WCNSS_qcom_cfg.ini` to `/data/misc/wifi/WCNSS_qcom_cfg.ini`.
- Helper/session: init.rc `service haret-ctl /haret_ctl 540` (was 180; wrapper watchdog 600 s).
  Added `on property:init.svc.bootanim=stopped` and `sys.boot_completed=1` exec
  `/system/bin/settings put system screen_off_timeout 600000` (default was 60 s, screen slept during SetupWizard).
  ctlstop.txt = camera-provider-2-4, factory-hal-1-0, iop-hal-1-0;
  stoplist.txt = adsprpcd, cameraserver (SIGSTOP scanner) to cut logcat noise.

## Current boot artifacts

- `lineage/out/kernel-15.1/arch/arm64/boot/Image` (kernel #7)
- `/tmp/haret/linboot/lineage-ramdisk14.cpio.gz` (initrd-end 0x431E7E54), DTB `lineage16.dtb` (single CPU, bootargs unchanged)
- `/tmp/haret/linboot/lineage17.dtb` = lineage16 bootargs with `nosmp maxcpus=1` REMOVED (SMP test, not yet tried)
- Patched binaries recorded/derived:
  - `work/hal/qseecomd.norpb` (copy of patched qseecomd)
  - patches applied to host artifact `lineage/artifacts/vendor.raw.img` and SD `vendor.raw.img`.
    NOTE: source vendor tree `lineage/src/vendor/blackberry/bbb100/proprietary/vendor/...`
    still contains unpatched blobs; future vendor rebuilds would need re-patching or update source blobs.

## Known issues / next steps

1. **SMP**: bootargs currently contain `nosmp maxcpus=1`; Android runs on one A53 core and
   is extremely slow (app dex verification, SystemUI/SetupWizard ANR: "process system isn't responding",
   boot animation slows). Earlier suspicion that PSCI CPU_ON hangs in smp_init was superseded
   by finding that the early hang was `msm_protect_kernel`'s TZ SMC (already patched in our kernel).
   Next test: jump with `lineage17.dtb` (no `nosmp maxcpus=1`) and see if secondary CPUs come up
   cleanly. If it hangs early, recover by power/fastboot and fall back to single-core.
2. **Audio**: vendor audio HAL fails `loadAudioInterface ... Invalid argument` and logs
   `dlopen failed: library "libaudioroute.so" not found`. Stock has these libs in `/system/lib64`
   (`libaudioroute.so`, `libbbry_vs.so`, `libspl.so`, `vendor.qti.hardware.factory@1.0.so`,
   `vendor.qti.hardware.iop@1.0.so`, camera libs) but Lineage system image lacks them. Need to
   add stock `/system/lib64` blobs to Lineage system or vendor image (priority after
   keyboard/touch/WiFi).
3. **Wireless/Bluetooth**: WiFi HAL patch + NV/cfg copies untested. Bluetooth fails enabling
   (QMI init -3, Bluetooth binder null / address missing; may be related to missing modem/VR; check later).
4. **Touch firmware**: synaptics_dsx_i2c 6-0020 retries `synaptics/63022-001.img` absent
   (ueventd searches `/etc/firmware`, `/vendor/firmware`, `/firmware/image`); main touch
   `fts_input_device_B` is present, but may need stock `/system/etc/firmware/synaptics/63022-001.img`.
5. **USB/adb in Lineage** not working yet (no CONFIG_USB_CONFIGFS / legacy android_usb; init rc placeholders).
   Logcat is captured on SD via `haret-logcat` service; truncate `logcat.txt` before each run.

## Root window recovery after Lineage auto-reboot

Stock Android does not retain root after reset. Root window via kgsl rootscan:
- push `/tmp/kgsl-a64-rootscan` to `/data/local/tmp/`
- wait stock boot_completed + ~45 s settle
- run `nohup env ALIAS=1 START=0x90000000 END=0xB0000000 /data/local/tmp/kgsl-a64-rootscan > /data/local/tmp/expN.out 2>&1 &`
- `adb forward tcp:4444 tcp:4444`; poll `python3 tools/kone.py --check` until uid=0.
- Failed scans can end with `[C] in-place patch failed` + `[PARK]` despite good `[M] prologue`; must
  check `kone.py --check`, not just prologue.

## Session 2026-12-15 16:10 — reset po SetupWizard zdiagnozowany i poprawiony (nieprzetestowany)

### Root cause resetu w boot10/boot11
- Objaw: po dojściu kreatora do MobileDataActivity (i wcześniej?) telefon resetuje się bez
  paniki ~17-20 s po zdarzeniu. Konsola jądra (ramoops) kończy się linią healthd bez
  śladu panic/reboot; markery 271-275 (kernel_restart/emergency_restart/msm-poweroff)
  puste; marker 222=0 (WDT EN=0), 223=C0DE0D15 — haret_wdt_disable wykonany.
- W logcat boot10/boot11 tuż przed resetem: `wcnss_dbg: before wcnss_iris_reset ... wait
  iris_reset_sts val=000001b0` i stos `bluetooth@1.0-s` → `smd_tty_port_activate` →
  `subsystem_get("wcnss")` → `pil_boot` → `notify_proxy_vote` → `wcnss_notif_cb`
  (`SUBSYS_PROXY_VOTE`) → `wcnss_wlan_power(ON)` → `configure_iris_xo()` →
  `wcnss_iris_reset()` pętla `while (readl & IRIS_RESET_STS) cpu_relax();` — wisi na
  CPU z 99% kernel. Prawdopodobnie CHD/hardware hang detect resetuje SoC po ~20 s.
- Przyczyna: DT węzeł `qcom,smd-wcnss` nie miał `qcom,not-loadable` (w przeciwieństwie do
  `qcom,smd-modem`), więc smd_tty (BT HAL otwiera APPS_RIVA_BT_CMD/ACL) wołał
  `subsystem_get("wcnss")`. `haret_wcnss_nopil` byl tylko w `wcnss_trigger_config`
  (ścieżka /dev/wcnss_wlan), nie w ścieżce PIL z smd_tty. W boot8 (DTB lineage20,
  inet6_init blacklisted, bez dotyku) ten spin też występuje w ANR (99% kernel), ale
  wówczas nie prowadził do resetu w ~20 s.

### Poprawki (kernel #11, DTB23, ramdisk18)
- Kernel `drivers/net/wireless/wcnss/wcnss_wlan.c`:
  1. `wcnss_notif_cb`: wczesny return NOTIFY_DONE gdy `haret_wcnss_nopil` (nie woła
     wcnss_wlan_power ON/OFF).
  2. `wcnss_trigger_config` haret branch: po wcnss_haret_vregs_on/xo mode otwiera
     kanał SMD `WCNSS_CTRL` na edge 6 (`smd_named_open_on_edge`, reuse stale OPENED)
     i ustawia `penv->smd_channel_ready = 1`. Wcześniej platform device probe
     WCNSS_CTRL.6/WLAN_CTRL.6 odpalał się przed `penv->triggered=1` i zwracał -ENODEV
     bez retry; bez otwartego kanału `wcnss_device_ready()` (nv_downloaded) było
     fałszywe, a wpis fwpath w post-fs-data czekał 10 s i kończył -ENODEV (prima
     "wlan: loading driver" bez "driver loaded", brak wlan0).
  3. `wcnss_device_ready()`: fallback w haret gdy `smd_channel_ready && !shutdown`.
  Kernel Image md5 `2ad2e4e9e8f2166c98b8ca495366d4ec`, log
  `lineage/logs/15.1-kernel-haretfix.log`.
- DTS lineage23: `qcom,not-loadable;` w `qcom,smd-wcnss` (smd_edge_to_pil_str → NULL,
  smd_tty nie robi subsystem_get("wcnss")); initrd-end 0x431F5773.
- Ramdisk18: `init.qcom.rc` bez `write fwpath sta` w post-fs-data (było za wcześnie,
  przed wcnss-service ~18.6 s); `write /sys/module/wlan/parameters/fwpath sta`
  przeniesione do `init.rc` `on property:sys.boot_completed=1` (po starcie
  wcnss-service).
- diag.sh (SD): dump manual_override_en/brightness_override/trigger LED, WCNSS/SMD
  devices, wcnss_version, dmesg → dmesg.txt; po 25 s wymusza podświetlenie klawiatury
  przez brightness_override 63 i zapisuje ledtest.txt. Podejrzenie: zapis brightness 32
  w init nie uruchamiał workqueue fan5702 (brak logów "fan5702 kp+fp:Power on" w
  konsoli/logcat).
- Do przetestowania: boot12 DTB23 + ramdisk18 + kernel #11 (md5 2ad2e4e9...).
  Uwaga: root window na stocku żyje (kone ok) — można skoczyć bez rootscan.

## Session 2026-12-15 17:14 — boot14/boot15: panic w QSEECom/ION, fix listenerów TZ

- boot13: reset ~151 s bez dotykania, bez panic w konsoli? (tu nie było jeszcze sysrq; właściwie
  panic znaleziony w boot14). Logi SD z `sync`+`kmsgd` działają.
- boot14 (kernel #11, DTB25, ramdisk20):
  - WiFi/BT/klawiatura działają; SetupWizard przeszedł do końca (FinishActivity →
    SetupWizardExitActivity), tapeta launchera, po czym reset.
  - sysrq-t co 8 s: wszystkie taski spały (brak hang CPU).
  - ramoops console: `haret_fault: addr=0x10035 pc=ion_handle_validate+0x38
    lr=ion_handle_get_flags+0x34 comm=gatekeeper@1.0- pid=492`,
    `Kernel panic - not syncing: Accessing user space memory outside uaccess.h routines`.
    Markery: slot69 panic, 272/273/275 restart.
  - Przyczyna 1: w `__qseecom_process_incomplete_cmd` (i
    `__qseecom_reentrancy_process_incomplete_cmd`) lista `list_for_each_entry` po braku
    dopasowania zostawia `ptr_svc` wskazujące na list head (śmieci), nie NULL; TZ zażądał
    listenera 0x2000 (RPMB), nie było go, więc kernel czytał śmieciowe `ihandle=0x10000`
    i wołał `ion_handle_get_flags` → fault → panic.
  - Przyczyna 2: `qseecomd` nie mógł zarejestrować ŻADNEGO listenera:
    `__qseecom_set_sb_memory: qseecom_scm_call failed err -22` dla 8192/12288/16384/11/10/...
    TZ trzyma rejestracje z sesji stocka (warm-jump nie resetuje TZ).
  - Kernel #12 (`f88856eb1f12da3a7ffeacfaba592b72`, log
    `lineage/logs/15.1-kernel-qseecomfix.log`):
    1) poprawione obie pętle (`found_svc`; brak → fail_return z NULL);
    2) w `QSEOS_REGISTER_LISTENER` po błędzie rejestracji wysyłany jest
       `TZ_OS_DEREGISTER_LISTENER_ID` dla listener_id, potem retry rejestracji.
- boot15 (kernel #12, DTB25, ramdisk20):
  - WSZYSTKIE listenery zarejestrowane: `listener 0x2000 reg ret=-22, dereg ret=0;
    retry reg ret=0` itd. (0x2000,0x3000,0x4000,0xb,0xa,0x7000,0x9000,0x1100;
    libspl.so brak dla index 7). `QSEECOM DAEMON RUNNING`.
  - Reset ~58 s przy przejściu Locale→DateTimeActivity — znowu prawdopodobnie panic;
    do sprawdzenia ramoops/markery po boot15 (rootscan w toku).

### boot15 — reset przy DateTimeActivity bez paniki/markerów (2026-12-15 ~17:13)
- Pull: /tmp/haret/boot15_*; phone wrócił do stocka sam; root ok.
- Markery (prd.ko pa=0x9ff00000): slot69 panic=0; slot271-275 restart=0;
  slot222 WDT EN=0, slot223=C0DE0D15 (WDT wyłączony); slot270=0x4841ffefc0de0270
  (SCM SEC_WDOG_DIS ret=-17/0xffef); slot166 timer IRQ count 0x6a00=27136 (normalne,
  jak boot14 ~27821 w diag ~60 s) → jądro żyło do resetu, nie było wcześniejszego zwisu.
- Konsola ramoops (tail 16 KB z rotate start=0x199d, size 0x3fff4): kończy się czysto
  `[59.011614] audit: rate limit exceeded`; brak panic/reboot/oops.
- Logcat kończy się na `Displayed org.lineageos.setupwizard/.DateTimeActivity: +86ms`
  (plus RILD dlopen libbbry_vs.so, camera wait). Input: 2 skuteczne tapy NEXT
  (Welcome→Locale, Locale→DateTime), żadnego tapu na DateTime. Reset ~0.2-0.5 s po
  wyświetleniu DateTimeActivity. W boot14 DateTimeActivity działało (tam listenery TZ
  nie były zarejestrowane, kernel #11).
- Wniosek: reset wywołany przez coś co robi DateTimeActivity (spinner timezone/TZ,
  registerReceiver, updateTimeAndDateDisplay) w połączeniu z nowymi listenerami TZ
  (kernel #12). Brak panic/markerów -> najpewniej reset z TZ/secure WDT albo inny
  reset sprzętowy (nie kernel restart). Podejrzenie: wywołanie QSEECom/TZ przy starcie
  DateTimeActivity (np. przez AlarmManager.setTimeZone → setKernelTimezone? albo
  listener request do qseecomd) trafia w zły stan TZ/listenerów.
- Kernel #13 (md5 74932e972f35fc20909d0a8088ef841d, log
  `lineage/logs/15.1-kernel-scmlog.log`): dodane logi pr_err:
  `qseecom_scm: enter/exit` w `qseecom_scm_call2`, `qseecom: incomplete lstnr=...`
  w obu `__qseecom_process_incomplete_cmd`, `qseecom: recv_req delivered id=...`
  w `qseecom_receive_req`. Cel: zobaczyć w konsoli/ramoops ostatni SCM/listener
  przed resetem (entry bez exit = SCM zawisł w TZ).
- Pliki na /data/local/tmp/haret/ zaktualizowane: Image #13, initrd ramdisk20,
  t2.dtb lineage25. Czekamy na "start" użytkownika przed JUMP.

## Session 2026-12-15 17:45 — boot16 (kernel #13): reset przy LineageSettings, bez QSEECom

- boot16 logi: /tmp/haret/boot16_*; karta SD logcat/kmsg/input są appendowane między bootami
  (trzeba patrzeć na najnowszą sekcję po czasie; przed boot17 wyczyszczono pliki na SD).
- boot16 przeszło DateTimeActivity bez resetu! Użytkownik przeklikał: Welcome → Locale →
  DateTime → WifiSetup (WifiPicker) → MobileData → LocationSettings → LineageSettings,
  i reset ~0.1-0.3 s po `am_on_resume_called LineageSettingsActivity` (17:08:46.072).
  Wszystkie listenery QSEECom zarejestrowane jak w boot15; w logcat qseecom_scm: enter/exit
  tylko do 17:08:10.7 (keymaster/esep). W oknie ~35 s przed resetem ŻADNEGO wywołania
  qseecom_scm / listenera! Więc reset nie jest bezpośrednio z QSEECom.
- Markery po boot16: slot69=0, 271-275=0, 222=0, 223=C0DE0D15, 224=0 (WDT EN=0 i STS=0
  cały boot), 270=0x4841ffefc0de0270 (SEC_WDOG_DIS ret negatywny ~ -EINVAL/odmowa).
  slot166=0x4d00 (19712 IRQ timera) — jądro żyło do resetu.
- Konsola ramoops kończy się czysto (ostatnie init 41.806s; brak panic/oops); PMIC PON
  (odczyt przez /sys/kernel/debug/spmi/spmi-0, SID0 offset 0x800) po resecie:
  PON_REASON1=0x21 (bit0 Hard Reset), WARM_RESET_REASON1=0, POFF_REASON1=0x02 (bit1
  PS_HOLD = reset zainicjowany przez MSM stronę, NIE PMIC_WD). Czyli reset AP przez
  PS_HOLD: secure watchdog/TZ reset albo inny mechanizm po stronie AP/TZ, bez paniki.
- Kernel #14b (md5 63d48193ea3ed37b635855464b9704c5, log 15.1-kernel-scmlog2b.log):
  oprócz logów qseecom dodane logi `haret_scm: enter/exit` w `scm_call2` (NIE atomic,
  żeby nie spamować idle) — fn_id, svc, args, ret, r0..r2, comm/pid. Cel: zobaczyć
  ostatnie wywołanie SCM przed resetem / ewentualny zwis TZ (enter bez exit).
- Ramdisk21: usunięta usługa haret-stack (sysrq-t co 8 s spamowała konsolę i log_buf,
  wywalając wczesne qsee/SCM logi); nowy initrd-end 0x431F58A2, DTB lineage26.dtb.
  Przed boot17 wyczyszczone pliki logcat/kmsg/input/hb/diag/dmesg na SD.
- Pliki na telefonie: Image #14b (md5 63d48193...), ramdisk21, t2.dtb=lineage26.dtb.
  Czekamy na "start" przed JUMP.

## Session 2026-12-15 18:45 — PRZYCZYNA CICHYCH RESETÓW: fallback page allocatora do CMA

- boot17/18/19/20/21: ciche resety bez paniki/markerów, WDT EN=0, PS_HOLD.
  Po boot21 (kernel #18 z logami CMA) system doszedł do launchera (SetupWizard już
  ukończony w data.img) i żył ~180 s; reset przy skanowaniu mediów.
- Kluczowe: konsola ramoops (nie kmsg na SD — ostatnie <1 s przed resetem) pokazała
  tuż przed resetem masę wpisów `haret_cma_fb: order=0 pfn=ea180 comm=mediaserver`
  itd. To awaryjna ścieżka `__rmqueue_cma_fallback()` w page_alloc, która przy
  wyczerpaniu listy MIGRATE_MOVABLE wydaje strony MIGRATE_CMA. pfn 0xea180 to
  dokładnie ta sama strona z notatki warmjump-cma-crash, która jest TZ/XPU-protected
  po warm-jumpie — pierwszy zapis resetuje SoC. Jawne cma_alloc() (qseecom_region,
  gpu_region, default CMA) nie trafiały w chronione strony (są zerowane przy alokacji).
- boot22 (kernel #19, 8bef65de...): w mm/page_alloc.c usunięte wszystkie ścieżki
  buddy→CMA: preferencja __GFP_CMA w pcp, __rmqueue_cma w order>0 i
  __rmqueue_cma_fallback w __rmqueue; jawne cma_alloc() zostaje. Niestety boot22
  zresetował się bardzo wcześnie (przed zapisem logcat/kmsg na SD; input.log/hb.log
  są, logcat.txt 0 B) — do wyjaśnienia z konsoli ramoops/markerów po rootcie.

## Session 2026-12-15 19:10 — boot23 diagnostyczny (kernel #20) i analiza boot22

- boot22 (#19, 8bef65de...): konsola ramoops (ostatnie 16 KB, start=0x19123)
  kończy się na `haret_scm: exit fn=2000202 ...` [18.062536]; brak
  `ueventd: firmware: loading 'a506_zap.b02'` (w boot21 jest 0.67 ms po
  2000202). Markery: slot69/271-275=0, WDT EN=0, XPU config ret=0,
  slot166=0x1600. Podejrzenie: reset/interrupt w ścieżce
  request_firmware_into_buf (fw_load_from_user_helper → ueventd/sysfs
  firmware_direct_write → __firmware_data_rw → memcpy do gpu_region przez
  arm64_dma_remap WC) albo ponowny leak strony CMA (protected).
- Kernel #19 usunął wszystkie ścieżki buddy→CMA; `__GFP_CMA` nie może już
  trafić do CMA przez pcp/order>0/fallback. Pozostają jawne cma_alloc()
  (qseecom_region/gpu_region/default CMA) — w boot21/22 bezpieczne.
- Kernel #20 (md5 7d325b04565b1fdac7bad4ee69708301, log
  lineage/logs/boot23diag.log) dodaje diagnostykę:
  1. `haret_cma_leak` pr_err + marker slot310 w `buffered_rmqueue` jeśli
     jakakolwiek strona z pageblock MIGRATE_CMA trafi przez page allocator
     (pfn<<32 | 0x48415245) — wyłapie każdy pozostały leak CMA.
  2. Logi `haret_pil:` init_mmap/init_image/mem_setup/seg_start/seg_done/
     auth_reset + markery slot301-309 w peripheral-loader.c.
  3. Logi `haret_fw:` tylko dla firmware zawierającego "a506" w
     firmware_class.c: direct read/map/copy, loading_store val, rw_start/
     mapped/copied/unmapped w __firmware_data_rw (ścieżka ueventd→sysfs).
  4. Markery slot312=jiffies, slot313=smp_processor_id co 256 przerwań
     timer IRQ (kalibracja czasu resetu).
- Przed skokiem boot23 wyzerowano całą stronę markerów (0x9ff00000 len
  4096) — wcześniej 2208 B; sloty 300-313 są czyste.
- boot23 jump 19:01:39. Telefon pozostał na USB jako 0fca:8042 ale adb
  `offline` przez >5 min (czyli prawdopodobnie Lineage żyje lub zawisł, nie
  wrócił do stocka). Agresywne `adb reconnect offline` / restart serwera
  spowodował zniknięcie urządzenia z lsusb (host zresetował port; Lineage
  nie ma gadgetu USB w tym buildzie), więc dalszy odczyt markerów/konsoli
  wymaga powrotu telefonu do stocka (reset/power-cycle) i root window.
- Następny krok po powrocie stocka: wait_root, odczytać sloty 300-313 +
  166/312, dump_tail (start z nagłówka ramoops, pełne okno), zobaczyć czy
  kernel #20 w ogóle doszedł do ueventd/a506 i czy `haret_cma_leak` wystąpił.
