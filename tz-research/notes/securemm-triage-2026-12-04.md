# securemm TA triage (2026-12-04)

Loadable from a root client (start_app rc=0). Image:
- code PT_LOAD: file 0x3000, VA 0, size 0x22EB2 (= b02, 143026 B);
- data: file 0x25EC0, VA 0x23000, size 35008 (= b03);
- small RW/R segments VA 0xC4000/0xC5000/0xC6000.

Disassembler: llvm-objdump --triple=thumbv7 --section=.text on the b02
raw segment (objcopy -I binary -O elf32-littlearm -B arm, rename
.data=.text). Some regions are data; check before trusting flow.

## Dispatcher strings (found in the code segment, VA)

```
0x1ee73  "Cmd failed: cmd id %d >= %d"
0x1ee8f  "Cmd failed: cmd id %d != %d"
0x1eeaf  "Cmd failed: NULL function"
0x1eecb  "Cmd failed: req len %d buff len %d, rsp len %d buff len %d"
0x1ef0a  "memscpy failed in rmp_cmd_handler, %d != %d"
0x1ef36  "Cmd %d OK"
0x1ef41  "rmp_initialize - enter"
0x1ef5a  "/secur..."  (path)
```

The handler is named `rmp_cmd_handler`; it enforces cmd id bounds and
req/rsp buffer lengths (strings above) - a good target.

## Problem

No absolute dword pointers to these strings and no movw/movt loads;
the only PC-relative hit (Thumb ADR at 0x1eb4e -> 0x1ef1c) lands in a
data table (0x1eb60+ is small integer descriptors, not code). The log
strings are probably reached through the TA's logging/ID table rather
than a direct address in the handler.

Next: anchor `rmp_cmd_handler` another way - scan for handler-table
arrays (code pointers in .data/b03), or find the command-count check
(cmp with a max id) near the string usage through the log call
convention; or start from a known entry (the QSEE app entry at VA 0)
and follow the init/registration path to the command table.
