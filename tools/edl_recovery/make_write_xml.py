#!/usr/bin/env python3
"""Emit a firehose write XML for a 4 KiB region of eMMC LUN1.

Usage: make_write_xml.py <start_sector> <filename> [out.xml]

Writes 8 sectors (4096 B) at the given LBA of physical partition 1, e.g.
the HWI text sector found by bootlun_find_hwi.py inside `bbss`/`hwi`.
"""
import sys

TEMPLATE = '''<?xml version="1.0" ?>
<data>
  <program SECTOR_SIZE_IN_BYTES="512" physical_partition_number="1" start_sector="{sec}" num_partition_sectors="8" filename="{fn}" sparse="false" partofsingleimage="false" readbackverify="false"/>
</data>
'''


def main():
    if len(sys.argv) < 3:
        print(__doc__)
        return 2
    sec = int(sys.argv[1], 0)
    fn = sys.argv[2]
    out = sys.argv[3] if len(sys.argv) > 3 else "write_region.xml"
    with open(out, "w") as f:
        f.write(TEMPLATE.format(sec=sec, fn=fn))
    print("wrote %s (LUN1 sector %d, 8 sectors)" % (out, sec))
    return 0


if __name__ == "__main__":
    sys.exit(main())
