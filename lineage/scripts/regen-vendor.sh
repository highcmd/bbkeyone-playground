#!/bin/bash
# Regenerate vendor/blackberry/bbb100 from the stock /vendor dump (see gen-vendor-15.1.py)
L="$(cd "$(dirname "$0")/.." && pwd)"
python3 -I $L/scripts/gen-vendor-15.1.py $L/work/stock/vendor $L/src/vendor/blackberry/bbb100
