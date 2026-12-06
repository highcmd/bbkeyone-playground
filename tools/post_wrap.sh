#!/bin/bash
D=/home/dev/.claude/jobs/149abd58/tmp
while [ ! -f "$D/STOP" ]; do
  "$D/post_root.sh"
  sleep 5
done
