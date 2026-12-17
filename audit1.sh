#!/bin/sh
# Stage 1: filesystem overview + /var/log
echo "=== STAGE1 START ==="
echo "--- df -h ---"
df -h
echo "--- df -i ---"
df -i
echo "--- mount ---"
mount
echo "--- tunefs minfree ---"
/sbin/tunefs -p /dev/gpt/rootfs 2>/dev/null || tunefs -p /dev/gpt/rootfs
echo "--- du depth1 / (xdev) ---"
du -x -d 1 -h / 2>/dev/null | sort -rh | head -40
echo "--- du depth1 /var ---"
du -x -d 1 -h /var 2>/dev/null | sort -rh | head -40
echo "--- du depth2 /var/log ---"
du -x -d 2 -h /var/log 2>/dev/null | sort -rh | head -60
echo "--- /var/log top 40 files by size ---"
find /var/log -type f -exec ls -la {} \; 2>/dev/null | sort -k5 -rn | head -40
echo "--- /var/log file count ---"
find /var/log -type f 2>/dev/null | wc -l
echo "--- /var/log largest 10 (du) ---"
du -x -a -h /var/log 2>/dev/null | sort -rh | head -30
echo "=== STAGE1 END ==="
