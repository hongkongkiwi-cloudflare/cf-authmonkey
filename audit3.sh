#!/bin/sh
# Stage 3: netflow + other consumers
echo "=== STAGE3 START ==="
echo "--- /var/netflow du ---"
du -x -d 2 -h /var/netflow 2>/dev/null | sort -rh | head -40
echo "--- /var/netflow ls -la ---"
ls -la /var/netflow/ 2>/dev/null
echo "--- /var/netflow file count ---"
find /var/netflow -type f 2>/dev/null | wc -l
echo "--- /var/netflow oldest/newest ---"
ls -lat /var/netflow/ 2>/dev/null | head -10
ls -lart /var/netflow/ 2>/dev/null | head -10
echo "--- netflow scripts ---"
ls -la /usr/local/opnsense/scripts/netflow/ 2>/dev/null
for f in /usr/local/opnsense/scripts/netflow/*; do
  echo "### FILE: $f"
  cat "$f" 2>/dev/null | head -200
done
echo "--- netflow config in config.xml ---"
grep -n -A6 -B2 -i 'netflow' /conf/config.xml 2>/dev/null | head -200
echo "--- netflow rc / service ---"
ls -la /usr/local/etc/rc.d/ 2>/dev/null | grep -i -E 'netflow|flow'
echo "--- netflow cron ---"
grep -rn -i netflow /etc/crontab /var/cron/tabs/ /usr/local/etc/cron* 2>/dev/null
echo "=== STAGE3 END ==="
