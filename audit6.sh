#!/bin/sh
# Stage 6: cron, monitoring, safety nets, processes
echo "=== STAGE6 START ==="
echo "--- /etc/crontab ---"
cat /etc/crontab
echo "--- /var/cron/tabs ---"
ls -la /var/cron/tabs/
for f in /var/cron/tabs/*; do
  echo "### FILE: $f"
  cat "$f"
done
echo "--- cron running ---"
ps auxww | grep -E 'cron' | grep -v grep
echo "--- installed plugins (os-*) ---"
pkg info -e 2>/dev/null | grep -E '^os-' | sort
echo "--- pkg info os-cron / monit / netdata ---"
pkg info os-cron 2>/dev/null | head -20
pkg info monit 2>/dev/null | head -10
pkg info netdata 2>/dev/null | head -20
echo "--- monit present? ---"
ls -la /usr/local/etc/monit* 2>/dev/null
ls -la /usr/local/bin/monit 2>/dev/null
echo "--- config.xml cron plugin section ---"
sed -n '/<cron>/,/<\/cron>/p' /conf/config.xml 2>/dev/null
echo "--- config.xml monit section ---"
sed -n '/<monit>/,/<\/monit>/p' /conf/config.xml 2>/dev/null
echo "--- netdata alarms config ---"
ls -la /usr/local/etc/netdata/ 2>/dev/null | head -30
find /usr/local/etc/netdata -name '*disk*' 2>/dev/null
echo "--- ps aux top memory/cpu ---"
ps auxww | sort -k3 -rn | head -30
echo "--- ps auxww full ---"
ps auxww
echo "=== STAGE6 END ==="
