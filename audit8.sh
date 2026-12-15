#!/bin/sh
# Stage 8: app-specific retention + misc consumers
echo "=== STAGE8 START ==="
echo "--- AdGuardHome querylog/statistics config block ---"
sed -n '95,125p' /usr/local/AdGuardHome/AdGuardHome.yaml
echo "--- AdGuardHome data listing ---"
ls -la /usr/local/AdGuardHome/data/
echo "--- netdata logs config ---"
grep -n -A12 -i '\[logs\]' /usr/local/etc/netdata/netdata.conf 2>/dev/null
echo "--- netdata log/history settings ---"
grep -n -i -E 'log|history|dbengine' /usr/local/etc/netdata/netdata.conf 2>/dev/null | head -60
echo "--- netdata cache/lib ---"
du -x -d 2 -h /var/cache/netdata 2>/dev/null | sort -rh | head -20
du -x -d 2 -h /usr/local/lib/netdata 2>/dev/null | sort -rh | head -10
du -x -d 2 -h /var/lib/netdata 2>/dev/null | sort -rh | head -20
echo "--- netdata health alarms dir ---"
ls -la /usr/local/etc/netdata/health.d/ 2>/dev/null | head -40
echo "--- netdata disk space alarm files ---"
find /usr/local/lib/netdata /usr/local/etc/netdata -name '*disk_space*' 2>/dev/null | head -20
echo "--- crowdsec config ---"
ls -la /usr/local/etc/crowdsec/ 2>/dev/null
grep -n -i -E 'log_media|log_size|log_max|db_config|flush|retention|prometheus' /usr/local/etc/crowdsec/config.yaml 2>/dev/null | head -40
echo "--- crowdsec db listing ---"
ls -la /var/db/crowdsec/data/ 2>/dev/null
echo "--- unisense db ---"
ls -laR /var/db/unisense/ 2>/dev/null | head -60
echo "--- unisense config in config.xml ---"
grep -n -A40 '<UniSense' /conf/config.xml 2>/dev/null | head -80
echo "--- /var/cache depth1 ---"
du -x -d 1 -h /var/cache 2>/dev/null | sort -rh | head -20
echo "--- /var/tmp depth1 ---"
du -x -d 1 -h /var/tmp 2>/dev/null | sort -rh | head -20
echo "--- /var/backups ---"
du -x -d 2 -h /var/backups 2>/dev/null | sort -rh | head -20
ls -la /var/backups/ 2>/dev/null
echo "--- /conf/backup count + listing ---"
ls -1 /conf/backup/ | wc -l
ls -lat /conf/backup/ | head -15
echo "--- /usr/local/share depth1 ---"
du -x -d 1 -h /usr/local/share 2>/dev/null | sort -rh | head -20
echo "--- /usr/local/lib depth1 ---"
du -x -d 1 -h /usr/local/lib 2>/dev/null | sort -rh | head -20
echo "--- /usr/local/bin top files ---"
du -x -a -h /usr/local/bin 2>/dev/null | sort -rh | head -20
echo "--- rrd ---"
du -x -h /var/db/rrd 2>/dev/null
ls -la /var/db/rrd 2>/dev/null | head -30
echo "=== STAGE8 END ==="
