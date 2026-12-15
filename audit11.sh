#!/bin/sh
# Stage 11: last gaps
echo "=== STAGE11 START ==="
echo "--- netdata disk_space health alarm present? ---"
ls -la /usr/local/lib/netdata/conf.d/health.d/ | grep -i -E 'disk|space|inode'
echo "--- disk_space.conf content ---"
cat /usr/local/lib/netdata/conf.d/health.d/disk_space.conf 2>/dev/null
echo "--- netdata effective config (db + health) ---"
fetch -q -o - http://127.0.0.1:19999/netdata.conf 2>/dev/null | grep -n -i -E '^\[db\]|dbengine|history|retention|^\[health\]|^\[logs\]|log rotation|logs to keep' | head -60
echo "--- netdata [db] block ---"
fetch -q -o - http://127.0.0.1:19999/netdata.conf 2>/dev/null | sed -n '/^\[db\]/,/^\[/p' | head -40
echo "--- netdata [logs] block ---"
fetch -q -o - http://127.0.0.1:19999/netdata.conf 2>/dev/null | sed -n '/^\[logs\]/,/^\[/p' | head -40
echo "--- netdata alarms list (disk) ---"
fetch -q -o - http://127.0.0.1:19999/api/v1/alarms 2>/dev/null | head -c 2000
echo ""
echo "--- unifi data dir ---"
ls -la /var/db/unifi 2>/dev/null
du -x -d 2 -h /var/db/unifi 2>/dev/null | sort -rh | head -20
echo "--- unifi rc script datadir ---"
grep -n -i -E 'dir|db|log' /usr/local/etc/rc.d/unifi 2>/dev/null | head -30
echo "--- unifi logs ---"
ls -la /var/log/unifi 2>/dev/null
find / -xdev -maxdepth 4 -type d -name 'unifi*' 2>/dev/null | head -20
echo "--- crowdsec bouncer log config ---"
cat /usr/local/etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml 2>/dev/null | head -40
echo "--- trafficmap retention ---"
grep -n -i -E 'KEEP|retention|days|history|prune|unlink' /usr/local/opnsense/scripts/unisense/trafficmap.py 2>/dev/null | head -30
ls -la /var/db/unisense/trafficmap-history /var/db/unisense/internet /var/db/unisense/profiles 2>/dev/null
echo "--- xray / proxycheap log config ---"
grep -rn -i -E 'log|error|access' /usr/local/etc/proxycheap/xray.json 2>/dev/null | head -20
echo "--- proxycheap daemon log path ---"
strings /usr/local/bin/proxycheap-daemon 2>/dev/null | grep -i -E 'proxycheap-xray|\.log' | head -20
echo "--- custom-logs newsyslog ---"
cat /usr/local/etc/newsyslog.conf.d/custom-logs.conf 2>/dev/null
echo "--- netdata newsyslog ---"
cat /usr/local/etc/newsyslog.conf.d/netdata.conf 2>/dev/null
echo "--- rustdesk newsyslog ---"
cat /usr/local/etc/newsyslog.conf.d/rustdesk-server.conf 2>/dev/null
echo "--- os-cron plugin installed? ---"
pkg info -a 2>/dev/null | grep -i -E '^os-' | sort
echo "--- firmware plugins ---"
grep -o '<plugins>[^<]*</plugins>' /conf/config.xml
echo "=== STAGE11 END ==="
