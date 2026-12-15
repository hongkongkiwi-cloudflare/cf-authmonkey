#!/bin/sh
# Stage 12: growth rates + remaining gaps
echo "=== STAGE12 START ==="
echo "--- T0 ---"
date
df -k / | tail -1
ls -l /var/log/proxycheap-xray.log /var/log/filter/filter_20261215.log /var/log/netdata/collector.log.0 /var/log/wechatbridge/wechatbridge_20261215.log /usr/local/AdGuardHome/data/querylog.json /var/log/crowdsec/crowdsec_api.log 2>/dev/null
echo "--- netdata disks.conf (does it cover space?) ---"
grep -n -E 'template|alarm|space|usage|on:|calc:' /usr/local/lib/netdata/conf.d/health.d/disks.conf 2>/dev/null | head -40
echo "--- netdata health.d files matching space ---"
ls /usr/local/lib/netdata/conf.d/health.d/ | grep -i -E 'space|usage|capacity|full'
echo "--- netdata charts: any disk_space chart? ---"
fetch -q -o - 'http://192.168.30.1:19999/api/v1/charts' 2>/dev/null | tr ',' '\n' | grep -i -E 'disk_space|disk_inode' | head -20
echo "--- netdata alarms active ---"
fetch -q -o - 'http://192.168.30.1:19999/api/v1/alarms?all' 2>/dev/null | head -c 1500
echo ""
echo "--- unifi data dir ---"
ls -la /usr/local/share/java/unifi/ 2>/dev/null | head -30
du -x -d 1 -h /usr/local/share/java/unifi/data 2>/dev/null | sort -rh | head -20
echo "--- unifi logs dir ---"
ls -la /usr/local/share/java/unifi/logs 2>/dev/null | head -30
echo "--- /var/db/unifi-frontend ---"
du -x -d 2 -h /var/db/unifi-frontend 2>/dev/null | sort -rh | head
echo "--- /var/log root-level files not covered by newsyslog ---"
ls -la /var/log/*.log /var/log/*.log.* 2>/dev/null
echo "--- suricata logs ---"
ls -la /var/log/suricata/
echo "--- tor log ---"
ls -la /var/log/tor* /var/log/tor/ 2>/dev/null
echo "--- hysteria / privoxy / redis logs ---"
ls -la /var/log/hysteria/ /var/log/privoxy/ /var/log/redis/ 2>/dev/null
echo "--- kea ---"
ls -la /var/log/kea/ 2>/dev/null
echo "--- /var/dhcpd leases ---"
ls -la /var/dhcpd/var/db/ 2>/dev/null
echo "--- sleep 180 then T1 ---"
sleep 180
echo "--- T1 ---"
date
df -k / | tail -1
ls -l /var/log/proxycheap-xray.log /var/log/filter/filter_20261215.log /var/log/netdata/collector.log.0 /var/log/wechatbridge/wechatbridge_20261215.log /usr/local/AdGuardHome/data/querylog.json /var/log/crowdsec/crowdsec_api.log 2>/dev/null
echo "=== STAGE12 END ==="
