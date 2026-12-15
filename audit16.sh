#!/bin/sh
echo "=== S16 START ==="
echo "--- unbound / dnsmasq / squid / suricata / kea running? ---"
for s in unbound dnsmasq squid suricata kea isc-dhcpd flowd flowd_aggregate netflow mongod unifi adguardhome xray tor haproxy crowdsec netdata monit syslog_ng php_fpm lighttpd; do
  st=$(/usr/local/etc/rc.d/$s status 2>/dev/null | head -1)
  en=$(grep -h "^${s}_enable" /etc/rc.conf /etc/rc.conf.d/* 2>/dev/null | head -1)
  echo "$s :: status=[$st] enable=[$en]"
done
echo "--- /etc/rc.conf.d listing ---"
ls -la /etc/rc.conf.d/
echo "--- final df ---"
date
df -h /
df -i /
echo "--- final maxfilesize/maxpreserve ---"
grep -o "<maxfilesize>[^<]*</maxfilesize>\|<maxfilesize/>" /conf/config.xml
grep -o "<maxpreserve>[^<]*</maxpreserve>" /conf/config.xml
echo "--- final /var/log size ---"
du -x -h /var/log
echo "--- final big dirs ---"
du -x -d 1 -h /var /usr /root /tmp /conf 2>/dev/null | sort -rh | head -30
echo "=== S16 END ==="
