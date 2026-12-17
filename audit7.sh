#!/bin/sh
# Stage 7: retention mechanics + log dir inventories
echo "=== STAGE7 START ==="
echo "--- OPNsense syslog scripts ---"
ls -la /usr/local/opnsense/scripts/syslog/ 2>/dev/null
for f in /usr/local/opnsense/scripts/syslog/*; do
  echo "### FILE: $f"
  cat "$f" 2>/dev/null | head -120
done
echo "--- syslog actions configd ---"
ls -la /usr/local/opnsense/service/configd/actions.d/ 2>/dev/null | head -60
grep -rn -i 'archive\|rotate\|logsize' /usr/local/opnsense/service/configd/actions.d/actions_syslog.conf 2>/dev/null
echo "--- config.xml: OPNsense syslog model section ---"
grep -n -B3 -A25 '<Syslog' /conf/config.xml 2>/dev/null | head -80
echo "--- per-dir file counts and oldest/newest in /var/log subdirs ---"
for d in /var/log/*/; do
  n=$(find "$d" -type f 2>/dev/null | wc -l)
  sz=$(du -sh "$d" 2>/dev/null | cut -f1)
  oldest=$(ls -1tr "$d" 2>/dev/null | head -1)
  newest=$(ls -1t "$d" 2>/dev/null | head -1)
  echo "DIR=$d count=$n size=$sz oldest=$oldest newest=$newest"
done
echo "--- /var/log/filter full listing ---"
ls -la /var/log/filter/
echo "--- /var/log/netdata full listing ---"
ls -la /var/log/netdata/
echo "--- /var/log/proxycheap full listing ---"
ls -la /var/log/proxycheap/
echo "--- /var/log/system listing (last 20) ---"
ls -1t /var/log/system/ | head -20
echo "--- /var/log/system count ---"
ls -1 /var/log/system/ | wc -l
echo "--- /var/log/wechatbridge listing ---"
ls -la /var/log/wechatbridge/
echo "--- /var/log/whatsappbridge listing ---"
ls -la /var/log/whatsappbridge/
echo "--- /var/log/routing listing ---"
ls -la /var/log/routing/
echo "--- /var/log/configd listing ---"
ls -la /var/log/configd/
echo "--- /var/log/audit listing ---"
ls -la /var/log/audit/
echo "--- /var/log/crowdsec listing ---"
ls -la /var/log/crowdsec/
echo "=== STAGE7 END ==="
