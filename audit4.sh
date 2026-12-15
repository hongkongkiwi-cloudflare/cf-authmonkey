#!/bin/sh
# Stage 4: other consumers
echo "=== STAGE4 START ==="
echo "--- /var/squid du ---"
du -x -d 2 -h /var/squid 2>/dev/null | sort -rh | head -30
echo "--- squid config cache_dir / size ---"
grep -n -i -E 'cache_dir|cache_mem|cache_swap|maximum_object|logfile_rotate|access_log|cache_log|store_dir' /usr/local/etc/squid/squid.conf 2>/dev/null
echo "--- squid logrotate / access log dirs ---"
ls -la /var/log/squid/ 2>/dev/null
echo "--- AdGuardHome data du ---"
du -x -d 2 -h /usr/local/AdGuardHome/data 2>/dev/null | sort -rh | head -30
echo "--- AdGuardHome data files ---"
find /usr/local/AdGuardHome/data -type f -exec ls -la {} \; 2>/dev/null | sort -k5 -rn | head -30
echo "--- AdGuard config: querylog / stats rotation ---"
grep -n -i -E 'querylog|statistics|rotation|interval|file_enabled|dir' /usr/local/AdGuardHome/AdGuardHome.yaml 2>/dev/null | head -60
echo "--- /var/db du depth1 ---"
du -x -d 1 -h /var/db 2>/dev/null | sort -rh | head -30
echo "--- /var/db depth2 ---"
du -x -d 2 -h /var/db 2>/dev/null | sort -rh | head -40
echo "--- /var/cache/pkg ---"
du -x -h /var/cache/pkg 2>/dev/null
ls -la /var/cache/pkg 2>/dev/null | head -20
echo "--- /tmp du + listing ---"
du -x -d 1 -h /tmp 2>/dev/null | sort -rh | head -30
ls -la /tmp 2>/dev/null | head -60
echo "--- /var/crash ---"
du -x -h /var/crash 2>/dev/null
ls -la /var/crash 2>/dev/null | head -30
echo "--- /usr/src/.git and /usr/ports/.git ---"
du -x -h /usr/src/.git 2>/dev/null
du -x -h /usr/ports/.git 2>/dev/null
ls -la /usr/src/.git/objects/pack 2>/dev/null | head -20
ls -la /usr/ports/.git/objects/pack 2>/dev/null | head -20
echo "--- /usr/src /usr/ports top ---"
du -x -d 1 -h /usr/src 2>/dev/null | sort -rh | head -10
du -x -d 1 -h /usr/ports 2>/dev/null | sort -rh | head -10
echo "--- jails / chroots ---"
ls -la /usr/jails 2>/dev/null
ls -la /jail 2>/dev/null
ls -la /var/jail 2>/dev/null
jls 2>/dev/null
echo "--- /usr/local du depth1 ---"
du -x -d 1 -h /usr/local 2>/dev/null | sort -rh | head -30
echo "--- /root /home ---"
du -x -d 2 -h /root 2>/dev/null | sort -rh | head -20
du -x -d 2 -h /home 2>/dev/null | sort -rh | head -20
echo "--- /conf du ---"
du -x -d 1 -h /conf 2>/dev/null | sort -rh | head -20
echo "=== STAGE4 END ==="
