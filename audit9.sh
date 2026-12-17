#!/bin/sh
# Stage 9: maxfilesize history + GUI user + blast radius
echo "=== STAGE9 START ==="
echo "--- maxfilesize across config backups (oldest->newest) ---"
for f in $(ls -1tr /conf/backup/*.xml 2>/dev/null); do
  v=$(grep -o '<maxfilesize>[^<]*</maxfilesize>' "$f" 2>/dev/null)
  e=$(grep -c '<maxfilesize/>' "$f" 2>/dev/null)
  p=$(grep -o '<maxpreserve>[^<]*</maxpreserve>' "$f" 2>/dev/null)
  echo "$f maxfilesize=[$v] empty=$e maxpreserve=[$p]"
done
echo "--- current config.xml ---"
grep -o '<maxfilesize>[^<]*</maxfilesize>' /conf/config.xml
grep -o '<maxpreserve>[^<]*</maxpreserve>' /conf/config.xml
echo "--- lighttpd webgui user ---"
grep -n -i -E 'server.username|server.groupname|user|group' /usr/local/etc/lighttpd_webgui/lighttpd.conf 2>/dev/null
echo "--- php-fpm / webgui users ---"
grep -rn -i -E 'user|group' /usr/local/etc/php-fpm.conf 2>/dev/null | head -20
echo "--- wwwonly user ---"
pw usershow wwwonly 2>/dev/null
pw usershow authmonkey 2>/dev/null
pw usershow netdata 2>/dev/null
echo "--- all non-root users with shells ---"
pw usershow -a 2>/dev/null | awk -F: '$10 !~ /^\*|!/ {print}'
echo "--- open files on big files (fstat) ---"
fstat -f / 2>/dev/null | sort -k8 -rn | head -30
echo "--- largest open files ---"
fstat 2>/dev/null | awk 'NF>7 {print $8, $1, $2, $3, $NF}' | sort -rn | head -30
echo "--- deleted-but-open files ---"
fstat 2>/dev/null | grep -i '(deleted)' | head -20
echo "=== STAGE9 END ==="
