#!/bin/sh

# Manage the AuthMonkey identity service from configd.

BIN=/usr/local/bin/authmonkey
CONFIG=/usr/local/etc/authmonkey/authmonkey.toml
PIDFILE=/var/run/os_authmonkey.pid
RC=/usr/local/etc/rc.d/os_authmonkey

reload_template() {
    if [ -x /usr/local/sbin/configctl ]; then
        /usr/local/sbin/configctl template reload OPNsense/AuthMonkey >/dev/null 2>&1 || true
    fi
    mkdir -p "$(dirname "$CONFIG")" /var/db/authmonkey
    chmod 700 /var/db/authmonkey 2>/dev/null || true
}

is_running() {
    [ -f "$PIDFILE" ] && kill -0 "$(cat "$PIDFILE")" 2>/dev/null
}

case "$1" in
    start)
        reload_template
        [ -x "$BIN" ] || { echo "authmonkey binary missing: $BIN"; exit 1; }
        if "$RC" start >/dev/null 2>&1 || "$RC" forcestart >/dev/null 2>&1; then
            echo "started"
        else
            echo "failed to start authmonkey (check config and /var/log)"
            exit 1
        fi
        ;;
    stop)
        "$RC" stop >/dev/null 2>&1 || true
        echo "stopped"
        ;;
    restart)
        "$RC" stop >/dev/null 2>&1 || true
        if "$0" start >/dev/null 2>&1; then
            echo "restarted"
        else
            echo "failed to restart authmonkey"
            exit 1
        fi
        ;;
    status)
        if is_running; then
            echo "running"
        else
            echo "stopped"
        fi
        ;;
    reconfigure)
        reload_template
        if is_running; then
            if "$RC" restart >/dev/null 2>&1 || "$0" restart >/dev/null 2>&1; then
                echo "reconfigured"
            else
                echo "failed to reconfigure authmonkey"
                exit 1
            fi
        else
            if "$0" start >/dev/null 2>&1; then
                echo "reconfigured"
            else
                echo "failed to start authmonkey"
                exit 1
            fi
        fi
        ;;
    userlist)
        "$BIN" user list --json --config "$CONFIG" 2>/dev/null
        ;;
    useradd)
        # $2 username, $3 comma-separated groups, $4 password file (removed
        # after success), optional $5 display name ("-" means empty).
        if [ $# -lt 4 ]; then
            echo "usage: authmonkey_ctl.sh useradd <user> <groups.csv> <password-file> [display]"
            exit 1
        fi
        USER="$2"
        GROUPS="$3"
        PWFILE="$4"
        DISPLAY="${5:-}"
        set -f
        OLD_IFS=$IFS
        set -- user add "$USER" --password-file "$PWFILE" --config "$CONFIG"
        IFS=','
        for g in $GROUPS; do
            [ -n "$g" ] && set -- "$@" --group "$g"
        done
        IFS=$OLD_IFS
        set +f
        if [ -n "$DISPLAY" ] && [ "$DISPLAY" != "-" ]; then
            set -- "$@" --display "$DISPLAY"
        fi
        "$BIN" "$@"
        RC=$?
        rm -f "$PWFILE"
        exit $RC
        ;;
    userdel)
        [ $# -ge 2 ] || { echo "usage: authmonkey_ctl.sh userdel <user>"; exit 1; }
        "$BIN" user rm "$2" --yes --config "$CONFIG"
        ;;
    userpasswd)
        [ $# -ge 3 ] || { echo "usage: authmonkey_ctl.sh userpasswd <user> <password-file>"; exit 1; }
        "$BIN" user passwd "$2" --password-file "$3" --config "$CONFIG"
        RC=$?
        rm -f "$3"
        exit $RC
        ;;
    userenable)
        [ $# -ge 3 ] || { echo "usage: authmonkey_ctl.sh userenable <user> on|off"; exit 1; }
        "$BIN" user enable "$2" "$3" --config "$CONFIG"
        ;;
    userunlock)
        [ $# -ge 2 ] || { echo "usage: authmonkey_ctl.sh userunlock <user>"; exit 1; }
        "$BIN" user unlock "$2" --config "$CONFIG"
        ;;
    usermfareset)
        [ $# -ge 2 ] || { echo "usage: authmonkey_ctl.sh usermfareset <user>"; exit 1; }
        "$BIN" user mfa-reset "$2" --config "$CONFIG"
        ;;
    usersessionsrevoke)
        [ $# -ge 2 ] || { echo "usage: authmonkey_ctl.sh usersessionsrevoke <user>"; exit 1; }
        "$BIN" user sessions-revoke "$2" --config "$CONFIG"
        ;;
    backup)
        # One consistent snapshot per invocation; the CLI refuses to
        # overwrite, so each file is unique (timestamped).
        DEST="/var/db/authmonkey/backup-$(date +%Y%m%dT%H%M%S).db"
        "$BIN" backup "$DEST" --config "$CONFIG"
        ;;
    diskguard)
        # Keep the root filesystem healthy on a small firewall disk:
        #  1. drop stale netflow snapshot backups (default: older than 14 days)
        #  2. delete abandoned scratch logs in /tmp older than 7 days
        #  3. truncate any single log over 1 GiB (open fds stay valid)
        #  4. warn in syslog when free space drops under 20%
        NETFLOW_KEEP_DAYS="${AUTHMONKEY_NETFLOW_KEEP_DAYS:-14}"
        TMP_KEEP_DAYS="${AUTHMONKEY_TMP_KEEP_DAYS:-7}"
        find /var/netflow -name '*.bck' -mtime "+$NETFLOW_KEEP_DAYS" -delete 2>/dev/null
        find /tmp -type f \( -name '*.log' -o -name 'am-*' \) -mtime "+$TMP_KEEP_DAYS" -delete 2>/dev/null
        # AuthMonkey's own snapshots: keep the newest 7.
        ls -1t /var/db/authmonkey/backup-2*.db 2>/dev/null | tail -n +8 | while IFS= read -r f; do
            rm -f "$f"
        done
        # Covers per-module log dirs such as /var/log/filter.
        for f in $(find /var/log /tmp -type f -size +1024M 2>/dev/null); do
            : > "$f" 2>/dev/null && echo "truncated $f"
        done
        FREE=$(df -k / | tail -1 | awk '{print int($4 * 100 / ($3 + $4))}')
        if [ "$FREE" -lt 20 ]; then
            logger -t authmonkey-diskguard -p daemon.warning "root filesystem only ${FREE}% free"
            echo "warning: root filesystem ${FREE}% free"
        fi
        df -h / | tail -1
        ;;
    *)
        echo "usage: authmonkey_ctl.sh {start|stop|restart|status|reconfigure|userlist|useradd|userdel|userpasswd|userenable|userunlock|usermfareset|usersessionsrevoke|backup|diskguard}"
        exit 2
        ;;
esac
