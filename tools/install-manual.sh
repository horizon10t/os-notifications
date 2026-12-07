#!/bin/sh
# Install os-notifications by copying files into place (no package build needed).
# Run as root on the OPNsense box:  sh tools/install-manual.sh   (or use the one-line installer, install.sh)
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
[ "$(id -u)" = "0" ] || { echo "run as root"; exit 1; }
[ -x /usr/local/bin/python3 ] || { echo "python3 not found at /usr/local/bin/python3"; exit 1; }

# stop a running monitor so it restarts with the new code
[ -x /usr/local/etc/rc.d/notifications ] && /usr/local/etc/rc.d/notifications onestop >/dev/null 2>&1 || true

echo ">> copying files"
cd "$HERE/../sysutils/notifications/src"
find . -type f | while read -r f; do
    dest="/usr/local/${f#./}"
    mkdir -p "$(dirname "$dest")"
    install -m 0644 "$f" "$dest"
    echo "${dest}" >> /tmp/notifications_installed.$$
done
chmod 0755 /usr/local/opnsense/scripts/notifications/notifyd.py
chmod 0755 /usr/local/opnsense/scripts/notifications/notifyctl.py
chmod 0755 /usr/local/etc/rc.d/notifications
sort -u /tmp/notifications_installed.$$ > /usr/local/opnsense/scripts/notifications/.installed_files
rm -f /tmp/notifications_installed.$$
mkdir -p /var/db/notifications

clear_ui_caches() {
    # the web UI keeps its menu and ACL caches in /tmp and in PHP's own temp directory
    rm -f /tmp/opnsense_menu_cache.xml /tmp/opnsense_acl_cache.json \
          /var/lib/php/tmp/opnsense_menu_cache.xml /var/lib/php/tmp/opnsense_acl_cache.json
    rm -f /usr/local/opnsense/mvc/app/cache/*.php 2>/dev/null || true
}

echo ">> reloading configd and starting the monitor if it is enabled"
service configd restart >/dev/null
/usr/local/sbin/configctl template reload OPNsense/Notifications >/dev/null 2>&1 || true
/usr/local/etc/rc.d/notifications start >/dev/null 2>&1 || true

# Clear the caches last and restart the web server, so the menu entry shows up without any manual step.
# (Restarting the web server logs you out of the web UI once; this is safe over SSH.)
echo ">> refreshing the web UI (you will be logged out once)"
clear_ui_caches
/usr/local/sbin/configctl webgui restart >/dev/null 2>&1 || true
sleep 2
clear_ui_caches

echo
echo "Done. Log in to the web UI again, hard-reload (Ctrl+F5) and open Services > Notifications."
