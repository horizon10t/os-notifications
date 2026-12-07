#!/bin/sh
# Remove the manually installed os-notifications plugin. Settings stay in config.xml.
set -e
[ "$(id -u)" = "0" ] || { echo "run as root"; exit 1; }
[ -x /usr/local/etc/rc.d/notifications ] && /usr/local/etc/rc.d/notifications onestop >/dev/null 2>&1 || true
LIST=/usr/local/opnsense/scripts/notifications/.installed_files
if [ -f "$LIST" ]; then
    while read -r f; do rm -f "$f"; done < "$LIST"
fi
rm -rf /usr/local/opnsense/scripts/notifications /usr/local/opnsense/mvc/app/views/OPNsense/Notifications \
       /usr/local/opnsense/mvc/app/controllers/OPNsense/Notifications /usr/local/opnsense/mvc/app/models/OPNsense/Notifications \
       /usr/local/opnsense/service/templates/OPNsense/Notifications /var/db/notifications
rm -f /usr/local/opnsense/service/conf/actions.d/actions_notifications.conf /usr/local/etc/inc/plugins.inc.d/notifications.inc \
      /usr/local/etc/rc.d/notifications /etc/rc.conf.d/notifications /var/run/notifications.pid
clear_ui_caches() {
    rm -f /tmp/opnsense_menu_cache.xml /tmp/opnsense_acl_cache.json \
          /var/lib/php/tmp/opnsense_menu_cache.xml /var/lib/php/tmp/opnsense_acl_cache.json
}
service configd restart >/dev/null
clear_ui_caches
/usr/local/sbin/configctl webgui restart >/dev/null 2>&1 || true
sleep 2
clear_ui_caches
echo "os-notifications removed. Log in to the web UI again to see the menu without it."
