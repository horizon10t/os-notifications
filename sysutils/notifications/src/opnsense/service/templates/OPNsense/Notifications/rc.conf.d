{% if helpers.exists('OPNsense.notifications.general.enabled') and OPNsense.notifications.general.enabled == '1' %}
notifications_enable="YES"
{% else %}
notifications_enable="NO"
{% endif %}
