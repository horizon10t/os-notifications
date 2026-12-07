# os-notifications

Security and system event notifications for OPNsense, configured entirely from the web interface.

os-notifications monitors the firewall's logs and system state and sends an alert when
something of interest occurs: a login, a failed authentication attempt, a configuration change,
a gateway failure, or available firmware updates. Alerts can be delivered by email, Telegram,
ntfy or webhook.

## Features

**Monitored events**

- Web GUI logins, failed logins and, optionally, logouts
- SSH logins and failed SSH authentication, including attempts with non-existent user names
- Console logins
- Privilege changes through `su` and `sudo`
- SSH service left enabled (see [SSH reminder](#ssh-reminder))
- Configuration changes, including the user responsible and the change description
- Gateway status: down, packet loss, high latency and recovery
- System startup
- Available firmware updates (see [Firmware updates](#firmware-updates))
- Custom log patterns (see [Log rules](#log-rules))

**Delivery channels**

- Email (any SMTP server, with STARTTLS or SSL/TLS)
- Telegram
- ntfy
- Webhook: generic JSON, Slack, Mattermost, Discord, Gotify or Microsoft Teams

**Reliability**

- Notifications that fail due to temporary errors are queued and retried, and the queue persists
  across reboots (see [Delivery during outages](#delivery-during-outages))
- Per-channel minimum severity, trusted networks, failure thresholds and repeat suppression to
  control alert volume

The plugin has no external dependencies. The backend is written in Python and uses only the
standard library included with OPNsense.

## Installation

### From the package repository (recommended)

Open a root shell on the firewall (console option 8 or SSH) and add the repository:

```sh
fetch -o - https://horizon10t.github.io/os-notifications/setup.sh | sh
```

Then go to **System > Firmware > Plugins**, click **Check for updates**, and install
**os-notifications**. Subsequent updates are delivered through the standard firmware page,
like any other plugin.

### Manual installation

To install directly from GitHub without adding a repository:

```sh
fetch -o - https://raw.githubusercontent.com/horizon10t/os-notifications/main/install.sh | sh
```

This method restarts the web interface once, and you will need to log in again.

## Configuration

All settings are located under **Services > Notifications**.

1. **Channels:** configure one or more delivery channels. Use **Save and send test** to confirm
   that each channel works before continuing.
2. **Events:** select the events to report. Adding your management network to
   **Trusted networks** is recommended so that your own logins do not generate alerts.
3. **General:** select **Enable** and click **Apply**.

The status panel on the General tab shows whether the service is running and lists each
monitored log file along with whether it is readable.

### Channel notes

**Email.** Gmail and Microsoft 365 require an app password rather than the account password.
Use port 587 with STARTTLS or port 465 with SSL/TLS. A mismatched port and encryption setting
is the most common cause of a test that stalls and then fails. For internal relays with
self-signed certificates, disable **Verify certificate** under the advanced settings.

**Telegram.** Create a bot through @BotFather to obtain a token. Send the bot a message, then open
`https://api.telegram.org/bot<token>/getUpdates` to find your chat ID. Group chat IDs begin with
a minus sign.

**ntfy.** Choose a topic and subscribe to it in the ntfy app. Topics on the public ntfy.sh server
are readable by anyone who knows the name, so use a long random topic name. Gateway-down
alerts are sent at maximum priority, which can bypass do-not-disturb depending on your ntfy
client settings.

**Webhook.** Enter the URL and select the payload format. For Gotify, include the application
token in the URL (`https://gotify.example.com/message?token=...`). The generic JSON payload has
the following structure:

```json
{
  "event": "ssh_fail",
  "severity": "warning",
  "title": "Failed SSH login for root from 203.0.113.50 (5 attempts)",
  "message": "SSH authentication failed for user \"root\" from 203.0.113.50.",
  "host": "fw.example.lan",
  "time": "2026-12-07T21:14:03+1300",
  "fields": { "user": "root", "source": "203.0.113.50", "attempts": "5" }
}
```

Each channel has a **minimum severity** setting. You can, for example, deliver all events by email
and send only critical events, such as gateway failures, to a mobile device.

## Reducing alert volume

Internet-facing services can generate a large number of failed login attempts. The following
settings control how these are reported:

| Setting | Behaviour |
|---|---|
| **Trusted networks** | Successful logins from these addresses or networks are not reported. Failed logins are always reported, regardless of source. |
| **Failed attempts before alert** | An alert is sent only after this many failures from the same source within the failure window (300 seconds by default). The alert includes the attempt count. |
| **Repeat suppression** | Identical events (same type, user and source) are sent at most once per period (60 seconds by default). Set to 0 to report every event. |

A high volume of failed SSH attempts usually indicates that SSH is exposed to the internet.
Restricting access with firewall rules or a VPN is the most effective remedy.

## SSH reminder

When **Remind me while SSH is enabled** is selected on the Events tab, the plugin sends a
recurring reminder for as long as the SSH server remains enabled. This helps ensure that SSH
access enabled for temporary maintenance is not left on unintentionally.

- The interval defaults to 60 minutes and can be set from 5 minutes to one week.
- The first reminder is sent one interval after SSH is enabled.
- Each reminder states how long SSH has been enabled, the listening port, and whether root
  login and password authentication are permitted.
- A final notification is sent when SSH is disabled.

SSH is considered enabled if it is turned on under **System > Settings > Administration** or if
an `sshd` process is running, so a manually started SSH server is also detected. Reminders are
sent with warning severity.

## Firmware updates

The plugin runs the same check as **System > Firmware > Check for updates** once a day, and
15 minutes after the system starts. When updates are available, a single notification lists the
packages, the download size and whether a reboot is required.

Each set of updates is reported once. A new notification is sent only when the available
updates change. The General tab shows the time and result of the most recent check.

## Delivery during outages

A gateway-down alert often cannot be delivered at the moment it occurs, because the connection
it would use is unavailable. To address this, notifications that fail for temporary reasons
(no connectivity, timeouts, or a temporarily unavailable mail server) are queued and retried
after 1, 2, 5, 10 and 15 minutes, and every 30 minutes thereafter. When a gateway recovers, all
queued notifications are retried immediately.

Delayed notifications state how late they were delivered, and the History tab records both the
pending and the final delivery state. The queue is stored on disk and survives a reboot.

The retry period is set by **Keep retrying for** on the General tab (24 hours by default; 0
disables retries). Configuration errors, such as incorrect credentials or an invalid Telegram
token, are not retried.

## Log rules

The **Log rules** tab allows any log file to be matched against a regular expression. Each rule
specifies a log file, a Python regular expression and a severity. Examples:

| Purpose | Log file | Pattern |
|---|---|---|
| Interface link loss | `/var/log/system/latest.log` | `link state changed to DOWN` |
| IP address moved to a different MAC (possible conflict) | `/var/log/system/latest.log` | `arp: .* moved from` |

Rule changes take effect within a few seconds of saving and do not require **Apply**. Use
specific patterns on high-volume logs such as the firewall log (`/var/log/filter/latest.log`),
as broad patterns can produce a large number of notifications. Repeat suppression also applies
to log rules.

Invalid patterns are reported on the General tab, identifying the affected rule.

## Troubleshooting

**Check the History tab first.** It records every notification attempt and the response from
each channel, including authentication and token errors.

**No notifications are sent.** Confirm that the status panel shows the service as running and
that all monitored log files are readable. Service messages are also written to
`/var/log/system/latest.log` under the `notifications` identifier.

**Web GUI events are reported but SSH events are not.** Determine where SSH messages are logged:

```sh
grep -h sshd /var/log/audit/latest.log /var/log/system/latest.log | tail
```

If they are written to a different file, add it under **Extra log files** in the General tab's
advanced settings.

**A configuration change notification is sent on every save.** This is expected, because saving
any setting writes to config.xml. The event can be disabled on the Events tab.

If the issue persists, open an issue on GitHub and include the relevant History tab entries.

## Architecture

The plugin runs a background service, `notifications`, which:

- follows the audit and system logs, processing only new entries and continuing across log
  rotation;
- polls gateway status every 30 seconds;
- detects changes to config.xml, which is also how new settings are applied without a restart.

Notifications are delivered on a separate thread so that slow channels do not delay log
processing. Queued retries are stored in `/var/db/notifications/pending.json`.

The service integrates with the standard OPNsense service framework. It appears under
**System > Diagnostics > Services** and can be started or stopped from the plugin page.

## Uninstallation

Remove the plugin from **System > Firmware > Plugins**. If it was installed manually with
`install.sh`:

```sh
fetch -o - https://raw.githubusercontent.com/horizon10t/os-notifications/main/install.sh | sh -s -- uninstall
```

Settings are retained in config.xml in either case and are restored if the plugin is reinstalled.
To also remove the package repository:

```sh
rm /usr/local/etc/pkg/repos/notifications.conf
rm -r /usr/local/etc/pkg/fingerprints/notifications
```

## Development

```sh
sh ci/check.sh                 # syntax checks and test suite
python3 tests/test_backend.py  # test suite only (Windows, macOS or Linux)
```

The plugin source is located in `sysutils/notifications`. The backend is in
`src/opnsense/scripts/notifications`:

| File | Purpose |
|---|---|
| `events.py` | Log parsing and event detection |
| `channels.py` | Notification delivery |
| `retry.py` | Persistent retry queue |
| `notifyd.py` | Service entry point |

### Releasing

1. Update the version in both `sysutils/notifications/Makefile` (`PLUGIN_VERSION`) and the
   `VERSION` file.
2. Push a matching tag, for example `v0.2.0`.

GitHub Actions builds the package in a FreeBSD VM and publishes it to the package repository.
Pushes without a tag run the checks only.

## License

BSD 2-Clause, consistent with OPNsense. See [LICENSE](LICENSE).

This project is independent and is not affiliated with or endorsed by Deciso B.V. or the
OPNsense project.
