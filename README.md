# os-notifications

An OPNsense plugin that sends you a message when something happens on your firewall.

I wanted to know when someone logged in to my firewall, or tried to. For a while I had a
script that watched the logs and emailed me. It worked, but every change meant SSHing in and
editing it by hand. So I turned it into a proper plugin you can set up from the web UI.

It can tell you about:

- Web GUI logins, failed logins and (if you want) logouts
- SSH logins and failed SSH logins, including people trying user names that don't exist
- Logins on the console
- Someone using `su` or `sudo`
- Configuration changes, with who made them and what changed
- A gateway going down, losing packets, getting slow, or coming back
- The firewall rebooting
- Anything else that shows up in a log file, using your own patterns (see [Log rules](#log-rules))

And it can send to:

- Email (any SMTP server)
- Telegram
- ntfy
- A webhook: plain JSON, Slack, Mattermost, Discord, Gotify or Microsoft Teams

It doesn't need any extra packages. It's a small Python script plus the usual OPNsense
pages, and it uses the Python that comes with OPNsense.

## Installing

SSH into the firewall as root (option 8 gets you a shell) and run:

```sh
fetch -o - https://horizon10t.github.io/os-notifications/setup.sh | sh
```

That adds my package repository. Now go to **System > Firmware > Plugins**, hit
**Check for updates**, and install **os-notifications**. Updates come through the normal
firmware page after that, same as any other plugin.

If you'd rather not add a repository, you can copy the files straight from GitHub instead:

```sh
fetch -o - https://raw.githubusercontent.com/horizon10t/os-notifications/main/install.sh | sh
```

That way the web UI restarts once, so you'll have to log back in.

## Setting it up

Everything is under **Services > Notifications**.

1. Open the **Channels** tab and fill in whichever ones you want. Each one has a
   **Save and send test** button. Use it, and don't move on until the test arrives.
2. Open the **Events** tab and untick anything you don't care about. You'll probably want to
   put your LAN in **Trusted networks**, otherwise you get a message every time you log in
   yourself.
3. Go back to **General**, tick **Enable** and click **Apply**.

The status box on the General tab should now say it's running. It also lists the log files
it's watching, with a green tick next to each one it can read.

### Some notes on the channels

**Email.** Gmail and Microsoft 365 won't take your normal password, so make an app password and
use that. Port 587 goes with STARTTLS and port 465 goes with SSL/TLS. Mixing them up is the
usual reason a test hangs and then fails. If you're sending through a relay on your own
network that has a self-signed certificate, untick **Verify certificate** (it's under
advanced settings).

**Telegram.** Message @BotFather to create a bot and you'll get a token. Send your new bot any
message, then open `https://api.telegram.org/bot<your token>/getUpdates` in a browser. Your
chat ID is in there. Group IDs start with a minus sign.

**ntfy.** Pick a topic and subscribe to it in the ntfy app. On the public ntfy.sh server anyone
who guesses the topic name can read your messages, so make it something random. Gateway-down
alerts are sent at the highest priority, so they'll get through even if your phone is on
do-not-disturb (depending on your ntfy settings).

**Webhook.** Paste the URL and pick the format. For Gotify, put the app token in the URL
(`https://gotify.example.com/message?token=...`). The generic JSON format looks like this:

```json
{
  "event": "ssh_fail",
  "severity": "warning",
  "title": "Failed SSH login for root from 203.0.113.50 (5 attempts)",
  "message": "SSH authentication failed for user \"root\" from 203.0.113.50.",
  "host": "fw.home.lan",
  "time": "2026-12-07T21:14:03+1300",
  "fields": { "user": "root", "source": "203.0.113.50", "attempts": "5" }
}
```

You can also set a minimum level for each channel. I get everything by email but only
critical stuff (gateways going down) on my phone.

## Cutting down the noise

An internet-facing SSH port gets hit all day, so there are a few ways to calm things down:

- **Trusted networks**: successful logins from these addresses are ignored. Failed ones are
  always reported, even from a trusted address.
- **Failed attempts before alert**: set this to 5 and you only hear about it after 5 failures
  from the same address within the time window (5 minutes by default). The alert tells you how
  many attempts there were.
- **Repeat suppression**: the same thing from the same user and address is only sent once per
  period (60 seconds by default). Set it to 0 if you want every single one.

Honestly though, if you're getting a lot of failed SSH alerts, the real fix is to not have SSH
open to the internet.

## Log rules

The **Log rules** tab lets you match any log file against a regular expression. Each rule has
a log file, a pattern (Python regex) and a severity. A couple of examples:

| What | Log file | Pattern |
|---|---|---|
| A network port lost link | `/var/log/system/latest.log` | `link state changed to DOWN` |
| An IP moved to a different MAC (possible conflict) | `/var/log/system/latest.log` | `arp: .* moved from` |

Rules take effect a few seconds after you save them, so you don't need to click Apply.
Be careful with busy logs like the firewall log (`/var/log/filter/latest.log`). A loose pattern
there can send you hundreds of messages. Repeat suppression applies to rules too, which helps.

If a pattern isn't valid, the General tab tells you which rule it is.

## When something doesn't work

**Start with the History tab.** It lists every notification the plugin tried to send and what
each channel said back. Errors like a wrong password or a bad token show up there.

**Nothing at all happens.** Check that the status box says it's running and that the log files
have green ticks. You can also look at `/var/log/system/latest.log` for lines from
`notifications`.

**Web GUI logins work but SSH ones don't.** Run this on the firewall and see where your SSH
messages actually end up:

```sh
grep -h sshd /var/log/audit/latest.log /var/log/system/latest.log | tail
```

If they're in some other file, add it under **Extra log files** on the General tab (advanced
settings).

**You get a "Configuration changed" message every time you save something.** That's on
purpose, since saving changes config.xml. Turn it off on the Events tab if it bugs you.

If you're still stuck, open an issue and include what the History tab shows.

## How it works

There's a background service called `notifications`. It follows the audit and system logs,
reads only the new lines, and keeps going when the logs rotate at midnight. Every 30 seconds it
checks the gateway status, and it notices when config.xml changes. That's also how it picks up
new settings, so there's nothing to restart. It runs like any other OPNsense service, so it
shows up under **System > Diagnostics > Services** and you can stop or start it from the top
of the plugin page.

Sending happens on a separate thread, so a slow mail server doesn't make it miss log lines.

## Removing it

Uninstall it from **System > Firmware > Plugins**. If you used `install.sh`:

```sh
fetch -o - https://raw.githubusercontent.com/horizon10t/os-notifications/main/install.sh | sh -s -- uninstall
```

Your settings stay in config.xml either way, so if you reinstall later it picks up where you
left off. To drop my package repository as well:

```sh
rm /usr/local/etc/pkg/repos/notifications.conf
rm -r /usr/local/etc/pkg/fingerprints/notifications
```

## Working on it

```sh
sh ci/check.sh                 # syntax checks plus the tests
python3 tests/test_backend.py  # just the tests, runs on Windows/macOS/Linux
```

The plugin itself is in `sysutils/notifications`. Most of the logic is in the Python under
`src/opnsense/scripts/notifications`: `events.py` reads the logs, `channels.py` sends the
messages, and `notifyd.py` is the service that ties them together.

To release, bump the version in both `sysutils/notifications/Makefile` and the `VERSION` file,
then push a tag that matches (`v0.1.1` and so on). GitHub Actions builds the package in a
FreeBSD VM and publishes it. Pushing without a tag just runs the checks.

## License

BSD 2-Clause, same as OPNsense. See [LICENSE](LICENSE).

This is a personal project and isn't affiliated with Deciso or OPNsense.
