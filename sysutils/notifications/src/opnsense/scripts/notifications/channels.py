"""Delivery channels: email, Telegram, ntfy and webhooks.

Copyright (C) 2026 os-notifications contributors. BSD 2-Clause license, see LICENSE.
"""

import html
import json
import re
import smtplib
import ssl
import time
import urllib.error
import urllib.request
from email.message import EmailMessage
from email.utils import formatdate, make_msgid

from common import hostname, severity_rank

TIMEOUT = 15
USER_AGENT = 'os-notifications'

SEVERITY_COLOUR = {'info': '#2f6db5', 'warning': '#d68a00', 'critical': '#c9302c'}
SEVERITY_LABEL = {'info': 'Info', 'warning': 'Warning', 'critical': 'Critical'}
FIELD_LABELS = {
    'user': 'User', 'source': 'Source address', 'method': 'Method', 'reason': 'Reason', 'terminal': 'Terminal',
    'target': 'Target user', 'command': 'Command', 'attempts': 'Attempts', 'change': 'Change',
    'gateway': 'Gateway', 'status': 'Status', 'previous': 'Previous status', 'monitor': 'Monitor IP',
    'delay': 'Latency', 'loss': 'Packet loss', 'stddev': 'Jitter', 'booted': 'Booted at', 'version': 'Version',
    'rule': 'Rule', 'log': 'Log file', 'program': 'Program',
    'enabled_for': 'Enabled for', 'enabled_since': 'Enabled since', 'port': 'Port', 'root_login': 'Root login',
    'password_login': 'Password login', 'listen': 'Listening on', 'running': 'Running', 'reminder': 'Reminder #',
    'updates': 'Updates', 'download': 'Download size', 'reboot': 'Reboot needed', 'major': 'Major upgrade',
    'packages': 'Packages', 'delivery': 'Delivery',
}
CA_FILES = ('/usr/local/etc/ssl/cert.pem', '/etc/ssl/cert.pem')


class ChannelError(Exception):
    """retry=True marks a temporary problem (no connection, timeout, server busy) worth trying again."""

    def __init__(self, message, retry=False):
        super().__init__(message)
        self.retry = retry


def _tls_context(verify=True):
    ctx = ssl.create_default_context()
    if not ctx.cert_store_stats().get('x509_ca'):
        for path in CA_FILES:
            try:
                ctx.load_verify_locations(path)
                break
            except OSError:
                continue
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _when(event):
    return time.strftime('%Y-%m-%d %H:%M:%S %Z', time.localtime(event['time']))


def _field_rows(event):
    return [(FIELD_LABELS.get(k, k.replace('_', ' ').capitalize()), str(v))
            for k, v in event.get('fields', {}).items() if v not in (None, '')]


# --------------------------------------------------------------------------
# rendering
# --------------------------------------------------------------------------

def render_text(event, host):
    lines = [event['title']]
    if event.get('message'):
        lines += ['', event['message']]
    rows = _field_rows(event)
    if rows:
        lines.append('')
        lines += ['%s: %s' % row for row in rows]
    lines += ['', 'Firewall: %s' % host, 'Time: %s' % _when(event), 'Severity: %s' % SEVERITY_LABEL[event['severity']]]
    return '\n'.join(lines)


def render_html(event, host):
    e = html.escape
    colour = SEVERITY_COLOUR[event['severity']]
    rows = ''.join(
        '<tr><td style="padding:6px 12px 6px 0;color:#666;white-space:nowrap;vertical-align:top">%s</td>'
        '<td style="padding:6px 0;color:#222;word-break:break-word">%s</td></tr>' % (e(k), e(v).replace('\n', '<br>'))
        for k, v in _field_rows(event) + [('Firewall', host), ('Time', _when(event))])
    message = ('<p style="margin:0 0 16px;font-size:15px;line-height:1.5;color:#333">%s</p>' % e(event['message'])
               if event.get('message') else '')
    return """<!DOCTYPE html>
<html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"></head>
<body style="margin:0;padding:0;background:#f2f3f5;font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif">
<table role="presentation" width="100%%" cellpadding="0" cellspacing="0" style="background:#f2f3f5;padding:24px 12px">
<tr><td align="center">
<table role="presentation" width="100%%" cellpadding="0" cellspacing="0"
       style="max-width:600px;background:#ffffff;border-radius:8px;overflow:hidden;border:1px solid #e1e3e6">
<tr><td style="background:%(colour)s;padding:14px 20px;color:#fff;font-size:13px;letter-spacing:.04em;text-transform:uppercase">
%(label)s &middot; %(host)s</td></tr>
<tr><td style="padding:22px 20px 8px">
<h1 style="margin:0 0 12px;font-size:20px;line-height:1.3;color:#111">%(title)s</h1>
%(message)s
<table role="presentation" cellpadding="0" cellspacing="0" style="font-size:14px;border-top:1px solid #eee;width:100%%">
%(rows)s
</table>
</td></tr>
<tr><td style="padding:14px 20px 18px;font-size:12px;color:#999">Sent by os-notifications on %(host)s.</td></tr>
</table>
</td></tr></table>
</body></html>""" % {'colour': colour, 'label': SEVERITY_LABEL[event['severity']], 'host': e(host),
                     'title': e(event['title']), 'message': message, 'rows': rows}


# --------------------------------------------------------------------------
# channels
# --------------------------------------------------------------------------

def split_addresses(text):
    return [a for a in re.split(r'[,;\s]+', text or '') if a]


def build_email(c, event, host):
    recipients = split_addresses(c.get('recipients'))
    if not recipients:
        raise ChannelError('no recipient address set')
    sender = c.get('sender') or (c.get('username') if '@' in c.get('username', '') else '') or 'opnsense@%s' % host
    msg = EmailMessage()
    msg['Subject'] = ('%s %s' % (c.get('subject_prefix', ''), event['title'])).strip()
    msg['From'] = sender
    msg['To'] = ', '.join(recipients)
    msg['Date'] = formatdate(localtime=True)
    msg['Message-ID'] = make_msgid(domain=sender.split('@')[-1] or None)
    msg['X-Mailer'] = USER_AGENT
    msg.set_content(render_text(event, host))
    msg.add_alternative(render_html(event, host), subtype='html')
    return msg, sender, recipients


def send_email(c, event, host):
    server = c.get('server')
    if not server:
        raise ChannelError('no SMTP server set')
    msg, sender, recipients = build_email(c, event, host)
    security = c.get('security', 'starttls')
    try:
        port = int(c.get('port') or 0)
    except ValueError:
        port = 0
    port = port or {'ssl': 465, 'starttls': 587}.get(security, 25)
    ctx = _tls_context(c.get('verify_tls', '1') == '1')
    try:
        if security == 'ssl':
            smtp = smtplib.SMTP_SSL(server, port, timeout=TIMEOUT, context=ctx)
        else:
            smtp = smtplib.SMTP(server, port, timeout=TIMEOUT)
        try:
            smtp.ehlo()
            if security == 'starttls':
                smtp.starttls(context=ctx)
                smtp.ehlo()
            if c.get('username'):
                smtp.login(c['username'], c.get('password', ''))
            smtp.send_message(msg, from_addr=sender, to_addrs=recipients)
        finally:
            try:
                smtp.quit()
            except (smtplib.SMTPException, OSError):
                pass
    # order matters: the smtplib and ssl errors are all subclasses of OSError
    except smtplib.SMTPAuthenticationError as exc:
        raise ChannelError('login refused by the server (%s): check the username and (app) password'
                           % exc.smtp_code)
    except (smtplib.SMTPConnectError, smtplib.SMTPServerDisconnected) as exc:
        raise ChannelError('SMTP connection to %s:%d failed: %s' % (server, port, exc), retry=True)
    except smtplib.SMTPResponseException as exc:
        # 4xx replies are temporary by definition (server busy, greylisting); 5xx are permanent
        raise ChannelError('SMTP error: %s' % exc, retry=400 <= exc.smtp_code < 500)
    except smtplib.SMTPException as exc:
        raise ChannelError('SMTP error: %s' % exc)
    except ssl.SSLError as exc:
        raise ChannelError('TLS error: %s (try another encryption setting or port)' % exc.reason)
    except OSError as exc:
        raise ChannelError('cannot reach %s:%d: %s' % (server, port, exc.strerror or exc), retry=True)


def http_post(url, payload, headers=None, verify=True):
    data = json.dumps(payload).encode('utf-8')
    hdrs = {'Content-Type': 'application/json', 'User-Agent': USER_AGENT}
    hdrs.update(headers or {})
    req = urllib.request.Request(url, data=data, headers=hdrs, method='POST')
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT, context=_tls_context(verify)) as resp:
            return resp.status, resp.read(4000)
    except urllib.error.HTTPError as exc:
        body = exc.read(300).decode('utf-8', 'replace').strip()
        # server trouble or rate limiting is worth retrying; other 4xx (bad token, bad request) is not
        raise ChannelError('HTTP %d %s' % (exc.code, body or exc.reason), retry=exc.code >= 500 or exc.code == 429)
    except urllib.error.URLError as exc:
        reason = exc.reason
        retry = not isinstance(reason, ssl.SSLCertVerificationError)
        raise ChannelError('cannot reach %s: %s' % (url.split('?')[0], reason), retry=retry)
    except OSError as exc:
        raise ChannelError(str(exc), retry=True)


def send_telegram(c, event, host):
    if not c.get('bot_token') or not c.get('chat_id'):
        raise ChannelError('bot token and chat ID are required')
    e = html.escape
    icon = {'info': 'ℹ️', 'warning': '⚠️', 'critical': '\U0001f6a8'}[event['severity']]
    parts = ['%s <b>%s</b>' % (icon, e(event['title']))]
    if event.get('message'):
        parts.append(e(event['message']))
    rows = _field_rows(event)
    if rows:
        parts.append('\n'.join('<b>%s:</b> %s' % (e(k), e(v)) for k, v in rows))
    parts.append('<i>%s · %s</i>' % (e(host), e(_when(event))))
    text = '\n\n'.join(parts)[:4000]
    url = 'https://api.telegram.org/bot%s/sendMessage' % c['bot_token']
    try:
        http_post(url, {'chat_id': c['chat_id'], 'text': text, 'parse_mode': 'HTML',
                        'disable_web_page_preview': True})
    except ChannelError as exc:
        # never leak the bot token into the history or logs
        raise ChannelError(str(exc).replace(c['bot_token'], '***'), retry=exc.retry)


NTFY_PRIORITY = {'info': 3, 'warning': 4, 'critical': 5}
NTFY_TAGS = {'info': ['information_source'], 'warning': ['warning'], 'critical': ['rotating_light']}


def send_ntfy(c, event, host):
    if not c.get('topic'):
        raise ChannelError('no topic set')
    body = render_text(dict(event, title=''), host).strip()
    payload = {'topic': c['topic'], 'title': '%s: %s' % (host, event['title']), 'message': body[:4000],
               'priority': NTFY_PRIORITY[event['severity']], 'tags': NTFY_TAGS[event['severity']]}
    headers = {'Authorization': 'Bearer %s' % c['token']} if c.get('token') else {}
    http_post((c.get('server') or 'https://ntfy.sh').rstrip('/'), payload, headers)


GOTIFY_PRIORITY = {'info': 2, 'warning': 5, 'critical': 8}


def webhook_payload(fmt, event, host):
    text = render_text(event, host)
    if fmt == 'slack':
        return {'text': '*%s*\n%s' % (event['title'], text.split('\n', 1)[1].strip() if '\n' in text else '')}
    if fmt == 'discord':
        return {'content': ('**%s**\n%s' % (event['title'], text.split('\n', 1)[1].strip()))[:1990]}
    if fmt == 'gotify':
        return {'title': '%s: %s' % (host, event['title']), 'message': text,
                'priority': GOTIFY_PRIORITY[event['severity']]}
    if fmt == 'teams':
        facts = [{'title': k, 'value': v} for k, v in _field_rows(event) + [('Firewall', host), ('Time', _when(event))]]
        card = {'type': 'AdaptiveCard', 'version': '1.4', '$schema': 'http://adaptivecards.io/schemas/adaptive-card.json',
                'body': [{'type': 'TextBlock', 'size': 'Medium', 'weight': 'Bolder', 'wrap': True,
                          'text': event['title']},
                         {'type': 'TextBlock', 'wrap': True, 'text': event.get('message', '')},
                         {'type': 'FactSet', 'facts': facts}]}
        return {'type': 'message', 'attachments': [
            {'contentType': 'application/vnd.microsoft.card.adaptive', 'content': card}]}
    return {'event': event['kind'], 'severity': event['severity'], 'title': event['title'],
            'message': event.get('message', ''), 'host': host,
            'time': time.strftime('%Y-%m-%dT%H:%M:%S%z', time.localtime(event['time'])),
            'fields': event.get('fields', {})}


def send_webhook(c, event, host):
    if not c.get('url'):
        raise ChannelError('no URL set')
    http_post(c['url'], webhook_payload(c.get('format', 'json'), event, host))


CHANNELS = (('email', send_email), ('telegram', send_telegram), ('ntfy', send_ntfy), ('webhook', send_webhook))


def deliver(cfg, event, names=None, force=False):
    """Send `event` through every enabled channel that wants its severity.

    names: only these channels (retries); force: ignore the enabled flag and severity filter (test sends).
    Returns ({channel: "ok" | "error: ..."}, [channels that failed with a temporary error]).
    """
    host = hostname(cfg)
    results, retryable = {}, []
    for name, send in CHANNELS:
        c = cfg[name]
        if names is not None and name not in names:
            continue
        if not force:
            if c.get('enabled') != '1':
                continue
            if severity_rank(event['severity']) < severity_rank(c.get('min_severity', 'info')):
                continue
        try:
            send(c, event, host)
            results[name] = 'ok'
        except ChannelError as exc:
            results[name] = 'error: %s' % exc
            if exc.retry:
                retryable.append(name)
        except Exception as exc:  # noqa: BLE001 - one broken channel must not stop the others
            results[name] = 'error: %s: %s' % (type(exc).__name__, exc)
    return results, retryable


def dispatch(cfg, event, only=None, force=False):
    """Like deliver() but just the results; only: restrict to one channel."""
    return deliver(cfg, event, [only] if only else None, force)[0]
