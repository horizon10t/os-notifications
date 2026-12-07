"""Unit tests for the os-notifications backend (run: python3 tests/test_backend.py).

They need only the Python standard library and run on any OS; nothing is sent anywhere.
"""

import json
import os
import sys
import tempfile
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.join(HERE, '..', 'sysutils', 'notifications', 'src', 'opnsense', 'scripts', 'notifications')
sys.path.insert(0, SCRIPTS)

TMP = tempfile.mkdtemp(prefix='nf-test-')
os.environ['NOTIFY_DATA_DIR'] = TMP

import channels  # noqa: E402
import common  # noqa: E402
import events  # noqa: E402
import notifyctl  # noqa: E402
import notifyd  # noqa: E402
import retry  # noqa: E402


def cfg(**sections):
    c = {s: dict(f) for s, f in common.SECTIONS.items()}
    c['rules'] = sections.pop('rules', [])
    for name, values in sections.items():
        c[name].update(values)
    return c


class Clock:
    def __init__(self, t=1_000_000.0):
        self.t = t

    def __call__(self):
        return self.t


def line5424(prog, msg):
    return '<38>1 2026-12-07T21:00:00+13:00 fw.local %s 1234 - [meta sequenceId="7"] %s' % (prog, msg)


class SyslogSplit(unittest.TestCase):
    def test_rfc5424(self):
        self.assertEqual(events.split_syslog(line5424('sshd', 'Accepted publickey for root from 10.0.0.2 port 5 ssh2')),
                         ('sshd', 'Accepted publickey for root from 10.0.0.2 port 5 ssh2'))

    def test_rfc5424_without_structured_data(self):
        self.assertEqual(events.split_syslog('<13>1 2026-12-07T21:00:00Z fw audit 99 - - /index.php: hi'),
                         ('audit', '/index.php: hi'))

    def test_bsd(self):
        self.assertEqual(events.split_syslog('Dec  7 21:00:00 fw sshd[123]: Invalid user bob from 1.2.3.4 port 22'),
                         ('sshd', 'Invalid user bob from 1.2.3.4 port 22'))

    def test_unknown(self):
        self.assertEqual(events.split_syslog('garbage'), ('', 'garbage'))


class Parsers(unittest.TestCase):
    def p(self, prog, msg):
        return events.parse_message(prog, msg)

    def test_ssh(self):
        self.assertEqual(self.p('sshd', 'Accepted publickey for root from 10.0.0.2 port 51515 ssh2: ED25519 SHA256:x'),
                         ('ssh_login', {'user': 'root', 'source': '10.0.0.2', 'method': 'publickey'}))
        self.assertEqual(self.p('sshd', 'Failed password for admin from 1.2.3.4 port 22 ssh2')[0], 'ssh_fail')
        self.assertIsNone(self.p('sshd', 'Failed password for invalid user bob from 1.2.3.4 port 22 ssh2'))
        kind, f = self.p('sshd', 'Invalid user bob from 1.2.3.4 port 22')
        self.assertEqual((kind, f['user'], f['reason']), ('ssh_fail', 'bob', 'invalid user'))
        self.assertIsNone(self.p('sshd', 'Connection closed by 1.2.3.4 port 22 [preauth]'))

    def test_webgui(self):
        kind, f = self.p('audit', "/index.php: Successful login for user 'root' from: 192.168.1.5 "
                                  "(authenticated via: Local Database)")
        self.assertEqual((kind, f), ('webgui_login', {'user': 'root', 'source': '192.168.1.5',
                                                      'method': 'Local Database'}))
        self.assertEqual(self.p('audit', "/index.php: Successful login for user 'bob' from: 10.1.1.1"),
                         ('webgui_login', {'user': 'bob', 'source': '10.1.1.1'}))
        self.assertEqual(self.p('audit', "/index.php: Web GUI authentication error for user 'x' from: 9.9.9.9"),
                         ('webgui_fail', {'user': 'x', 'source': '9.9.9.9'}))
        self.assertEqual(self.p('audit', "/index.php: User logged out for user 'root' from: 192.168.1.5")[0],
                         'webgui_logout')

    def test_console_su_sudo(self):
        self.assertEqual(self.p('login', 'ROOT LOGIN (root) ON ttyv0')[0], 'console_login')
        self.assertEqual(self.p('login', 'login on ttyu0 as dean')[1]['user'], 'dean')
        self.assertEqual(self.p('login', '1 LOGIN FAILURE ON ttyv0, root')[0], 'console_fail')
        self.assertEqual(self.p('su', 'dean to root on /dev/pts/0')[0], 'su')
        self.assertEqual(self.p('su', 'BAD SU dean to root on /dev/pts/0')[0], 'su_fail')
        kind, f = self.p('sudo', '    dean : TTY=pts/0 ; PWD=/home/dean ; USER=root ; COMMAND=/bin/ls')
        self.assertEqual((kind, f['command']), ('sudo', '/bin/ls'))
        kind, f = self.p('sudo', 'dean : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/sh')
        self.assertEqual((kind, f['attempts']), ('sudo_fail', '3'))


class Processing(unittest.TestCase):
    def test_trusted_networks_silence_success_only(self):
        clock = Clock()
        p = events.Processor(cfg(events={'trusted_networks': '192.168.1.0/24,10.0.0.5'}), clock)
        ok = line5424('audit', "/index.php: Successful login for user 'root' from: 192.168.1.9")
        self.assertEqual(p.handle_line(ok, '/var/log/audit/latest.log'), [])
        bad = line5424('audit', "/index.php: Web GUI authentication error for user 'root' from: 192.168.1.9")
        self.assertEqual(len(p.handle_line(bad, '/var/log/audit/latest.log')), 1)
        other = line5424('audit', "/index.php: Successful login for user 'root' from: 172.16.0.1")
        self.assertEqual(len(p.handle_line(other, '/var/log/audit/latest.log')), 1)

    def test_toggles(self):
        p = events.Processor(cfg(events={'ssh_login': '0'}), Clock())
        self.assertEqual(p.handle_line(line5424('sshd', 'Accepted password for root from 1.1.1.1 port 1 ssh2'),
                                       '/var/log/audit/latest.log'), [])

    def test_failure_threshold_and_count(self):
        clock = Clock()
        p = events.Processor(cfg(general={'cooldown': '60'}, events={'fail_threshold': '3', 'fail_window': '300'}),
                             clock)
        line = line5424('sshd', 'Failed password for root from 5.5.5.5 port 22 ssh2')
        out = []
        for _ in range(3):
            out += p.handle_line(line, '/var/log/audit/latest.log')
            clock.t += 1
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]['fields']['attempts'], '3')
        self.assertIn('3 attempts', out[0]['title'])
        self.assertEqual(out[0]['severity'], 'warning')
        # quiet for the cooldown, then reports the window's count again
        self.assertEqual(p.handle_line(line, '/var/log/audit/latest.log'), [])
        clock.t += 61
        again = p.handle_line(line, '/var/log/audit/latest.log')
        self.assertEqual(again[0]['fields']['attempts'], '5')

    def test_same_line_in_two_logs_counts_once(self):
        p = events.Processor(cfg(general={'cooldown': '0'}), Clock())
        line = line5424('sshd', 'Accepted publickey for root from 1.1.1.1 port 1 ssh2')
        self.assertEqual(len(p.handle_line(line, '/var/log/audit/latest.log')), 1)
        self.assertEqual(p.handle_line(line, '/var/log/system/latest.log'), [])

    def test_cooldown(self):
        clock = Clock()
        p = events.Processor(cfg(general={'cooldown': '60'}), clock)
        line = line5424('audit', "/index.php: Successful login for user 'root' from: 8.8.8.8")
        self.assertEqual(len(p.handle_line(line, 'a')), 1)
        clock.t += 30
        self.assertEqual(p.handle_line(line, 'a'), [])
        clock.t += 31
        self.assertEqual(len(p.handle_line(line, 'a')), 1)

    def test_custom_rule(self):
        rule = {'uuid': 'u1', 'enabled': '1', 'description': 'Link down', 'logfile': '/var/log/system/latest.log',
                'pattern': r'link state changed to DOWN', 'severity': 'critical'}
        bad = dict(rule, uuid='u2', description='Broken', pattern='(')
        p = events.Processor(cfg(rules=[rule, bad]), Clock())
        self.assertIn('Broken', p.rule_errors)
        line = line5424('kernel', 'igb0: link state changed to DOWN')
        self.assertEqual(p.handle_line(line, '/var/log/other.log', builtin=False), [])
        out = p.handle_line(line, '/var/log/system/latest.log')
        self.assertEqual((out[0]['kind'], out[0]['severity'], out[0]['title']), ('rule', 'critical', 'Link down'))
        self.assertEqual(p.rule_logs(), ['/var/log/system/latest.log'])

    def test_ipv4_mapped(self):
        nets = events.parse_networks('10.0.0.0/8, bogus')
        self.assertTrue(events.in_networks('::ffff:10.1.2.3', nets))
        self.assertFalse(events.in_networks('not-an-ip', nets))


class Watchers(unittest.TestCase):
    def test_gateways(self):
        data = [{'dpinger': {'WAN_GW': {'status': 'none', 'monitor': '8.8.8.8'}, 'LTE': {'status': 'none'}}}]
        w = events.GatewayWatcher(reader=lambda: events.extract_gateways(data[0]))
        self.assertEqual(w.poll(), [])
        data[0] = {'dpinger': {'WAN_GW': {'status': 'down', 'monitor': '8.8.8.8', 'loss': '100 %'},
                               'LTE': {'status': 'none'}}}
        ev = w.poll()
        self.assertEqual(len(ev), 1)
        self.assertEqual((ev[0]['title'], ev[0]['severity']), ('Gateway WAN_GW is down', 'critical'))
        data[0] = {'dpinger': {'WAN_GW': {'status': 'none'}, 'LTE': {'status': 'none'}}}
        self.assertEqual(w.poll()[0]['title'], 'Gateway WAN_GW is up')

    def test_gateway_reader_error(self):
        w = events.GatewayWatcher(reader=mock.Mock(side_effect=OSError('missing')))
        self.assertEqual(w.poll(), [])
        self.assertEqual(w.error, 'missing')

    def test_config_watcher(self):
        path = os.path.join(TMP, 'config.xml')
        with open(path, 'w') as fh:
            fh.write('<opnsense><revision><username>root@10.0.0.2</username><time>1</time>'
                     '<description>/api/firewall/filter/apply made changes</description></revision></opnsense>')
        w = events.ConfigWatcher(path)
        self.assertEqual(w.poll(), (False, None))
        st = os.stat(path)
        os.utime(path, (st.st_atime, st.st_mtime + 5))
        changed, ev = w.poll()
        self.assertTrue(changed)
        self.assertEqual(ev['title'], 'Configuration changed by root@10.0.0.2')
        self.assertIn('filter/apply', ev['message'])

    def test_ssh_settings(self):
        path = os.path.join(TMP, 'ssh.xml')
        nopid = os.path.join(TMP, 'no-sshd.pid')
        with open(path, 'w') as fh:
            fh.write('<opnsense><system><ssh><enabled>enabled</enabled><port>2222</port>'
                     '<permitrootlogin>1</permitrootlogin><interfaces>lan,opt1</interfaces></ssh></system></opnsense>')
        info = events.ssh_settings(path, nopid)
        self.assertEqual((info['port'], info['root_login'], info['password_login'], info['listen']),
                         ('2222', 'allowed', 'not allowed', 'lan,opt1'))
        with open(path, 'w') as fh:
            fh.write('<opnsense><system><ssh><port>22</port></ssh></system></opnsense>')
        self.assertIsNone(events.ssh_settings(path, nopid))
        # not enabled in config, but sshd is running (started by hand): still counts
        pid = os.path.join(TMP, 'sshd.pid')
        with open(pid, 'w') as fh:
            fh.write(str(os.getpid()))
        self.assertEqual(events.ssh_settings(path, pid)['running'], 'yes')

    def test_ssh_reminder(self):
        info = {'port': '22', 'root_login': 'allowed', 'password_login': 'allowed', 'listen': 'all interfaces'}
        r = events.SshReminder()
        t0 = 1_000_000
        self.assertEqual(r.poll(info, 3600, t0), (None, True))            # SSH seen on: start the clock
        self.assertEqual(r.poll(info, 3600, t0 + 3599), (None, False))
        ev, _ = r.poll(info, 3600, t0 + 3600)
        self.assertEqual((ev['kind'], ev['severity'], ev['title']),
                         ('ssh_reminder', 'warning', 'Reminder: SSH is still enabled (1 h)'))
        self.assertIsNone(r.poll(info, 3600, t0 + 5000)[0])
        ev, _ = r.poll(info, 3600, t0 + 7300)
        self.assertEqual((ev['fields']['reminder'], ev['fields']['enabled_for']), ('2', '2 h 1 min'))
        self.assertNotEqual(ev['key'], 'ssh_reminder:1')                   # distinct keys, cooldown cannot eat them
        ev, changed = r.poll(None, 3600, t0 + 8000)
        self.assertEqual((ev['kind'], ev['title'], changed), ('ssh_disabled', 'SSH is now disabled', True))
        self.assertEqual(r.state(), {'ssh_since': None, 'ssh_reminders': 0})
        # turned off again before the first reminder: no "disabled" message
        r.poll(info, 3600, t0 + 9000)
        self.assertEqual(r.poll(None, 3600, t0 + 9100), (None, True))

    def test_ssh_reminder_survives_restart(self):
        info = {'port': '22', 'root_login': 'x', 'password_login': 'x', 'listen': 'x'}
        r = events.SshReminder(since=1000, sent=1)
        self.assertIsNone(r.poll(info, 600, 1000 + 1199)[0])
        self.assertEqual(r.poll(info, 600, 1000 + 1200)[0]['fields']['reminder'], '2')

    def test_ssh_reminder_toggle_and_cooldown(self):
        p = events.Processor(cfg(events={'ssh_reminder': '0'}), Clock())
        ev = common.make_event('ssh_reminder', 't', key='ssh_reminder:1', now=1)
        self.assertIsNone(p.system_event(ev))
        p = events.Processor(cfg(events={'ssh_reminder': '1'}), Clock())
        self.assertIsNotNone(p.system_event(ev))
        self.assertIsNotNone(p.system_event(dict(ev, key='ssh_reminder:2', time=2)))

    def test_format_duration(self):
        self.assertEqual(events.format_duration(59), '0 min')
        self.assertEqual(events.format_duration(3 * 86400 + 4 * 3600 + 120), '3 days 4 h 2 min')
        self.assertEqual(events.format_duration(86400), '1 day')

    def test_boot_event(self):
        self.assertIsNotNone(events.boot_event(1000, None, now=1100))
        self.assertIsNone(events.boot_event(1000, 1000, now=1100))     # already announced
        self.assertIsNone(events.boot_event(1000, None, now=100000))   # monitor restarted long after boot


class Tailing(unittest.TestCase):
    def write(self, path, text, mode='a'):
        with open(path, mode) as fh:
            fh.write(text)

    def test_follow(self):
        path = os.path.join(TMP, 'follow.log')
        self.write(path, 'old line\n', 'w')
        t = events.Tail(path)
        self.assertEqual(t.read_lines(), [])           # starts at the end
        self.write(path, 'one\ntw')
        self.assertEqual(t.read_lines(), ['one'])
        self.write(path, 'o\n')
        self.assertEqual(t.read_lines(), ['two'])
        t.close()

    def test_truncate(self):
        path = os.path.join(TMP, 'trunc.log')
        self.write(path, 'a long first line\n', 'w')
        t = events.Tail(path)
        self.write(path, 'new\n', 'w')
        self.assertEqual(t.read_lines(), ['new'])
        t.close()

    @unittest.skipIf(os.name == 'nt', 'Windows cannot rename an open file')
    def test_rotate(self):
        path = os.path.join(TMP, 'rotate.log')
        self.write(path, 'x\n', 'w')
        t = events.Tail(path)
        self.write(path, 'last of old\n')
        os.replace(path, path + '.0')
        self.write(path, 'fresh\n', 'w')
        self.assertEqual(t.read_lines(), ['last of old', 'fresh'])
        t.close()

    def test_missing_file_appears(self):
        path = os.path.join(TMP, 'later.log')
        t = events.Tail(path)
        self.assertIsNotNone(t.error)
        self.write(path, 'hello\n', 'w')
        self.assertEqual(t.read_lines(), ['hello'])
        t.close()


class Config(unittest.TestCase):
    def test_load(self):
        path = os.path.join(TMP, 'cfg.xml')
        with open(path, 'w') as fh:
            fh.write('<opnsense><OPNsense><notifications><general><enabled>1</enabled><cooldown/></general>'
                     '<email><server>smtp.example.com</server><password>p&amp;ss</password></email>'
                     '<rules><rule uuid="abc"><description>x</description><pattern>y</pattern></rule></rules>'
                     '</notifications></OPNsense></opnsense>')
        c = common.load_config(path)
        self.assertEqual(c['general']['enabled'], '1')
        self.assertEqual(c['general']['cooldown'], '60')     # empty keeps the default
        self.assertEqual(c['email']['password'], 'p&ss')
        self.assertEqual(c['rules'][0]['uuid'], 'abc')
        self.assertEqual(common.load_config(os.path.join(TMP, 'nope.xml'))['general']['enabled'], '0')


class Channels(unittest.TestCase):
    def event(self, severity='warning'):
        return common.make_event('ssh_fail', 'Failed SSH login for <root>', 'msg & more', severity,
                                 {'user': '<root>', 'source': '1.2.3.4'}, now=1_700_000_000)

    def test_html_is_escaped(self):
        out = channels.render_html(self.event(), 'fw<1>')
        self.assertIn('&lt;root&gt;', out)
        self.assertNotIn('<root>', out)
        self.assertIn('fw&lt;1&gt;', out)

    def test_email_message(self):
        c = dict(common.SECTIONS['email'], recipients='a@x.com, b@y.com', username='me@x.com')
        msg, sender, rcpt = channels.build_email(c, self.event(), 'fw')
        self.assertEqual(sender, 'me@x.com')
        self.assertEqual(rcpt, ['a@x.com', 'b@y.com'])
        self.assertTrue(msg['Subject'].startswith('[OPNsense] Failed SSH login'))
        self.assertEqual([p.get_content_type() for p in msg.iter_parts()], ['text/plain', 'text/html'])

    def test_email_needs_recipient(self):
        with self.assertRaises(channels.ChannelError):
            channels.build_email(dict(common.SECTIONS['email']), self.event(), 'fw')

    def test_webhook_formats(self):
        for fmt in ('json', 'slack', 'discord', 'gotify', 'teams'):
            json.dumps(channels.webhook_payload(fmt, self.event(), 'fw'))
        self.assertEqual(channels.webhook_payload('json', self.event(), 'fw')['event'], 'ssh_fail')

    def test_dispatch_filters(self):
        sent = []
        fake = (('email', lambda c, e, h: sent.append('email')),
                ('telegram', lambda c, e, h: (_ for _ in ()).throw(channels.ChannelError('nope'))),
                ('ntfy', lambda c, e, h: sent.append('ntfy')),
                ('webhook', lambda c, e, h: sent.append('webhook')))
        c = cfg(email={'enabled': '1'}, telegram={'enabled': '1'}, ntfy={'enabled': '1', 'min_severity': 'critical'})
        with mock.patch.object(channels, 'CHANNELS', fake):
            res = channels.dispatch(c, self.event('warning'))
        self.assertEqual(res, {'email': 'ok', 'telegram': 'error: nope'})
        self.assertEqual(sent, ['email'])

    def test_telegram_hides_token(self):
        c = {'bot_token': '123:SECRET', 'chat_id': '1'}
        with mock.patch.object(channels, 'http_post',
                               side_effect=channels.ChannelError('cannot reach https://api.telegram.org/bot123:SECRET')):
            with self.assertRaises(channels.ChannelError) as ctx:
                channels.send_telegram(c, self.event(), 'fw')
        self.assertNotIn('SECRET', str(ctx.exception))


class History(unittest.TestCase):
    def test_append_read_trim_clear(self):
        common.clear_history()
        ev = common.make_event('test', 'T')
        with mock.patch.object(common, 'HISTORY_MAX', 5), mock.patch.object(common, 'HISTORY_KEEP', 3):
            for i in range(7):
                common.append_history(dict(ev, title='T%d' % i), {'email': 'ok'})
            common.trim_history()
        h = common.read_history(10)
        self.assertEqual([x['title'] for x in h], ['T6', 'T5', 'T4'])
        common.clear_history()
        self.assertEqual(common.read_history(), [])

    def test_ctl_test_without_channels(self):
        out = []
        with mock.patch('sys.stdout') as stdout, mock.patch.object(common, 'load_config', return_value=cfg()):
            stdout.write.side_effect = out.append
            notifyctl.main(['test', 'all'])
        result = json.loads(''.join(out))
        self.assertFalse(result['ok'])
        self.assertIn('no channel', result['error'])

    def test_update_history(self):
        common.clear_history()
        ev = common.make_event('gateway', 'down')
        common.append_history(ev, {'email': 'retrying: no route'})
        common.append_history(common.make_event('test', 'other'), {'email': 'ok'})
        self.assertTrue(common.update_history(ev['id'], {'email': 'ok (sent 5 min late)'}))
        self.assertFalse(common.update_history('nope', {'email': 'ok'}))
        h = {x['title']: x['results'] for x in common.read_history()}
        self.assertEqual(h, {'down': {'email': 'ok (sent 5 min late)'}, 'other': {'email': 'ok'}})


class ErrorKinds(unittest.TestCase):
    """Which delivery failures are worth retrying."""

    def http_error(self, code):
        import io
        import urllib.error
        return urllib.error.HTTPError('https://x', code, 'msg', {}, io.BytesIO(b'body'))

    def test_http(self):
        import urllib.error
        cases = [(self.http_error(503), True), (self.http_error(429), True), (self.http_error(401), False),
                 (urllib.error.URLError(OSError('Network is unreachable')), True), (TimeoutError('timed out'), True)]
        for exc, want in cases:
            with mock.patch('urllib.request.urlopen', side_effect=exc):
                with self.assertRaises(channels.ChannelError) as ctx:
                    channels.http_post('https://example.invalid/hook', {})
            self.assertEqual(ctx.exception.retry, want, exc)

    def test_smtp(self):
        import smtplib
        c = dict(common.SECTIONS['email'], server='mail.example', recipients='a@b.c', username='u')
        ev = common.make_event('test', 'T')
        cases = [(OSError(51, 'Network is unreachable'), True), (smtplib.SMTPServerDisconnected('gone'), True),
                 (smtplib.SMTPAuthenticationError(535, b'bad'), False),
                 (smtplib.SMTPDataError(451, b'try later'), True), (smtplib.SMTPDataError(554, b'spam'), False)]
        for exc, want in cases:
            with mock.patch('smtplib.SMTP', side_effect=exc):
                with self.assertRaises(channels.ChannelError) as ctx:
                    channels.send_email(c, ev, 'fw')
            self.assertEqual(ctx.exception.retry, want, exc)

    def test_deliver_reports_retryable(self):
        fake = (('email', mock.Mock(side_effect=channels.ChannelError('down', retry=True))),
                ('telegram', mock.Mock(side_effect=channels.ChannelError('bad token'))),
                ('ntfy', mock.Mock()), ('webhook', mock.Mock()))
        c = cfg(email={'enabled': '1'}, telegram={'enabled': '1'}, ntfy={'enabled': '1'})
        with mock.patch.object(channels, 'CHANNELS', fake):
            results, retryable = channels.deliver(c, common.make_event('x', 'X'))
            self.assertEqual(retryable, ['email'])
            self.assertEqual(results['ntfy'], 'ok')
            results, _ = channels.deliver(c, common.make_event('x', 'X'), names=['ntfy'])
            self.assertEqual(list(results), ['ntfy'])


class Retrying(unittest.TestCase):
    def setUp(self):
        self.path = os.path.join(TMP, 'pending-%s.json' % self._testMethodName)

    def test_queue_backoff_persist_expire(self):
        q = retry.RetryQueue(self.path)
        ev = common.make_event('gateway', 'down', now=1000)
        q.add(ev, ['email', 'ntfy'], {'email': 'error: x', 'ntfy': 'error: y'}, 1000)
        self.assertEqual(q.due(1059), [])
        item = q.due(1060)[0]
        q.done(item, ['ntfy'], {'ntfy': 'error: z'}, 1060)           # email went out, ntfy still failing
        q2 = retry.RetryQueue(self.path)                               # survives a restart
        self.assertEqual(q2.items[0]['channels'], ['ntfy'])
        self.assertEqual(q2.items[0]['next'], 1060 + 120)
        q2.retry_soon(1100)
        self.assertEqual(len(q2.due(1100)), 1)
        self.assertEqual(len(q2.expire(1000 + 86401, 86400)), 1)
        self.assertEqual(len(retry.RetryQueue(self.path)), 0)

    def test_backoff_caps(self):
        self.assertEqual([retry.backoff(n) for n in (1, 2, 6, 7, 50)], [60, 120, 1800, 1800, 1800])

    def test_queue_limit(self):
        q = retry.RetryQueue(self.path, max_items=2)
        for i in range(3):
            dropped = q.add(common.make_event('t', 'T%d' % i), ['email'], {}, i)
        self.assertEqual([d['event']['title'] for d in dropped], ['T0'])

    def monitor(self, **general):
        with mock.patch.object(common, 'load_config', return_value=cfg(general=dict({'cooldown': '0'}, **general),
                                                                     email={'enabled': '1'})), \
                mock.patch.object(common, 'PENDING_FILE', self.path), \
                mock.patch.object(events, 'DEFAULT_LOGS', ()):
            m = notifyd.Monitor()
        m.cfg = cfg(general=dict({'cooldown': '0'}, **general), email={'enabled': '1'})
        return m

    def test_monitor_retries_until_sent(self):
        common.clear_history()
        m = self.monitor()
        sent = []

        def flaky(c, event, host):
            if len(sent) < 1:
                sent.append(None)
                raise channels.ChannelError('Network is unreachable', retry=True)
            sent.append(event)

        ev = common.make_event('gateway', 'Gateway WAN is down', severity='critical', now=time.time())
        with mock.patch.object(channels, 'CHANNELS', (('email', flaky),)):
            m.send(ev)
            self.assertEqual(common.read_history()[0]['results']['email'], 'retrying: Network is unreachable')
            self.assertEqual(len(m.pending), 1)
            m.process_retries(time.time())                      # not due yet
            self.assertEqual(len(sent), 1)
            m.emit(common.make_event('gateway', 'up', fields={'status': 'none'}))   # gateway back: retry now
            m.process_retries(time.time())
        self.assertEqual(len(m.pending), 0)
        self.assertIn('late (attempt 2)', sent[1]['fields']['delivery'])
        self.assertTrue(common.read_history()[-1]['results']['email'].startswith('ok (sent'))

    def test_permanent_errors_and_disabled_retry(self):
        common.clear_history()
        m = self.monitor()
        with mock.patch.object(channels, 'CHANNELS',
                               (('email', mock.Mock(side_effect=channels.ChannelError('bad password'))),)):
            m.send(common.make_event('t', 'T'))
        self.assertEqual(len(m.pending), 0)
        m = self.monitor(retry_hours='0')
        with mock.patch.object(channels, 'CHANNELS',
                               (('email', mock.Mock(side_effect=channels.ChannelError('down', retry=True))),)):
            m.send(common.make_event('t', 'T'))
        self.assertEqual(len(m.pending), 0)
        self.assertEqual(common.read_history()[0]['results']['email'], 'error: down')

    def test_gives_up(self):
        common.clear_history()
        m = self.monitor(retry_hours='1')
        ev = common.make_event('t', 'old', now=time.time() - 7200)
        with mock.patch.object(channels, 'CHANNELS',
                               (('email', mock.Mock(side_effect=channels.ChannelError('down', retry=True))),)):
            m.send(ev)
            m.process_retries(time.time())
        self.assertEqual(len(m.pending), 0)
        self.assertIn('gave up after 1 attempts (down)', common.read_history()[0]['results']['email'])


FIRMWARE_JSON = {
    'connection': 'ok', 'repository': 'ok', 'download_size': '83.0MiB', 'needs_reboot': '0',
    'upgrade_packages': [
        {'name': 'dnsmasq', 'current_version': '2.93,1', 'new_version': '2.93_2,1', 'repository': 'OPNsense'},
        {'name': 'opnsense', 'current_version': '26.7.10p1', 'new_version': '26.7.10p2', 'repository': 'OPNsense'},
    ],
    'new_packages': [], 'reinstall_packages': [], 'upgrade_major_version': '',
}


class Firmware(unittest.TestCase):
    def test_parse_and_event(self):
        s = events.parse_firmware(FIRMWARE_JSON)
        ev = events.firmware_event(s, 1)
        self.assertEqual(ev['title'], '2 updates available (OPNsense 26.7.10p2)')
        self.assertEqual((ev['fields']['download'], ev['fields']['reboot']), ('83.0MiB', 'no'))
        self.assertIn('dnsmasq 2.93,1 -> 2.93_2,1', ev['fields']['packages'])
        self.assertIn('<br>', channels.render_html(ev, 'fw'))          # package list keeps its lines in email
        self.assertIn('error', events.parse_firmware(dict(FIRMWARE_JSON, connection='error')))
        reboot = events.parse_firmware(dict(FIRMWARE_JSON, needs_reboot='1'))
        self.assertIn('reboot', events.firmware_event(reboot)['message'])

    def test_watcher_notifies_once_per_set(self):
        w = events.FirmwareWatcher()
        s = events.parse_firmware(FIRMWARE_JSON)
        self.assertIsNotNone(w.result(s, 100))
        self.assertIsNone(w.result(s, 200))                       # same updates next day: quiet
        self.assertIsNone(w.result({'error': 'no connection'}, 300))
        self.assertEqual(w.last_error, 'no connection')
        self.assertIsNone(w.result(events.parse_firmware(dict(FIRMWARE_JSON, upgrade_packages=[])), 400))
        self.assertIsNotNone(w.result(s, 500))                    # installed, then new ones: announced again
        self.assertEqual(w.next_check(started=0), 500 + 86400)
        self.assertEqual(events.FirmwareWatcher().next_check(started=1000), 1900)

    def test_run_check_waits_for_result(self):
        path = os.path.join(TMP, 'pkg_upgrade.json')
        if os.path.exists(path):
            os.remove(path)

        def runner(*a, **k):
            with open(path, 'w') as fh:
                json.dump(FIRMWARE_JSON, fh)

        s = events.run_firmware_check(status_file=path, runner=runner, sleep=lambda _: None)
        self.assertEqual(len(s['packages']), 2)
        clock = iter(range(0, 10000, 100))
        s = events.run_firmware_check(status_file=path, runner=lambda *a, **k: None, sleep=lambda _: None,
                                      clock=lambda: next(clock), timeout=900)
        self.assertIn('did not finish', s['error'])


if __name__ == '__main__':
    unittest.main(verbosity=1)
