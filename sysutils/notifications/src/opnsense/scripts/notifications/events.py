"""Turns log lines and system state into notification events.

Copyright (C) 2026 os-notifications contributors. BSD 2-Clause license, see LICENSE.

Everything here is free of side effects except the small helpers at the bottom that run
OPNsense commands, so the parsing and filtering can be unit tested on any machine.
"""

import ipaddress
import json
import os
import re
import subprocess
import time
import xml.etree.ElementTree as ET
from collections import deque

from common import DEFAULT_LOGS, make_event

# --------------------------------------------------------------------------
# syslog line splitting
# --------------------------------------------------------------------------

# OPNsense 21.1+ writes RFC 5424 lines:
#   <38>1 2026-12-07T21:00:00+13:00 fw.local sshd 1234 - [meta sequenceId="7"] Accepted publickey for root ...
RFC5424 = re.compile(
    r'^(?:<\d+>)?1 (\S+) (\S+) (\S+) (\S+) (\S+) (-|(?:\[(?:[^\]"\\]|\\.|"(?:[^"\\]|\\.)*")*\])+) ?(.*)$')
# classic BSD format:  Dec  7 21:00:00 fw sshd[1234]: Accepted publickey for root ...
BSD = re.compile(
    r'^(?:<\d+>)?(?:[A-Z][a-z]{2} +\d{1,2} \d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T\S+) (\S+) ([^\s\[:]+)(?:\[\d+\])?: ?(.*)$')


def split_syslog(line):
    """Return (program, message) of a log line; program is '' when the format is unknown."""
    m = RFC5424.match(line)
    if m:
        return m.group(3), m.group(7)
    m = BSD.match(line)
    if m:
        return m.group(2), m.group(3)
    return '', line


# --------------------------------------------------------------------------
# built-in matchers
# --------------------------------------------------------------------------

SSH_ACCEPTED = re.compile(r'^Accepted (\S+) for (\S+) from (\S+) port (\d+)')
SSH_FAILED = re.compile(r'^Failed (\S+) for (?!invalid user )(\S+) from (\S+) port (\d+)')
# "Failed password for invalid user x" always follows "Invalid user x", so only the latter is used
SSH_INVALID = re.compile(r'^Invalid user (.*?) from (\S+)(?: port (\d+))?')
WEB_OK = re.compile(r"Successful login for user '([^']*)' from:? (\S+?)(?: \(authenticated via: ([^)]*)\))?\s*$")
WEB_FAIL = re.compile(r"authentication error for user '([^']*)' from:? (\S+)")
WEB_LOGOUT = re.compile(r"User logged out for user '([^']*)' from:? (\S+)")
LOGIN_ROOT = re.compile(r'^ROOT LOGIN \((\S+)\) ON (\S+)(?: FROM (\S+))?')
LOGIN_USER = re.compile(r'^login on (\S+) as (\S+)')
LOGIN_FAIL = re.compile(r'^(\d+) LOGIN FAILURES? (?:FROM (\S+) )?ON (\S+?)(?:, (\S+))?$')
SU_BAD = re.compile(r'^BAD SU (\S+) to (\S+) on (\S+)')
SU_OK = re.compile(r'^(\S+) to (\S+) on (\S+)')
SUDO = re.compile(r'^\s*(\S+) : (?:(\d+) incorrect password attempts? ; )?(?:.*?; )?USER=(\S+) ; COMMAND=(.*)$')


def _strip_port(source):
    return source.strip('[]')


def parse_message(program, msg):
    """Match one log message against the built-in patterns. Returns (kind, fields) or None."""
    prog = program.lower()
    if prog.startswith('sshd'):
        m = SSH_ACCEPTED.match(msg)
        if m:
            return 'ssh_login', {'user': m.group(2), 'source': _strip_port(m.group(3)), 'method': m.group(1)}
        m = SSH_FAILED.match(msg)
        if m:
            return 'ssh_fail', {'user': m.group(2), 'source': _strip_port(m.group(3)), 'method': m.group(1)}
        m = SSH_INVALID.match(msg)
        if m:
            return 'ssh_fail', {'user': m.group(1) or '(empty)', 'source': _strip_port(m.group(2)),
                                'reason': 'invalid user'}
        return None
    if prog == 'login':
        m = LOGIN_ROOT.match(msg)
        if m:
            return 'console_login', {'user': 'root', 'terminal': m.group(2), 'source': m.group(3) or ''}
        m = LOGIN_USER.match(msg)
        if m:
            return 'console_login', {'user': m.group(2), 'terminal': m.group(1)}
        m = LOGIN_FAIL.match(msg)
        if m:
            return 'console_fail', {'user': m.group(4) or '', 'terminal': m.group(3), 'source': m.group(2) or '',
                                    'attempts': m.group(1)}
        return None
    if prog == 'su':
        m = SU_BAD.match(msg)
        if m:
            return 'su_fail', {'user': m.group(1), 'target': m.group(2), 'terminal': m.group(3)}
        m = SU_OK.match(msg)
        if m:
            return 'su', {'user': m.group(1), 'target': m.group(2), 'terminal': m.group(3)}
        return None
    if prog == 'sudo':
        m = SUDO.match(msg)
        if m:
            fields = {'user': m.group(1), 'target': m.group(3), 'command': m.group(4).strip()}
            if m.group(2):
                fields['attempts'] = m.group(2)
                return 'sudo_fail', fields
            return 'sudo', fields
        return None
    # web GUI messages come from the audit log (program "audit" or the PHP script name)
    m = WEB_OK.search(msg)
    if m:
        fields = {'user': m.group(1), 'source': m.group(2)}
        if m.group(3):
            fields['method'] = m.group(3)
        return 'webgui_login', fields
    m = WEB_FAIL.search(msg)
    if m:
        return 'webgui_fail', {'user': m.group(1), 'source': m.group(2)}
    m = WEB_LOGOUT.search(msg)
    if m:
        return 'webgui_logout', {'user': m.group(1), 'source': m.group(2)}
    return None


# event kind -> setting in the "events" section that switches it on
TOGGLES = {
    'webgui_login': 'webgui_login', 'webgui_fail': 'webgui_fail', 'webgui_logout': 'webgui_logout',
    'ssh_login': 'ssh_login', 'ssh_fail': 'ssh_fail',
    'console_login': 'console_login', 'console_fail': 'console_login',
    'su': 'privilege', 'su_fail': 'privilege', 'sudo': 'privilege', 'sudo_fail': 'privilege',
    'config_change': 'config_change', 'gateway': 'gateway', 'boot': 'boot',
}
FAILURES = ('webgui_fail', 'ssh_fail', 'console_fail', 'su_fail', 'sudo_fail')
# successful logins that "trusted networks" can silence
TRUSTABLE = ('webgui_login', 'webgui_logout', 'ssh_login', 'console_login')


def describe(kind, f, count=1):
    """Title, message and severity for a built-in event."""
    user, src = f.get('user', ''), f.get('source', '')
    frm = ' from %s' % src if src else ''
    attempts = ' (%d attempts)' % count if count > 1 else ''
    if kind == 'webgui_login':
        return 'Web GUI login: %s%s' % (user, frm), 'User %s signed in to the web GUI%s.' % (user, frm), 'info'
    if kind == 'webgui_logout':
        return 'Web GUI logout: %s%s' % (user, frm), 'User %s signed out of the web GUI.' % user, 'info'
    if kind == 'webgui_fail':
        return ('Failed web GUI login for %s%s%s' % (user, frm, attempts),
                'Web GUI authentication failed for user "%s"%s.' % (user, frm), 'warning')
    if kind == 'ssh_login':
        return ('SSH login: %s%s' % (user, frm),
                'User %s logged in over SSH%s using %s.' % (user, frm, f.get('method', '?')), 'info')
    if kind == 'ssh_fail':
        what = 'invalid user "%s"' % user if f.get('reason') == 'invalid user' else 'user "%s"' % user
        return ('Failed SSH login for %s%s%s' % (user, frm, attempts),
                'SSH authentication failed for %s%s.' % (what, frm), 'warning')
    if kind == 'console_login':
        return ('Console login: %s on %s' % (user, f.get('terminal', '?')),
                'User %s logged in on the console (%s)%s.' % (user, f.get('terminal', '?'), frm), 'info')
    if kind == 'console_fail':
        return ('Failed console login%s%s' % (' for ' + user if user else '', attempts),
                'Console login failed on %s%s.' % (f.get('terminal', '?'), frm), 'warning')
    if kind == 'su':
        return ('su: %s became %s' % (user, f.get('target', '?')),
                'User %s switched to %s on %s.' % (user, f.get('target', '?'), f.get('terminal', '?')), 'info')
    if kind == 'su_fail':
        return ('Failed su: %s to %s%s' % (user, f.get('target', '?'), attempts),
                'User %s failed to switch to %s on %s.' % (user, f.get('target', '?'), f.get('terminal', '?')),
                'warning')
    if kind == 'sudo':
        return ('sudo by %s' % user, 'User %s ran as %s: %s' % (user, f.get('target', '?'), f.get('command', '')),
                'info')
    if kind == 'sudo_fail':
        return ('Failed sudo by %s%s' % (user, attempts),
                'User %s entered a wrong password for sudo: %s' % (user, f.get('command', '')), 'warning')
    return kind, '', 'info'


# --------------------------------------------------------------------------
# filtering helpers
# --------------------------------------------------------------------------

def parse_networks(text):
    nets = []
    for item in re.split(r'[,\s]+', text or ''):
        if item:
            try:
                nets.append(ipaddress.ip_network(item, strict=False))
            except ValueError:
                pass
    return nets


def in_networks(address, nets):
    try:
        ip = ipaddress.ip_address(address.split('%')[0])
    except ValueError:
        return False
    if getattr(ip, 'ipv4_mapped', None):
        ip = ip.ipv4_mapped
    return any(ip.version == net.version and ip in net for net in nets)


class FailTracker:
    """Counts failures per key in a sliding window and decides when to alert.

    An alert is sent once `threshold` failures were seen within `window` seconds. After an alert the
    same key stays quiet for `quiet` seconds; the next alert then reports how many attempts the window holds.
    """

    def __init__(self, threshold=1, window=300, quiet=60):
        self.threshold, self.window, self.quiet = max(1, threshold), window, quiet
        self.hits = {}
        self.quiet_until = {}

    def add(self, key, now):
        times = self.hits.setdefault(key, deque())
        times.append(now)
        while times and times[0] <= now - self.window:
            times.popleft()
        if now < self.quiet_until.get(key, 0) or len(times) < self.threshold:
            return None
        self.quiet_until[key] = now + max(self.quiet, 1)
        return len(times)

    def prune(self, now):
        for key in list(self.hits):
            times = self.hits[key]
            while times and times[0] <= now - self.window:
                times.popleft()
            if not times and self.quiet_until.get(key, 0) <= now:
                del self.hits[key]
                self.quiet_until.pop(key, None)


class Processor:
    """Stateful filter between raw detections and the notification queue."""

    def __init__(self, cfg, clock=time.time):
        self.clock = clock
        self.recent = {}        # (program, message) -> (file, time): drops copies of one line in two logs
        self.last_sent = {}     # cooldown key -> time
        self.rule_errors = {}
        self.configure(cfg)

    def configure(self, cfg):
        self.cfg = cfg
        ev = cfg['events']
        self.cooldown = _int(cfg['general'].get('cooldown'), 60)
        self.trusted = parse_networks(ev.get('trusted_networks', ''))
        self.fails = FailTracker(_int(ev.get('fail_threshold'), 1), _int(ev.get('fail_window'), 300),
                                 self.cooldown)
        self.rules = []
        self.rule_errors = {}
        for rule in cfg.get('rules', []):
            if rule.get('enabled', '1') != '1' or not rule.get('pattern') or not rule.get('logfile'):
                continue
            try:
                regex = re.compile(rule['pattern'])
            except re.error as exc:
                self.rule_errors[rule.get('description') or rule['uuid']] = 'invalid pattern: %s' % exc
                continue
            self.rules.append((rule, regex))

    # files the daemon has to watch
    def builtin_logs(self):
        extra = [p.strip() for p in self.cfg['general'].get('extra_logs', '').split(',') if p.strip()]
        return list(dict.fromkeys(list(DEFAULT_LOGS) + extra))

    def rule_logs(self):
        return list(dict.fromkeys(rule['logfile'] for rule, _ in self.rules))

    def enabled(self, kind):
        toggle = TOGGLES.get(kind)
        return toggle is None or self.cfg['events'].get(toggle, '0') == '1'

    def _cooled(self, key, now):
        if self.cooldown <= 0:
            return True
        last = self.last_sent.get(key)
        if last is not None and now - last < self.cooldown:
            return False
        self.last_sent[key] = now
        return True

    def handle_line(self, line, path, builtin=True):
        """Events for one new log line read from `path`."""
        now = self.clock()
        program, msg = split_syslog(line)
        out = []
        if builtin:
            ident = (program, msg)
            seen = self.recent.get(ident)
            duplicate = seen is not None and seen[0] != path and now - seen[1] < 10
            self.recent[ident] = (path, now)
            if len(self.recent) > 2000:
                self.recent = {k: v for k, v in self.recent.items() if now - v[1] < 10}
            if not duplicate:
                hit = parse_message(program, msg)
                if hit:
                    ev = self.detected(hit[0], hit[1], now)
                    if ev:
                        out.append(ev)
        for rule, regex in self.rules:
            if rule['logfile'] == path and regex.search(line):
                key = 'rule:%s' % rule.get('uuid', rule.get('description'))
                if self._cooled(key, now):
                    out.append(make_event('rule', rule.get('description') or 'Log rule matched', msg.strip(),
                                          rule.get('severity', 'warning'),
                                          {'rule': rule.get('description', ''), 'log': path, 'program': program},
                                          key, now))
        return out

    def detected(self, kind, fields, now=None):
        """Apply toggles, trusted networks, failure counting and cooldown to a built-in detection."""
        now = self.clock() if now is None else now
        if not self.enabled(kind):
            return None
        source = fields.get('source', '')
        if kind in TRUSTABLE and source and in_networks(source, self.trusted):
            return None
        count = 1
        if kind in FAILURES:
            count = self.fails.add((kind, source or fields.get('user', '')), now)
            if count is None:
                return None
        elif not self._cooled((kind, fields.get('user', ''), source), now):
            return None
        title, message, severity = describe(kind, fields, count)
        if count > 1:
            fields = dict(fields, attempts=str(count))
        return make_event(kind, title, message, severity, fields, kind, now)

    def system_event(self, event):
        """Toggle and cooldown check for gateway / config / boot events (built by the watchers)."""
        if not self.enabled(event['kind']):
            return None
        if not self._cooled(event['key'], event['time']):
            return None
        return event


def _int(value, default):
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


# --------------------------------------------------------------------------
# log tailing
# --------------------------------------------------------------------------

class Tail:
    """Follows a log file across rotation (OPNsense's latest.log symlink moves to a new file daily)."""

    MAX_READ = 4 << 20

    def __init__(self, path, from_start=False):
        self.path = path
        self.fh = None
        self.ident = None
        self.buf = b''
        self.error = None
        self._open(seek_end=not from_start)

    def _open(self, seek_end):
        try:
            fh = open(self.path, 'rb')
            st = os.fstat(fh.fileno())
        except OSError as exc:
            self.fh, self.error = None, exc.strerror or str(exc)
            return
        if seek_end:
            fh.seek(0, os.SEEK_END)
        self.fh, self.ident, self.buf, self.error = fh, (st.st_dev, st.st_ino), b'', None

    def close(self):
        if self.fh:
            self.fh.close()
            self.fh = None

    def _drain(self):
        data = self.fh.read(self.MAX_READ)
        if not data:
            return []
        parts = (self.buf + data).split(b'\n')
        self.buf = parts.pop()
        return [p.decode('utf-8', 'replace').rstrip('\r') for p in parts if p.strip()]

    def read_lines(self):
        if self.fh is None:
            self._open(seek_end=False)      # the file appeared after we started: read it all
            if self.fh is None:
                return []
        lines = self._drain()
        try:
            st = os.stat(self.path)
        except OSError:
            return lines
        if (st.st_dev, st.st_ino) != self.ident:
            lines += self._drain()
            self.close()
            self._open(seek_end=False)
            if self.fh:
                lines += self._drain()
        elif st.st_size < self.fh.tell():
            self.fh.seek(0)
            self.buf = b''
            lines += self._drain()
        return lines


# --------------------------------------------------------------------------
# configuration changes
# --------------------------------------------------------------------------

def config_revision(path):
    try:
        rev = ET.parse(path).getroot().find('revision')
    except (OSError, ET.ParseError):
        return {}
    if rev is None:
        return {}
    return {child.tag: (child.text or '').strip() for child in rev if len(child) == 0}


class ConfigWatcher:
    def __init__(self, path):
        self.path = path
        self.mtime = self._mtime()

    def _mtime(self):
        try:
            return os.stat(self.path).st_mtime
        except OSError:
            return None

    def poll(self):
        """Returns (changed, event-or-None)."""
        mtime = self._mtime()
        if mtime is None or mtime == self.mtime:
            return False, None
        first = self.mtime is None
        self.mtime = mtime
        if first:
            return True, None
        rev = config_revision(self.path)
        user = rev.get('username', '') or 'unknown'
        desc = rev.get('description', '') or 'Configuration saved'
        fields = {'user': user, 'change': desc}
        ev = make_event('config_change', 'Configuration changed by %s' % user, desc, 'info', fields,
                        'config_change:%s:%s' % (user, desc))
        return True, ev


# --------------------------------------------------------------------------
# gateways
# --------------------------------------------------------------------------

GW_TEXT = {
    'none': ('Gateway %s is up', 'info'),
    'down': ('Gateway %s is down', 'critical'),
    'force_down': ('Gateway %s was marked down', 'warning'),
    'loss': ('Gateway %s has packet loss', 'warning'),
    'delay': ('Gateway %s has high latency', 'warning'),
    'delay+loss': ('Gateway %s has high latency and packet loss', 'warning'),
}


def extract_gateways(data):
    """Find {name: status-dict} in the JSON from `pluginctl -r return_gateways_status`."""
    out = {}
    if isinstance(data, dict):
        for key, value in data.items():
            if isinstance(value, dict) and isinstance(value.get('status'), str):
                out[str(value.get('name') or key)] = value
            else:
                out.update(extract_gateways(value))
    elif isinstance(data, list):
        for item in data:
            out.update(extract_gateways(item))
    return out


class GatewayWatcher:
    def __init__(self, reader=None):
        self.reader = reader or read_gateways
        self.state = None
        self.error = None

    def poll(self, now=None):
        try:
            gws = self.reader()
            self.error = None
        except Exception as exc:  # noqa: BLE001 - keep the daemon alive, report in status
            self.error = str(exc)
            return []
        current = {name: str(info.get('status', '')).lower() for name, info in gws.items()}
        events = []
        if self.state is not None:
            for name, status in current.items():
                before = self.state.get(name)
                if before is None or before == status:
                    continue
                text, severity = GW_TEXT.get(status, ('Gateway %s status: ' + status, 'warning'))
                info = gws[name]
                fields = {'gateway': name, 'status': status, 'previous': before}
                for key in ('monitor', 'delay', 'loss', 'stddev'):
                    if info.get(key) not in (None, ''):
                        fields[key] = str(info[key])
                message = 'Gateway %s changed from "%s" to "%s".' % (name, before, status)
                events.append(make_event('gateway', text % name, message, severity, fields,
                                         'gateway:%s:%s' % (name, status), now))
        self.state = current
        return events


def read_gateways():
    out = subprocess.run(['/usr/local/sbin/pluginctl', '-r', 'return_gateways_status'], capture_output=True,
                         timeout=30, check=False).stdout
    return extract_gateways(json.loads(out.decode('utf-8', 'replace') or '{}'))


# --------------------------------------------------------------------------
# boot
# --------------------------------------------------------------------------

def boot_time():
    try:
        out = subprocess.run(['/sbin/sysctl', '-n', 'kern.boottime'], capture_output=True, timeout=10,
                             check=False).stdout.decode()
    except (OSError, subprocess.SubprocessError):
        return None
    m = re.search(r'sec = (\d+)', out)
    return int(m.group(1)) if m else None


def opnsense_version():
    try:
        out = subprocess.run(['/usr/local/sbin/opnsense-version'], capture_output=True, timeout=10,
                             check=False).stdout.decode().strip()
        return out or None
    except (OSError, subprocess.SubprocessError):
        return None


def boot_event(boot, announced, now=None, recent=900):
    """Event for a fresh boot that was not announced yet (the monitor may restart without a reboot)."""
    now = time.time() if now is None else now
    if boot is None or boot == announced or now - boot > recent:
        return None
    fields = {'booted': time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(boot))}
    version = opnsense_version()
    if version:
        fields['version'] = version
    return make_event('boot', 'Firewall started', 'The firewall has booted and the notification monitor is running.',
                      'info', fields, 'boot', now)
