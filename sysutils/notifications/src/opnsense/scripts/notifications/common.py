"""Shared helpers for os-notifications: configuration, history and state files.

Copyright (C) 2026 os-notifications contributors. BSD 2-Clause license, see LICENSE.
Only the Python standard library is used, so nothing has to be installed on OPNsense.
"""

import json
import os
import socket
import threading
import time
import uuid
import xml.etree.ElementTree as ET

CONFIG_XML = os.environ.get('NOTIFY_CONFIG_XML', '/conf/config.xml')
DATA_DIR = os.environ.get('NOTIFY_DATA_DIR', '/var/db/notifications')
HISTORY_FILE = os.path.join(DATA_DIR, 'history.jsonl')
STATE_FILE = os.path.join(DATA_DIR, 'state.json')
STATUS_FILE = os.path.join(DATA_DIR, 'status.json')
PENDING_FILE = os.path.join(DATA_DIR, 'pending.json')
PID_FILE = os.environ.get('NOTIFY_PID_FILE', '/var/run/notifications.pid')
VERSION_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'VERSION')

HISTORY_MAX = 1000      # trim the history file when it grows past this many lines ...
HISTORY_KEEP = 500      # ... down to this many

SEVERITIES = ('info', 'warning', 'critical')

DEFAULT_LOGS = ('/var/log/audit/latest.log', '/var/log/system/latest.log')

# section -> field -> default (mirrors Notifications.xml)
SECTIONS = {
    'general': {'enabled': '0', 'hostname': '', 'cooldown': '60', 'extra_logs': '', 'update_check': '0',
                'retry_hours': '24'},
    'events': {
        'webgui_login': '1', 'webgui_fail': '1', 'webgui_logout': '0', 'ssh_login': '1', 'ssh_fail': '1',
        'console_login': '1', 'privilege': '1', 'ssh_reminder': '0', 'ssh_reminder_interval': '60',
        'config_change': '1', 'gateway': '1', 'boot': '1', 'firmware': '1',
        'trusted_networks': '', 'fail_threshold': '1', 'fail_window': '300',
    },
    'email': {
        'enabled': '0', 'server': '', 'port': '587', 'security': 'starttls', 'verify_tls': '1', 'username': '',
        'password': '', 'sender': '', 'recipients': '', 'subject_prefix': '[OPNsense]', 'min_severity': 'info',
    },
    'telegram': {'enabled': '0', 'bot_token': '', 'chat_id': '', 'min_severity': 'info'},
    'ntfy': {'enabled': '0', 'server': 'https://ntfy.sh', 'topic': '', 'token': '', 'min_severity': 'info'},
    'webhook': {'enabled': '0', 'url': '', 'format': 'json', 'min_severity': 'info'},
}


def severity_rank(value):
    try:
        return SEVERITIES.index(value)
    except ValueError:
        return 0


def load_config(path=None):
    """Read OPNsense/notifications from config.xml into plain dicts (defaults for anything missing)."""
    cfg = {section: dict(fields) for section, fields in SECTIONS.items()}
    cfg['rules'] = []
    try:
        root = ET.parse(path or CONFIG_XML).getroot()
    except (OSError, ET.ParseError):
        return cfg
    node = root.find('./OPNsense/notifications')
    if node is None:
        return cfg
    for section in SECTIONS:
        sec = node.find(section)
        if sec is None:
            continue
        for child in sec:
            if len(child):
                continue
            value = (child.text or '').strip()
            # an empty value keeps the default (OPNsense stores required fields with a value anyway)
            if value != '' or child.tag not in cfg[section]:
                cfg[section][child.tag] = value
    rules = node.find('rules')
    if rules is not None:
        for rule in rules.findall('rule'):
            item = {child.tag: (child.text or '').strip() for child in rule}
            item['uuid'] = rule.get('uuid', '')
            cfg['rules'].append(item)
    return cfg


def hostname(cfg):
    return cfg['general'].get('hostname') or socket.gethostname()


def make_event(kind, title, message='', severity='info', fields=None, key=None, now=None):
    return {
        'id': uuid.uuid4().hex[:16],
        'time': now if now is not None else time.time(),
        'kind': kind,
        'severity': severity if severity in SEVERITIES else 'info',
        'title': title,
        'message': message,
        'fields': fields or {},
        'key': key or kind,
    }


def installed_version():
    try:
        with open(VERSION_FILE) as fh:
            return fh.read().strip() or None
    except OSError:
        return None


# --------------------------------------------------------------------------
# small JSON files
# --------------------------------------------------------------------------

def _ensure_dir():
    os.makedirs(DATA_DIR, exist_ok=True)


def read_json(path, default=None):
    try:
        with open(path) as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return default


def write_json(path, data):
    _ensure_dir()
    tmp = path + '.tmp'
    with open(tmp, 'w') as fh:
        json.dump(data, fh)
    os.replace(tmp, path)


# --------------------------------------------------------------------------
# history (one JSON object per line, newest last)
# --------------------------------------------------------------------------

# the monitor writes history from two threads (sending and housekeeping)
_history_lock = threading.Lock()


def append_history(event, results):
    _ensure_dir()
    entry = {k: event.get(k) for k in ('id', 'time', 'kind', 'severity', 'title', 'message', 'fields')}
    entry['results'] = results
    with _history_lock, open(HISTORY_FILE, 'a') as fh:
        fh.write(json.dumps(entry) + '\n')


def update_history(event_id, results):
    """Merge new per-channel results into an existing history entry (used when a retry finishes)."""
    if not event_id:
        return False
    with _history_lock:
        try:
            with open(HISTORY_FILE) as fh:
                lines = fh.readlines()
        except OSError:
            return False
        for i in range(len(lines) - 1, -1, -1):
            try:
                entry = json.loads(lines[i])
            except ValueError:
                continue
            if entry.get('id') == event_id:
                entry.setdefault('results', {}).update(results)
                lines[i] = json.dumps(entry) + '\n'
                tmp = HISTORY_FILE + '.tmp'
                with open(tmp, 'w') as fh:
                    fh.writelines(lines)
                os.replace(tmp, HISTORY_FILE)
                return True
    return False


def read_history(limit=200):
    try:
        with open(HISTORY_FILE) as fh:
            lines = fh.readlines()
    except OSError:
        return []
    out = []
    for line in reversed(lines):
        try:
            out.append(json.loads(line))
        except ValueError:
            continue
        if len(out) >= limit:
            break
    return out


def trim_history():
    with _history_lock:
        try:
            with open(HISTORY_FILE) as fh:
                lines = fh.readlines()
        except OSError:
            return
        if len(lines) > HISTORY_MAX:
            tmp = HISTORY_FILE + '.tmp'
            with open(tmp, 'w') as fh:
                fh.writelines(lines[-HISTORY_KEEP:])
            os.replace(tmp, HISTORY_FILE)


def clear_history():
    try:
        os.remove(HISTORY_FILE)
    except OSError:
        pass
