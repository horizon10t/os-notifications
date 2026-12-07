#!/usr/local/bin/python3
"""configd entry point for the web UI: test sends, history, monitor status and plugin updates.

Copyright (C) 2026 os-notifications contributors. BSD 2-Clause license, see LICENSE.
Always prints one JSON object with an "ok" field and exits 0 (configd drops stdout on errors).
"""

import json
import os
import re
import subprocess
import sys
import time
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import common  # noqa: E402
from channels import CHANNELS, dispatch  # noqa: E402

PLUGIN_REPO = os.environ.get('NOTIFY_PLUGIN_REPO', 'horizon10t/os-notifications')
PLUGIN_BRANCH = 'main'
RAW_BASE = 'https://raw.githubusercontent.com/%s/%s/' % (PLUGIN_REPO, PLUGIN_BRANCH)
VERSION_PATH = 'sysutils/notifications/src/opnsense/scripts/notifications/VERSION'
UPDATE_LOG = '/var/log/notifications-update.log'


class CtlError(Exception):
    pass


def cmd_test(cfg, args):
    channel = args[0] if args else 'all'
    names = [name for name, _ in CHANNELS]
    if channel != 'all' and channel not in names:
        raise CtlError('unknown channel %s' % channel)
    host = common.hostname(cfg)
    event = common.make_event(
        'test', 'Test notification',
        'This is a test from os-notifications on %s. If you can read this, notifications work.' % host,
        'info', {'channel': channel})
    if channel == 'all':
        results = dispatch(cfg, event, force=False)
        if not results:
            raise CtlError('no channel is enabled')
    else:
        results = dispatch(cfg, event, only=channel, force=True)
    common.append_history(event, results)
    failed = {k: v for k, v in results.items() if v != 'ok'}
    return {'results': results, 'sent': not failed,
            'message': 'Sent' if not failed else '; '.join('%s: %s' % kv for kv in failed.items())}


def cmd_history(_cfg, args):
    try:
        limit = max(1, min(1000, int(args[0]))) if args else 200
    except ValueError:
        limit = 200
    return {'history': common.read_history(limit)}


def cmd_clear_history(_cfg, _args):
    common.clear_history()
    return {'message': 'History cleared'}


def _running(pid_file):
    try:
        with open(pid_file) as fh:
            pid = int(fh.read().strip())
        os.kill(pid, 0)
        return pid
    except (OSError, ValueError):
        return None


def cmd_status(cfg, _args):
    status = common.read_json(common.STATUS_FILE, {}) or {}
    supervisor = _running(common.PID_FILE)
    worker_alive = False
    if status.get('pid'):
        try:
            os.kill(int(status['pid']), 0)
            worker_alive = True
        except (OSError, ValueError):
            pass
    channels = [name for name, _ in CHANNELS if cfg[name].get('enabled') == '1']
    return {'enabled': cfg['general'].get('enabled') == '1', 'running': bool(supervisor and worker_alive),
            'channels': channels, 'monitor': status, 'version': common.installed_version()}


# --------------------------------------------------------------------------
# plugin self-update (same flow as os-starlink)
# --------------------------------------------------------------------------

def parse_version(text):
    m = re.match(r'^\s*v?(\d+(?:\.\d+)*)', text or '')
    if not m:
        raise CtlError('cannot read version %r' % (text or '')[:40])
    return tuple(int(p) for p in m.group(1).split('.'))


def latest_version():
    request = urllib.request.Request(RAW_BASE + VERSION_PATH, headers={'User-Agent': 'os-notifications'})
    try:
        with urllib.request.urlopen(request, timeout=10) as resp:
            return resp.read(200).decode('utf-8', 'replace').strip()
    except (OSError, ValueError) as exc:
        raise CtlError('cannot check GitHub for updates: %s' % exc)


def pkg_managed():
    try:
        return subprocess.run(['/usr/sbin/pkg', 'info', '-e', 'os-notifications'], timeout=10,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def cmd_plugin_check(_cfg, _args):
    installed = common.installed_version()
    latest = latest_version()
    available = bool(installed) and parse_version(latest) > parse_version(installed)
    return {'installed': installed, 'latest': latest, 'available': available,
            'pkg_managed': pkg_managed(), 'repo': PLUGIN_REPO}


def cmd_plugin_update(cfg, args):
    if pkg_managed():
        raise CtlError('This plugin was installed as a package. Update it under System > Firmware > Plugins.')
    info = cmd_plugin_check(cfg, args)
    if not info['available']:
        return {'message': 'Already up to date (%s)' % info['installed'], 'started': False}
    script = '/usr/bin/fetch -qo - %sinstall.sh | /bin/sh' % RAW_BASE
    # run detached: the installer restarts configd, which would otherwise kill this process
    subprocess.Popen(['/bin/sh', '-c', '%s > %s 2>&1' % (script, UPDATE_LOG)], stdin=subprocess.DEVNULL,
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
    return {'message': 'Updating to %s. Reload this page in about a minute (log: %s).' % (info['latest'], UPDATE_LOG),
            'started': True}


COMMANDS = {
    'test': cmd_test,
    'history': cmd_history,
    'clear_history': cmd_clear_history,
    'status': cmd_status,
    'plugin_check': cmd_plugin_check,
    'plugin_update': cmd_plugin_update,
}


def main(argv):
    argv = [a for a in argv if a != '']
    if not argv or argv[0] not in COMMANDS:
        print(json.dumps({'ok': False, 'error': 'usage: notifyctl.py <%s> [args]' % '|'.join(COMMANDS)}))
        return 0
    try:
        result = dict(COMMANDS[argv[0]](common.load_config(), argv[1:]), ok=True)
    except CtlError as exc:
        result = {'ok': False, 'error': str(exc)}
    result['now'] = time.time()
    print(json.dumps(result))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
