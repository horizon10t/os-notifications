#!/usr/local/bin/python3
"""os-notifications monitor: watches logs and system state and sends notifications.

Copyright (C) 2026 os-notifications contributors. BSD 2-Clause license, see LICENSE.

Started by /usr/local/etc/rc.d/notifications under daemon(8). It reloads its settings by itself
whenever config.xml changes, so saving in the web UI takes effect within a few seconds.
"""

import os
import queue
import signal
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import common  # noqa: E402
import events  # noqa: E402
from channels import deliver  # noqa: E402
from retry import RetryQueue  # noqa: E402

try:
    import syslog
except ImportError:  # not on FreeBSD (tests)
    syslog = None

POLL = 1.0
GATEWAY_INTERVAL = 30
STATUS_INTERVAL = 30
SSH_CHECK_INTERVAL = 60
RETRY_CHECK_INTERVAL = 10


def log(priority, text):
    if syslog:
        syslog.syslog(priority, text)
    else:
        print(text, file=sys.stderr)


def warn(text):
    log(syslog.LOG_WARNING if syslog else 4, 'notifications: ' + text)


def info(text):
    log(syslog.LOG_INFO if syslog else 6, 'notifications: ' + text)


class Monitor:
    def __init__(self):
        self.stop = threading.Event()
        self.reload = threading.Event()
        self.retry_now = threading.Event()
        self.state_lock = threading.Lock()
        self.queue = queue.Queue(maxsize=500)
        self.cfg = common.load_config()
        self.processor = events.Processor(self.cfg)
        self.config_watch = events.ConfigWatcher(common.CONFIG_XML)
        self.gateways = events.GatewayWatcher()
        self.pending = RetryQueue(common.PENDING_FILE)
        state = common.read_json(common.STATE_FILE, {}) or {}
        self.ssh = events.SshReminder(state.get('ssh_since'), state.get('ssh_reminders'))
        self.firmware = events.FirmwareWatcher(state.get('firmware_notified'), state.get('firmware_last_check'))
        self.firmware_running = False
        self.tails = {}
        self.started = time.time()
        self.sent = 0
        self.dropped = 0
        self.last_event = None
        self._sync_tails()

    # ---------------------------------------------------------------- setup
    def _sync_tails(self):
        wanted = set(self.processor.builtin_logs()) | set(self.processor.rule_logs())
        for path in list(self.tails):
            if path not in wanted:
                self.tails.pop(path).close()
        for path in wanted:
            if path not in self.tails:
                self.tails[path] = events.Tail(path)
        self.builtin = set(self.processor.builtin_logs())

    def _reload_config(self):
        self.cfg = common.load_config()
        self.processor.configure(self.cfg)
        self._sync_tails()
        info('settings reloaded')

    def retry_hours(self):
        try:
            return max(0, int(self.cfg['general'].get('retry_hours') or 0))
        except ValueError:
            return 24

    # ------------------------------------------------------------- sending
    def emit(self, event):
        if event is None:
            return
        try:
            self.queue.put_nowait(event)
        except queue.Full:
            self.dropped += 1
        # a gateway that comes back usually means queued notifications can go out now
        if event['kind'] == 'gateway' and event['fields'].get('status') == 'none':
            self.retry_now.set()

    def send(self, event):
        results, retryable = deliver(self.cfg, event)
        if retryable and self.retry_hours() > 0:
            errors = {ch: results[ch] for ch in retryable}
            for ch in retryable:
                results[ch] = 'retrying: ' + results[ch][len('error: '):]
            for old in self.pending.add(event, retryable, errors, time.time()):
                common.update_history(old['event'].get('id'),
                                      {ch: 'error: dropped, too many notifications waiting' for ch in old['channels']})
        common.append_history(event, results)
        self.sent += 1
        self.last_event = event['time']
        for channel, result in results.items():
            if result != 'ok':
                warn('%s failed for "%s": %s' % (channel, event['title'], result))

    def process_retries(self, now):
        if self.retry_now.is_set():
            self.retry_now.clear()
            self.pending.retry_soon(now)
        max_age = self.retry_hours() * 3600
        for item in self.pending.expire(now, max_age) if max_age else []:
            final = {ch: 'error: gave up after %d attempts (%s)' % (item['attempts'],
                                                                     item['errors'].get(ch, '?')[len('error: '):])
                     for ch in item['channels']}
            common.update_history(item['event'].get('id'), final)
            warn('gave up on "%s" via %s' % (item['event']['title'], ', '.join(item['channels'])))
        for item in self.pending.due(now):
            if self.stop.is_set():
                return
            event = item['event']
            late = events.format_duration(now - event['time'])
            fields = dict(event['fields'], delivery='sent %s late (attempt %d)' % (late, item['attempts'] + 1))
            results, retryable = deliver(self.cfg, dict(event, fields=fields), names=item['channels'])
            update = {ch: 'ok (sent %s late)' % late for ch, r in results.items() if r == 'ok'}
            # permanent errors, and channels switched off in the meantime, are not retried any further
            for ch in item['channels']:
                if ch not in results:
                    update[ch] = 'error: channel disabled before it could be sent'
                elif results[ch] != 'ok' and ch not in retryable:
                    update[ch] = results[ch]
            for ch in retryable:
                update[ch] = 'retrying: ' + results[ch][len('error: '):]
            common.update_history(event.get('id'), update)
            self.pending.done(item, retryable, {ch: results[ch] for ch in retryable}, now)
            if update and any(v.startswith('ok') for v in update.values()):
                info('sent "%s" %s late' % (event['title'], late))

    def sender(self):
        next_retry = 0
        while not self.stop.is_set():
            try:
                event = self.queue.get(timeout=1)
            except queue.Empty:
                event = None
            if event is not None:
                self.send(event)
                continue
            now = time.time()
            if len(self.pending) and (now >= next_retry or self.retry_now.is_set()):
                next_retry = now + RETRY_CHECK_INTERVAL
                self.process_retries(now)

    # ---------------------------------------------------------------- state
    def _save_state(self, **extra):
        with self.state_lock:
            state = common.read_json(common.STATE_FILE, {}) or {}
            state.update(self.ssh.state())
            state.update(self.firmware.state())
            state.update(extra)
            common.write_json(common.STATE_FILE, state)

    def write_status(self):
        files = [{'path': p, 'ok': t.fh is not None, 'error': t.error} for p, t in sorted(self.tails.items())]
        fw = self.firmware
        common.write_json(common.STATUS_FILE, {
            'pid': os.getpid(), 'started': self.started, 'updated': time.time(), 'files': files,
            'sent': self.sent, 'dropped': self.dropped, 'queued': self.queue.qsize(), 'last_event': self.last_event,
            'pending': len(self.pending), 'gateway_error': self.gateways.error,
            'rule_errors': self.processor.rule_errors, 'version': common.installed_version(),
            'firmware': {'enabled': self.cfg['events'].get('firmware') == '1', 'last_check': fw.last_check,
                         'next_check': fw.next_check(self.started), 'running': self.firmware_running,
                         'updates': fw.last_count, 'error': fw.last_error},
        })

    # --------------------------------------------------------------- checks
    def check_ssh(self, now):
        ev_cfg = self.cfg['events']
        if ev_cfg.get('ssh_reminder') != '1':
            if self.ssh.reset():
                self._save_state()
            return
        try:
            interval = int(ev_cfg.get('ssh_reminder_interval') or 60) * 60
        except ValueError:
            interval = 3600
        event, changed = self.ssh.poll(events.ssh_settings(common.CONFIG_XML), interval, now)
        if changed:
            self._save_state()
        if event:
            self.emit(self.processor.system_event(event))

    def check_firmware(self, now):
        if self.firmware_running or self.cfg['events'].get('firmware') != '1':
            return
        if now < self.firmware.next_check(self.started):
            return
        self.firmware_running = True
        threading.Thread(target=self._firmware_job, name='firmware', daemon=True).start()

    def _firmware_job(self):
        try:
            summary = events.run_firmware_check(self.stop)
            event = self.firmware.result(summary, time.time())
            self._save_state()
            if self.firmware.last_error:
                warn('update check: %s' % self.firmware.last_error)
            if event:
                self.emit(self.processor.system_event(event))
        except Exception as exc:  # noqa: BLE001 - never take the monitor down
            self.firmware.last_error = str(exc)
        finally:
            self.firmware_running = False

    def check_boot(self):
        boot = events.boot_time()
        state = common.read_json(common.STATE_FILE, {}) or {}
        event = events.boot_event(boot, state.get('boot_announced'))
        if boot is not None:
            self._save_state(boot_announced=boot)
        if event:
            self.emit(self.processor.system_event(event))

    # ----------------------------------------------------------------- loop
    def run(self):
        threading.Thread(target=self.sender, name='sender', daemon=True).start()
        self.check_boot()
        if len(self.pending):
            info('%d notification(s) waiting to be sent from before the restart' % len(self.pending))
            self.retry_now.set()
        self.gateways.poll()                    # remember the starting state, no alerts
        next_gw = time.time() + GATEWAY_INTERVAL
        next_status = 0
        next_ssh = 0
        while not self.stop.is_set():
            changed, event = self.config_watch.poll()
            if changed or self.reload.is_set():
                self.reload.clear()
                self._reload_config()
                if event:
                    self.emit(self.processor.system_event(event))
            for path, tail in list(self.tails.items()):
                builtin = path in self.builtin
                try:
                    lines = tail.read_lines()
                except OSError as exc:
                    tail.error = str(exc)
                    continue
                for line in lines:
                    for ev in self.processor.handle_line(line, path, builtin):
                        self.emit(ev)
            now = time.time()
            if now >= next_gw:
                next_gw = now + GATEWAY_INTERVAL
                for ev in self.gateways.poll(now):
                    self.emit(self.processor.system_event(ev))
                self.processor.fails.prune(now)
            if now >= next_ssh:
                next_ssh = now + SSH_CHECK_INTERVAL
                self.check_ssh(now)
                self.check_firmware(now)
            if now >= next_status:
                next_status = now + STATUS_INTERVAL
                self.write_status()
                common.trim_history()
            self.stop.wait(POLL)
        # give queued notifications a moment to go out (anything still failing stays in the retry file)
        deadline = time.time() + 10
        while not self.queue.empty() and time.time() < deadline:
            time.sleep(0.2)


def main():
    if syslog:
        syslog.openlog('notifications', syslog.LOG_PID, syslog.LOG_DAEMON)
    monitor = Monitor()
    signal.signal(signal.SIGTERM, lambda *_: monitor.stop.set())
    signal.signal(signal.SIGINT, lambda *_: monitor.stop.set())
    if hasattr(signal, 'SIGHUP'):
        signal.signal(signal.SIGHUP, lambda *_: monitor.reload.set())
    info('monitor started, watching %s' % ', '.join(sorted(monitor.tails)))
    monitor.run()
    info('monitor stopped')
    return 0


if __name__ == '__main__':
    sys.exit(main())
