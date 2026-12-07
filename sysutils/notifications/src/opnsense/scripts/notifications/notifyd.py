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
from channels import dispatch  # noqa: E402

try:
    import syslog
except ImportError:  # not on FreeBSD (tests)
    syslog = None

POLL = 1.0
GATEWAY_INTERVAL = 30
STATUS_INTERVAL = 30


def log(priority, text):
    if syslog:
        syslog.syslog(priority, text)
    else:
        print(text, file=sys.stderr)


class Monitor:
    def __init__(self):
        self.stop = threading.Event()
        self.reload = threading.Event()
        self.queue = queue.Queue(maxsize=500)
        self.cfg = common.load_config()
        self.processor = events.Processor(self.cfg)
        self.config_watch = events.ConfigWatcher(common.CONFIG_XML)
        self.gateways = events.GatewayWatcher()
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
        log(syslog.LOG_INFO if syslog else 6, 'notifications: settings reloaded')

    # ------------------------------------------------------------- sending
    def emit(self, event):
        if event is None:
            return
        try:
            self.queue.put_nowait(event)
        except queue.Full:
            self.dropped += 1

    def sender(self):
        while not self.stop.is_set():
            try:
                event = self.queue.get(timeout=1)
            except queue.Empty:
                continue
            results = dispatch(self.cfg, event)
            common.append_history(event, results)
            self.sent += 1
            self.last_event = event['time']
            for channel, result in results.items():
                if result != 'ok':
                    log(syslog.LOG_WARNING if syslog else 4,
                        'notifications: %s failed for "%s": %s' % (channel, event['title'], result))

    # --------------------------------------------------------------- status
    def write_status(self):
        files = [{'path': p, 'ok': t.fh is not None, 'error': t.error} for p, t in sorted(self.tails.items())]
        common.write_json(common.STATUS_FILE, {
            'pid': os.getpid(), 'started': self.started, 'updated': time.time(), 'files': files,
            'sent': self.sent, 'dropped': self.dropped, 'queued': self.queue.qsize(), 'last_event': self.last_event,
            'gateway_error': self.gateways.error, 'rule_errors': self.processor.rule_errors,
            'version': common.installed_version(),
        })

    def check_boot(self):
        state = common.read_json(common.STATE_FILE, {}) or {}
        boot = events.boot_time()
        event = events.boot_event(boot, state.get('boot_announced'))
        if boot is not None:
            state['boot_announced'] = boot
            common.write_json(common.STATE_FILE, state)
        if event:
            self.emit(self.processor.system_event(event))

    # ----------------------------------------------------------------- loop
    def run(self):
        threading.Thread(target=self.sender, name='sender', daemon=True).start()
        self.check_boot()
        self.gateways.poll()                    # remember the starting state, no alerts
        next_gw = time.time() + GATEWAY_INTERVAL
        next_status = 0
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
            if now >= next_status:
                next_status = now + STATUS_INTERVAL
                self.write_status()
                common.trim_history()
            self.stop.wait(POLL)
        # give queued notifications a moment to go out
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
    log(syslog.LOG_INFO if syslog else 6, 'notifications: monitor started, watching %s'
        % ', '.join(sorted(monitor.tails)))
    monitor.run()
    log(syslog.LOG_INFO if syslog else 6, 'notifications: monitor stopped')
    return 0


if __name__ == '__main__':
    sys.exit(main())
