"""Persistent queue of notifications that could not be sent yet.

Copyright (C) 2026 os-notifications contributors. BSD 2-Clause license, see LICENSE.

A channel that fails with a temporary error (no connection, timeout, server busy) is retried with a
growing delay until it works or the event is older than the configured limit. The queue lives in a
JSON file, so it survives a restart of the monitor or a reboot of the firewall.
"""

import json
import os
import threading

# delay before attempt 2, 3, 4, ... (seconds); the last value repeats
BACKOFF = (60, 120, 300, 600, 900, 1800)
MAX_ITEMS = 200


def backoff(attempts):
    return BACKOFF[min(max(attempts, 1), len(BACKOFF)) - 1]


class RetryQueue:
    def __init__(self, path, max_items=MAX_ITEMS):
        self.path = path
        self.max_items = max_items
        self.lock = threading.Lock()
        self.items = []
        try:
            with open(path) as fh:
                data = json.load(fh)
            self.items = [i for i in data if isinstance(i, dict) and i.get('event') and i.get('channels')]
        except (OSError, ValueError):
            pass

    def __len__(self):
        return len(self.items)

    def save(self):
        try:
            os.makedirs(os.path.dirname(self.path) or '.', exist_ok=True)
            tmp = self.path + '.tmp'
            with open(tmp, 'w') as fh:
                json.dump(self.items, fh)
            os.replace(tmp, self.path)
        except OSError:
            pass

    def add(self, event, channels, errors, now):
        """Queue `event` for the given channels. Returns events dropped because the queue was full."""
        with self.lock:
            self.items.append({'event': event, 'channels': list(channels), 'attempts': 1,
                               'next': now + backoff(1), 'errors': dict(errors)})
            dropped = []
            while len(self.items) > self.max_items:
                dropped.append(self.items.pop(0))
            self.save()
            return dropped

    def due(self, now):
        with self.lock:
            return [i for i in self.items if i['next'] <= now]

    def done(self, item, still_failing, errors, now):
        """Record the outcome of a retry: reschedule the channels that still fail, or drop the item."""
        with self.lock:
            if item not in self.items:
                return
            if still_failing:
                item['channels'] = list(still_failing)
                item['attempts'] += 1
                item['next'] = now + backoff(item['attempts'])
                item['errors'].update({k: v for k, v in errors.items() if k in still_failing})
            else:
                self.items.remove(item)
            self.save()

    def expire(self, now, max_age):
        """Remove and return items whose event is older than max_age seconds."""
        with self.lock:
            old = [i for i in self.items if now - i['event']['time'] > max_age]
            if old:
                self.items = [i for i in self.items if i not in old]
                self.save()
            return old

    def retry_soon(self, now):
        """Make everything due now (for example when a gateway comes back)."""
        with self.lock:
            changed = False
            for item in self.items:
                if item['next'] > now:
                    item['next'] = now
                    changed = True
            if changed:
                self.save()

    def clear(self):
        with self.lock:
            self.items = []
            self.save()
