<?php

/*
 * Copyright (C) 2026 os-notifications contributors
 * All rights reserved. BSD 2-Clause license, see LICENSE.
 */

namespace OPNsense\Notifications\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\Core\Backend;

/**
 * Test sends, history and monitor status. All work is done by notifyctl.py through configd;
 * it always answers with JSON that has an "ok" field.
 */
class ToolsController extends ApiControllerBase
{
    private function run($action, $params = [])
    {
        $out = trim((new Backend())->configdpRun('notifications ' . $action, $params));
        $data = json_decode($out, true);
        if (!is_array($data)) {
            return ['ok' => false, 'error' => 'invalid response from backend', 'raw' => substr($out, 0, 500)];
        }
        return $data;
    }

    private function requirePost()
    {
        return $this->request->isPost() ? null : ['ok' => false, 'error' => 'must be called via POST'];
    }

    public function testAction()
    {
        if (($err = $this->requirePost()) !== null) {
            return $err;
        }
        $channel = $this->request->getPost('channel', null, 'all');
        if (!in_array($channel, ['all', 'email', 'telegram', 'ntfy', 'webhook'], true)) {
            return ['ok' => false, 'error' => 'unknown channel'];
        }
        return $this->run('test', [$channel]);
    }

    public function historyAction()
    {
        $limit = (int)$this->request->get('limit', null, 200);
        return $this->run('history', [(string)max(1, min(1000, $limit))]);
    }

    public function clearHistoryAction()
    {
        return $this->requirePost() ?? $this->run('clear-history');
    }

    public function statusAction()
    {
        return $this->run('daemon-status');
    }

    /* Plugin self-update: the check only contacts GitHub when called, the update needs POST. */
    public function pluginCheckAction()
    {
        return $this->run('plugin-check');
    }

    public function pluginUpdateAction()
    {
        return $this->requirePost() ?? $this->run('plugin-update');
    }
}
