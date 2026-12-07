<?php

/*
 * Copyright (C) 2026 os-notifications contributors
 * All rights reserved. BSD 2-Clause license, see LICENSE.
 */

function notifications_enabled()
{
    $mdl = new \OPNsense\Notifications\Notifications();
    return (string)$mdl->general->enabled == '1';
}

/* Lists the monitor under System > Diagnostics > Services and on the dashboard. */
function notifications_services()
{
    $services = [];
    if (notifications_enabled()) {
        $services[] = [
            'description' => gettext('Event notifications'),
            'configd' => [
                'restart' => ['notifications restart'],
                'start' => ['notifications start'],
                'stop' => ['notifications stop'],
            ],
            'pidfile' => '/var/run/notifications.pid',
            'name' => 'notifications',
        ];
    }
    return $services;
}
