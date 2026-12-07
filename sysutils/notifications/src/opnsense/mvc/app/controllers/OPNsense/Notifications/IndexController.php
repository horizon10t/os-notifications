<?php

/*
 * Copyright (C) 2026 os-notifications contributors
 * All rights reserved. BSD 2-Clause license, see LICENSE.
 */

namespace OPNsense\Notifications;

class IndexController extends \OPNsense\Base\IndexController
{
    public function indexAction()
    {
        foreach (['general', 'events', 'email', 'telegram', 'ntfy', 'webhook', 'rule'] as $name) {
            $this->view->{$name . 'Form'} = $this->getForm($name);
        }
        $this->view->pick('OPNsense/Notifications/index');
    }
}
