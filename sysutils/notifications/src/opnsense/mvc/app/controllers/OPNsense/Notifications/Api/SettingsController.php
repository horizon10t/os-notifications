<?php

/*
 * Copyright (C) 2026 os-notifications contributors
 * All rights reserved. BSD 2-Clause license, see LICENSE.
 */

namespace OPNsense\Notifications\Api;

use OPNsense\Base\ApiMutableModelControllerBase;

class SettingsController extends ApiMutableModelControllerBase
{
    protected static $internalModelClass = '\OPNsense\Notifications\Notifications';
    protected static $internalModelName = 'notifications';

    /* custom log rules (grid) */
    public function searchRuleAction()
    {
        return $this->searchBase('rules.rule', ['enabled', 'description', 'logfile', 'pattern', 'severity'], 'description');
    }

    public function getRuleAction($uuid = null)
    {
        return $this->getBase('rule', 'rules.rule', $uuid);
    }

    public function addRuleAction()
    {
        return $this->addBase('rule', 'rules.rule');
    }

    public function setRuleAction($uuid)
    {
        return $this->setBase('rule', 'rules.rule', $uuid);
    }

    public function delRuleAction($uuid)
    {
        return $this->delBase('rules.rule', $uuid);
    }

    public function toggleRuleAction($uuid, $enabled = null)
    {
        return $this->toggleBase('rules.rule', $uuid, $enabled);
    }
}
