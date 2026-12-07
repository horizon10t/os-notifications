<?php

/*
 * Copyright (C) 2026 os-notifications contributors
 * All rights reserved. BSD 2-Clause license, see LICENSE.
 */

namespace OPNsense\Notifications\Api;

use OPNsense\Base\ApiMutableServiceControllerBase;

class ServiceController extends ApiMutableServiceControllerBase
{
    protected static $internalServiceClass = '\OPNsense\Notifications\Notifications';
    protected static $internalServiceTemplate = 'OPNsense/Notifications';
    protected static $internalServiceEnabled = 'general.enabled';
    protected static $internalServiceName = 'notifications';
}
