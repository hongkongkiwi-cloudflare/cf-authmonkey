<?php

/**
 * Copyright (C) 2026 Andy
 * BSD-2-Clause
 */

namespace OPNsense\AuthMonkey;

use OPNsense\Base\IndexController as BaseIndexController;

class IndexController extends BaseIndexController
{
    public function indexAction()
    {
        $this->view->generalForm = $this->getForm("general");
    }
}
