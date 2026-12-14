<?php

/**
 * Copyright (C) 2026 Andy
 * BSD-2-Clause
 */

namespace OPNsense\AuthMonkey\Api;

use OPNsense\Core\Backend;

class ServiceController extends \OPNsense\Base\ApiControllerBase
{
    public function statusAction()
    {
        $backend = new Backend();
        $status = trim((string)$backend->configdRun("authmonkey status"));
        return ["status" => $status === "running" ? "running" : "stopped"];
    }

    public function startAction()
    {
        $backend = new Backend();
        return ["result" => trim((string)$backend->configdRun("authmonkey start"))];
    }

    public function stopAction()
    {
        $backend = new Backend();
        return ["result" => trim((string)$backend->configdRun("authmonkey stop"))];
    }

    public function restartAction()
    {
        $backend = new Backend();
        return ["result" => trim((string)$backend->configdRun("authmonkey restart"))];
    }

    public function reconfigureAction()
    {
        $this->sessionClose();
        $backend = new Backend();
        $backend->configdRun("template reload OPNsense/AuthMonkey");
        $out = trim((string)$backend->configdRun("authmonkey reconfigure"));
        return ["result" => str_contains($out, "reconfigured") ? "ok" : "failed", "output" => $out];
    }
}
