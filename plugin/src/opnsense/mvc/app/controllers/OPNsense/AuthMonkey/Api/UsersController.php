<?php

/**
 * Copyright (C) 2026 Andy
 * BSD-2-Clause
 */

namespace OPNsense\AuthMonkey\Api;

use OPNsense\Core\Backend;

class UsersController extends \OPNsense\Base\ApiControllerBase
{
    /**
     * Row list for the grid.
     */
    public function searchAction()
    {
        $this->sessionClose();
        $backend = new Backend();
        $raw = trim((string)$backend->configdRun("authmonkey userlist"));
        $rows = json_decode($raw, true);
        return ["rows" => is_array($rows) ? $rows : []];
    }

    public function addAction()
    {
        if (!$this->request->isPost()) {
            return ["result" => "failed"];
        }
        $username = trim((string)$this->request->getPost("username", "string", ""));
        $groups = trim((string)$this->request->getPost("groups", "string", ""));
        $password = (string)$this->request->getPost("password", "string", "");
        $display = trim((string)$this->request->getPost("display", "string", ""));
        if (!preg_match('/^[a-z0-9][a-z0-9._-]{0,63}$/', $username)) {
            return ["result" => "failed", "validations" => ["username" => "1-64 chars of a-z0-9._-"]];
        }
        if (strlen($password) < 8) {
            return ["result" => "failed", "validations" => ["password" => "at least 8 characters"]];
        }
        $pwfile = $this->writeSecret($password);
        $backend = new Backend();
        $displayArg = $display === "" ? "-" : $display;
        $out = trim((string)$backend->configdRun("authmonkey useradd", [$username, $groups, $pwfile, $displayArg]));
        @unlink($pwfile);
        if (str_contains($out, "created user")) {
            return ["result" => "saved"];
        }
        return ["result" => "failed", "output" => $out];
    }

    public function delAction()
    {
        if (!$this->request->isPost()) {
            return ["result" => "failed"];
        }
        $username = trim((string)$this->request->getPost("username", "string", ""));
        if ($username === "") {
            return ["result" => "failed"];
        }
        $backend = new Backend();
        $out = trim((string)$backend->configdRun("authmonkey userdel", [$username]));
        if (str_contains($out, "deleted user")) {
            return ["result" => "saved"];
        }
        return ["result" => "failed", "output" => $out];
    }

    public function passwordAction()
    {
        if (!$this->request->isPost()) {
            return ["result" => "failed"];
        }
        $username = trim((string)$this->request->getPost("username", "string", ""));
        $password = (string)$this->request->getPost("password", "string", "");
        if ($username === "" || strlen($password) < 8) {
            return ["result" => "failed", "validations" => ["password" => "at least 8 characters"]];
        }
        $pwfile = $this->writeSecret($password);
        $backend = new Backend();
        $out = trim((string)$backend->configdRun("authmonkey userpasswd", [$username, $pwfile]));
        @unlink($pwfile);
        if (str_contains($out, "password updated")) {
            return ["result" => "saved"];
        }
        return ["result" => "failed", "output" => $out];
    }

    public function toggleAction()
    {
        if (!$this->request->isPost()) {
            return ["result" => "failed"];
        }
        $username = trim((string)$this->request->getPost("username", "string", ""));
        $enabled = (string)$this->request->getPost("enabled", "string", "") === "1" ? "on" : "off";
        if ($username === "") {
            return ["result" => "failed"];
        }
        $backend = new Backend();
        $out = trim((string)$backend->configdRun("authmonkey userenable", [$username, $enabled]));
        if (str_contains($out, "enabled") || str_contains($out, "disabled")) {
            return ["result" => "saved"];
        }
        return ["result" => "failed", "output" => $out];
    }

    public function unlockAction()
    {
        return $this->userCommandAction("authmonkey userunlock", "unlocked");
    }

    public function mfaResetAction()
    {
        return $this->userCommandAction("authmonkey usermfareset", "reset MFA");
    }

    public function revokeSessionsAction()
    {
        return $this->userCommandAction("authmonkey usersessionsrevoke", "revoked sessions");
    }

    private function userCommandAction(string $action, string $expect)
    {
        if (!$this->request->isPost()) {
            return ["result" => "failed"];
        }
        $username = trim((string)$this->request->getPost("username", "string", ""));
        if ($username === "") {
            return ["result" => "failed"];
        }
        $backend = new Backend();
        $out = trim((string)$backend->configdRun($action, [$username]));
        if (str_contains($out, $expect)) {
            return ["result" => "saved"];
        }
        return ["result" => "failed", "output" => $out];
    }

    /**
     * Secrets travel to configd through a 0600 temp file, never argv.
     */
    private function writeSecret(string $secret): string
    {
        $path = tempnam(sys_get_temp_dir(), "ampw");
        if ($path === false) {
            throw new \RuntimeException("could not create temporary secret file");
        }
        chmod($path, 0600);
        file_put_contents($path, $secret . "\n");
        return $path;
    }
}
