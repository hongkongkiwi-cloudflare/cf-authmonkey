<?php

/**
 * Copyright (C) 2026 Andy
 * BSD-2-Clause
 */

namespace OPNsense\AuthMonkey\Api;

use OPNsense\AuthMonkey\General;

class GeneralController extends \OPNsense\Base\ApiControllerBase
{
    public function getAction()
    {
        $mdl = new General();
        return ["general" => $mdl->getNodes()];
    }

    public function setAction()
    {
        $result = ["result" => "failed"];
        if ($this->request->isPost() && $this->request->hasPost("general")) {
            $mdl = new General();
            $mdl->setNodes($this->request->getPost("general"));
            $validations = $mdl->performValidation();
            if (count($validations) === 0) {
                $mdl->serializeToConfig();
                $mdl->save();
                $result = ["result" => "saved"];
            } else {
                $messages = [];
                foreach ($validations as $field => $message) {
                    $messages[] = (string)$message;
                }
                $result = ["result" => "failed", "validations" => $messages];
            }
        }
        return $result;
    }
}
