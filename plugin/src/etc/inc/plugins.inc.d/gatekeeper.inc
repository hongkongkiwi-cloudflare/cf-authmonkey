<?php

/**
 * Plugin registration for the GateKeeper identity provider.
 */

function gatekeeper_enabled()
{
    $model = new \OPNsense\GateKeeper\General();
    return (string)$model->enabled === '1';
}

function gatekeeper_syslog()
{
    return [
        'gatekeeper' => [
            'facility' => ['gatekeeper'],
        ],
    ];
}

function gatekeeper_services()
{
    if (!gatekeeper_enabled()) {
        return [];
    }
    return [
        [
            'description' => gettext('GateKeeper Identity Provider (forward-auth SSO)'),
            'configd' => [
                'restart' => ['gatekeeper restart'],
                'start' => ['gatekeeper start'],
                'stop' => ['gatekeeper stop'],
            ],
            'name' => 'gatekeeper',
            'pidfile' => '/var/run/os_gatekeeper.pid',
        ],
    ];
}
