<?php

/**
 * Plugin registration for the AuthMonkey identity provider.
 */

function authmonkey_enabled()
{
    $model = new \OPNsense\AuthMonkey\General();
    return (string)$model->enabled === '1';
}

function authmonkey_syslog()
{
    return [
        'authmonkey' => [
            'facility' => ['authmonkey'],
        ],
    ];
}

function authmonkey_services()
{
    if (!authmonkey_enabled()) {
        return [];
    }
    return [
        [
            'description' => gettext('AuthMonkey Identity Provider (forward-auth SSO)'),
            'configd' => [
                'restart' => ['authmonkey restart'],
                'start' => ['authmonkey start'],
                'stop' => ['authmonkey stop'],
            ],
            'name' => 'authmonkey',
            'pidfile' => '/var/run/os_authmonkey.pid',
        ],
    ];
}
