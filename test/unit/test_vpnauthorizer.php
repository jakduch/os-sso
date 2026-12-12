<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 */

use OPNsense\Core\Backend;
use OPNsense\Core\Config;
use OPNsense\SSO\VpnAuthorizer;

T::group('VpnAuthorizer: the verdict names the provider the login was completed at');

$params = ['def01', '1', '203.0.113.7', 'alice', hash('sha256', 'Corp IdP')];
if (!stateDirUsable()) {
    T::skip('VPN grant and verdict', 'needs a writable state directory');
} else {
    Config::useTree(new SimpleXMLElement('<opnsense><system><user><name>alice</name><uid>2000</uid></user></system></opnsense>'));
    $previousResponses = Backend::$responses;
    Backend::$responses = [
        'sso vpn_inspect' => 'ok alice',
        'sso vpn_verdict' => 'ok alice',
    ];
    try {
        eq('alice', VpnAuthorizer::authorize('ABCdef01', 'alice', '203.0.113.7', 'Corp IdP'), 'returns the inspected client name');
        eq(['sso vpn_inspect', ['def01', '203.0.113.7', 'alice', hash('sha256', 'Corp IdP')]], Backend::$calls[0], 'inspect names the verified provider');
        eq(['sso vpn_verdict', $params], Backend::$calls[1], 'verdict names the same provider after grant persistence');
    } finally {
        Backend::$responses = $previousResponses;
    }
}
eq(
    hash('sha256', 'its provider'),
    VpnAuthorizer::providerSum("it's provider"),
    'hashed as vpn.conf holds it, single quotes dropped'
);

if (stateDirUsable()) {
    throws(fn() => VpnAuthorizer::authorize('', 'alice', '203.0.113.7', 'Corp IdP'), 'invalid VPN session', 'an empty session id is refused before configd');
}

T::group('configd: every sso action is called with the parameters its definition takes');

// configd refuses a call whose argument count differs from the action's "parameters:"
// line ("Parameter mismatch") -- which a unit test calling the script directly never
// sees, and which broke every VPN login once the verdict grew a fifth argument.
// Read the way configd does, not as an INI file: its values are not quoted.
$conf = [];
$section = '';
foreach (file(__DIR__ . '/../../src/opnsense/service/conf/actions.d/actions_sso.conf') as $line) {
    if (preg_match('/^\[([^\]]+)\]/', $line, $m)) {
        $section = $m[1];
    } elseif ($section !== '' && preg_match('/^parameters:(.*)$/', trim($line), $m)) {
        $conf[$section] = $m[1];
    }
}
$takes = fn(string $action) => substr_count($conf[$action] ?? '', '%s');
eq(count($params), $takes('vpn_verdict'), 'vpn_verdict: as many as VpnAuthorizer passes');
eq(4, $takes('vpn_inspect'), 'vpn_inspect: as many as VpnAuthorizer passes');
