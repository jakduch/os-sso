<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 */

use OPNsense\Core\Backend;
use OPNsense\Core\Config;
use OPNsense\SSO\SessionRegistry;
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

T::group('VpnAuthorizer: device flow uses the same durable revocation path');
if (stateDirUsable()) {
    SessionRegistry::destroyAll();
    Config::useTree(new SimpleXMLElement('<opnsense><system><user><name>alice</name><uid>2000</uid></user></system></opnsense>'));
    $session = ['issuer' => 'https://idp', 'sub' => 'sub-alice', 'sid' => 's1', 'lifetime' => 600];
    Backend::$responses = ['sso vpn_inspect' => 'ok alice', 'sso vpn_verdict' => 'ok alice'];
    VpnAuthorizer::grant('abc123', 'alice', '203.0.113.7', 'kc', $session);
    $records = SessionRegistry::listActive();
    eq([1, 'alice', 'kc', 'sub-alice'], [count($records), $records[0]['username'], $records[0]['provider'], $records[0]['sub']], 'device flow records one exact client');
    Backend::$calls = [];
    eq(1, SessionRegistry::destroyAll(), 'record is revoked');
    eq([['sso vpn_kill', ['alice']]], Backend::$calls, 'only the exact username is used for revocation');
    Backend::$responses['sso vpn_verdict'] = 'username mismatch';
    throws(fn() => VpnAuthorizer::grant('abc123', 'alice', '203.0.113.7', 'kc', $session), 'username mismatch', 'a refused verdict');
    eq([], SessionRegistry::listActive(), 'acknowledged rollback leaves no record');
    Backend::$responses = [];
    $dir = \OPNsense\SSO\StateDir::path('sessions');
    rename($dir, $dir . '.aside');
    file_put_contents($dir, '');
    try {
        Backend::$calls = [];
        throws(fn() => VpnAuthorizer::grant('abc123', 'alice', '203.0.113.7', 'kc', $session), 'could not be recorded', 'unrecordable tunnel refused');
        $positive = array_filter(Backend::$calls, fn($c) => $c[0] === 'sso vpn_verdict' && ($c[1][1] ?? '') === '1');
        eq([], array_values($positive), 'no positive verdict without a record');
    } finally {
        unlink($dir);
        rename($dir . '.aside', $dir);
    }
}
