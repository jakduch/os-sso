<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 */

use OPNsense\SSO\Protocol\SamlProtocol;

T::group('SAML: a response is only accepted from the browser that asked for it');

$id = 'ONELOGIN_0123456789abcdef';
$name = SamlProtocol::bindingCookie($id);
truthy(preg_match('/^os_sso_saml_[0-9a-f]{16}$/', $name) === 1, 'one cookie per request, with a name PHP keeps as is');
truthy($name !== SamlProtocol::bindingCookie('ONELOGIN_other'), 'two logins in flight do not share it');

$value = bin2hex(random_bytes(32));
$state = ['provider' => 'idp', 'bind' => hash('sha256', $value)];
$refused = function (array $cookies) use ($id, $state): bool {
    try {
        SamlProtocol::assertSameBrowser($id, $state, $cookies);
        return false;
    } catch (\RuntimeException $e) {
        return true;
    }
};
falsy($refused([$name => $value]), 'the browser holding the cookie is accepted');
truthy($refused([]), 'a browser without it is refused');
truthy($refused([$name => 'x' . $value]), 'a wrong value is refused');
truthy($refused([SamlProtocol::bindingCookie('ONELOGIN_other') => $value]), 'another login\'s cookie is refused');
SamlProtocol::assertSameBrowser($id, ['provider' => 'idp'], []);
SamlProtocol::assertSameBrowser($id, ['provider' => 'idp', 'bind' => ''], []);
T::ok('a login bound to nothing (plain-HTTP GUI, or started before the upgrade) is not refused');

T::group('SAML: fork assertion lifetime and marker compatibility');

if (!stateDirUsable()) {
    T::skip('the group', 'needs a writable /var/db/os-sso');
} else {
    $saml = new SamlProtocol(['provider_name' => 'kc', 'base_url' => 'https://fw.example']);
    $guard = new ReflectionMethod($saml, 'guardAssertionReplay');
    $sweep = new ReflectionMethod($saml, 'sweepStale');
    $dir = (new ReflectionMethod(SamlProtocol::class, 'stateDir'))->invoke(null);
    $id = '_lifetime-policy-' . bin2hex(random_bytes(8));
    $legacy = $dir . '/seen-' . hash('sha256', $id . '-legacy') . '.json';
    $marker = $dir . '/seen-' . hash('sha256', $id) . '.json';
    try {
        throws(fn() => $guard->invoke($saml, $id, 0), 'no bounded SubjectConfirmation lifetime', 'an undetermined lifetime is refused');
        falsy(is_file($marker), 'an undetermined lifetime does not write a marker');
        $expires = time() + 3600;
        $guard->invoke($saml, $id, $expires);
        $data = json_decode((string) file_get_contents($marker), true);
        truthy(($data['expires_at'] ?? 0) >= $expires, 'the persisted marker covers the confirmation lifetime');
        file_put_contents($legacy, '{}');
        touch($legacy, time() - 3600);
        $sweep->invoke($saml);
        truthy(is_file($legacy), 'cleanup leaves a legacy marker with no known expiry in place');
    } finally {
        if (is_file($marker)) {
            unlink($marker);
        }
        if (is_file($legacy)) {
            unlink($legacy);
        }
    }
}
