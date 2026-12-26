<?php

declare(strict_types=1);

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 */

use OPNsense\SSO\OpenVpnIntegration;

const VPN_UUID_A = '11111111-1111-4111-8111-111111111111';
const VPN_UUID_B = '22222222-2222-4222-8222-222222222222';


/**
 * @param array<int, array<string, string>> $profiles
 * @param array<int, array<string, string>> $instances
 */
function vpnTree(array $profiles, array $instances): SimpleXMLElement
{
	$xml = '<opnsense><OPNsense><SSO><settings><vpn><profiles/></vpn></settings></SSO>'
		. '<OpenVPN><Instances/></OpenVPN></OPNsense></opnsense>';
	$root = new SimpleXMLElement($xml);
	foreach ($profiles as $profile) {
		$node = $root->OPNsense->SSO->settings->vpn->profiles->addChild('profile');
		foreach ($profile as $key => $value) {
			$node->addChild($key, htmlspecialchars($value, ENT_XML1));
		}
	}
	foreach ($instances as $instance) {
		$node = $root->OPNsense->OpenVPN->Instances->addChild('Instance');
		$node->addAttribute('uuid', $instance['uuid']);
		foreach (array_diff_key($instance, ['uuid' => true]) as $key => $value) {
			$node->addChild($key, htmlspecialchars($value, ENT_XML1));
		}
	}

	return $root;
}


/** @return string[] */
function vpnFlags(SimpleXMLElement $root, string $uuid): array
{
	foreach ($root->OPNsense->OpenVPN->Instances->Instance as $instance) {
		if ((string)$instance->attributes()['uuid'] === $uuid) {
			$value = trim((string)($instance->various_flags ?? ''));
			return $value === '' ? [] : explode(',', $value);
		}
	}

	return [];
}


function vpnProfile(string $name, string $uuid = VPN_UUID_A, string $enabled = '1'): array
{
	return ['enabled' => $enabled, 'name' => $name, 'openvpn_instance' => $uuid];
}


function vpnInstance(
	string $uuid,
	string $flags = 'float',
	string $authmode = '',
	string $enabled = '1',
	string $role = 'server',
): array {
	return [
		'uuid' => $uuid,
		'enabled' => $enabled,
		'role' => $role,
		'authmode' => $authmode,
		'various_flags' => $flags,
	];
}


T::group('OpenVpnIntegration: managed directives');

$tree = vpnTree([vpnProfile('staff')], [vpnInstance(VPN_UUID_A)]);
$result = OpenVpnIntegration::reconcile($tree);
truthy($result['changed'], 'the first reconciliation changes config.xml');
eq(
	[
		'float',
		'auth-user-pass-verify "' . OpenVpnIntegration::HOOK . ' staff" via-file',
		'auth-user-pass-optional',
	],
	vpnFlags($tree, VPN_UUID_A),
	'it preserves native flags and appends the two managed directives',
);
eq('staff', $result['instances'][VPN_UUID_A]['profile'], 'the result names the managed profile');
eq([], $result['errors'], 'a valid selection has no reconciliation errors');

$second = OpenVpnIntegration::reconcile($tree);
falsy($second['changed'], 'reconciliation is idempotent');
eq(3, count(vpnFlags($tree, VPN_UUID_A)), 'it never duplicates directives');

$tree = vpnTree(
	[vpnProfile('staff', VPN_UUID_A . ',' . VPN_UUID_B)],
	[vpnInstance(VPN_UUID_A), vpnInstance(VPN_UUID_B, 'client-to-client')],
);
$result = OpenVpnIntegration::reconcile($tree);
eq('staff', $result['instances'][VPN_UUID_A]['profile'], 'the first selected instance uses the shared profile');
eq('staff', $result['instances'][VPN_UUID_B]['profile'], 'the second selected instance uses the shared profile');
eq(3, count(vpnFlags($tree, VPN_UUID_A)), 'the first selected instance receives the managed directives');
eq(3, count(vpnFlags($tree, VPN_UUID_B)), 'the second selected instance receives the managed directives');

T::group('OpenVpnIntegration: moving and disabling profiles');

$owned = 'auth-user-pass-verify "' . OpenVpnIntegration::HOOK . ' staff" via-file,auth-user-pass-optional';
$tree = vpnTree(
	[vpnProfile('staff', VPN_UUID_B)],
	[vpnInstance(VPN_UUID_A, "float,{$owned}"), vpnInstance(VPN_UUID_B, 'client-to-client')],
);
$result = OpenVpnIntegration::reconcile($tree);
eq(3, count(vpnFlags($tree, VPN_UUID_A)), 'moving a profile leaves its old instance refusing logins, not open to a certificate alone');
eq([VPN_UUID_A], $result['held'], 'and says so');
eq(
	[
		'client-to-client',
		'auth-user-pass-verify "' . OpenVpnIntegration::HOOK . ' staff" via-file',
		'auth-user-pass-optional',
	],
	vpnFlags($tree, VPN_UUID_B),
	'and adds them to the new instance',
);

$tree = vpnTree([vpnProfile('staff', VPN_UUID_A, '0')], [vpnInstance(VPN_UUID_A, $owned)]);
$result = OpenVpnIntegration::reconcile($tree);
$heldHook = 'auth-user-pass-verify "' . OpenVpnIntegration::HOOK . ' ' . OpenVpnIntegration::HELD_PROFILE . '" via-file,auth-user-pass-optional';
eq($heldHook, implode(',', vpnFlags($tree, VPN_UUID_A)), 'disabling replaces the hook by a dedicated rejecting profile');
truthy($result['changed'], 'the new held directive is saved');
eq(OpenVpnIntegration::HELD_PROFILE, $result['guard'][VPN_UUID_A]['profile'], 'held instance is always supervised');
falsy(OpenVpnIntegration::reconcile($tree)['changed'], 'the held directive is idempotent');
eq([], $result['instances'], 'a disabled profile is absent from the managed instance list');
eq([VPN_UUID_A], $result['held'], 'and its instance is reported as held');

$tree = vpnTree([], [vpnInstance(VPN_UUID_A, "float,{$owned}")]);
eq([VPN_UUID_A], OpenVpnIntegration::reconcile($tree)['held'], 'so is one whose profile was deleted');

$tree = vpnTree([], [vpnInstance(VPN_UUID_A, "float,{$owned}", 'Local Database')]);
$result = OpenVpnIntegration::reconcile($tree);
eq(['float'], vpnFlags($tree, VPN_UUID_A), 'once core authenticates the instance, the directives go');
eq([], $result['held'], 'and nothing is held');

$tree = vpnTree([vpnProfile('contractors')], [vpnInstance(VPN_UUID_A, $owned)]);
$result = OpenVpnIntegration::reconcile($tree);
truthy(str_contains(vpnFlags($tree, VPN_UUID_A)[0], ' contractors"'), 'another profile takes a held instance over');
eq([], $result['held'], 'which is then managed again');

$tree = vpnTree([vpnProfile('draft', VPN_UUID_A, '0')], [vpnInstance(VPN_UUID_A)]);
$result = OpenVpnIntegration::reconcile($tree);
eq([['float'], []], [vpnFlags($tree, VPN_UUID_A), $result['held']], 'a profile never applied touches nothing');

T::group('OpenVpnIntegration: refusing ambiguous or unsafe ownership');

$tree = vpnTree(
	[vpnProfile('staff'), vpnProfile('contractors')],
	[vpnInstance(VPN_UUID_A)],
);
$result = OpenVpnIntegration::reconcile($tree);
truthy(
	str_contains(implode('\n', $result['errors']), 'selected by both'),
	'one OpenVPN instance cannot belong to two enabled profiles',
);
eq(['float'], vpnFlags($tree, VPN_UUID_A), 'an ambiguous instance is left untouched');

$tree = vpnTree(
	[
		vpnProfile('staff', VPN_UUID_A . ',' . VPN_UUID_B),
		vpnProfile('contractors', VPN_UUID_B),
	],
	[vpnInstance(VPN_UUID_A), vpnInstance(VPN_UUID_B)],
);
$result = OpenVpnIntegration::reconcile($tree);
truthy(
	str_contains(implode('\n', $result['errors']), 'selected by both'),
	'an instance in a multi-selection cannot belong to a second enabled profile',
);
eq(3, count(vpnFlags($tree, VPN_UUID_A)), 'the independent valid instance is still reconciled');
eq(['float'], vpnFlags($tree, VPN_UUID_B), 'only the ambiguous instance is skipped');

$tree = vpnTree([vpnProfile('staff')], [vpnInstance(VPN_UUID_A, 'float', 'Local Database')]);
$result = OpenVpnIntegration::reconcile($tree);
truthy(
	str_contains(implode('\n', $result['errors']), 'already has Authentication configured'),
	'core password authentication cannot run alongside web-auth',
);

$tree = vpnTree([vpnProfile('staff')], [vpnInstance(VPN_UUID_A, 'float', '', '0')]);
$result = OpenVpnIntegration::reconcile($tree);
truthy(
	str_contains(implode('\n', $result['errors']), 'is disabled'),
	'a disabled instance cannot be managed',
);

$tree = vpnTree(
	[vpnProfile('staff'), vpnProfile('contractors', VPN_UUID_B)],
	[vpnInstance(VPN_UUID_A, 'float', '', '0'), vpnInstance(VPN_UUID_B)],
);
$result = OpenVpnIntegration::reconcile($tree);
truthy(str_contains(implode('\n', $result['errors']), 'is disabled'), 'the disabled instance is reported');
eq(['float'], vpnFlags($tree, VPN_UUID_A), 'the disabled instance is left untouched');
eq(3, count(vpnFlags($tree, VPN_UUID_B)), 'a disabled instance does not block another profile');

$tree = vpnTree([vpnProfile('staff')], [vpnInstance(VPN_UUID_A, 'float', '', '1', 'client')]);
$result = OpenVpnIntegration::reconcile($tree);
truthy(
	str_contains(implode('\n', $result['errors']), 'is not a server'),
	'an OpenVPN client instance cannot be managed',
);

$tree = vpnTree([vpnProfile('staff', VPN_UUID_B)], [vpnInstance(VPN_UUID_A)]);
$result = OpenVpnIntegration::reconcile($tree);
truthy(
	str_contains(implode('\n', $result['errors']), 'does not exist'),
	'a missing selected instance is refused',
);

T::group('OpenVpnIntegration: backwards compatible manual profiles');

$tree = vpnTree([vpnProfile('legacy', '')], [vpnInstance(VPN_UUID_A, 'float')]);
$result = OpenVpnIntegration::reconcile($tree);
falsy($result['changed'], 'a legacy profile without an instance keeps manual wiring untouched');
eq([], $result['instances'], 'a legacy manual profile is not guarded as managed');

T::group('OpenVpnIntegration: guard manifest serialization');

$manifestPath = tempnam(sys_get_temp_dir(), 'os-sso-manifest-');
if ($manifestPath === false) {
	T::skip('an empty manifest uses a JSON object for instances', 'cannot create a temporary file');
} else {
	try {
		$writer = new ReflectionMethod(OpenVpnIntegration::class, 'writeManifest');
		$writer->invoke(null, [], $manifestPath);
		$manifest = json_decode((string)file_get_contents($manifestPath));
		truthy(
			is_object($manifest?->instances ?? null),
			'an empty manifest uses a JSON object for instances',
		);
		eq([], get_object_vars($manifest->instances), 'the empty instance map has no entries');
	} finally {
		unlink($manifestPath);
	}
}

T::group('OpenVpnIntegration: invalid selections remain in the guard manifest');

if (!stateDirUsable()) {
	T::skip('partial reconciliation publishes every selected instance', 'state directory unavailable');
} else {
	$tree = vpnTree(
		[vpnProfile('staff'), vpnProfile('contractors', VPN_UUID_B), vpnProfile('conflict', VPN_UUID_B)],
		[vpnInstance(VPN_UUID_A), vpnInstance(VPN_UUID_B)],
	);
	\OPNsense\Core\Config::useTree($tree);
	$manifestPath = tempnam(sys_get_temp_dir(), 'os-sso-partial-manifest-');
	try {
		$result = OpenVpnIntegration::synchronize($manifestPath);
		$manifest = json_decode((string)file_get_contents($manifestPath), true);
		truthy($result['changed'], 'the independent valid instance is reconciled');
		truthy($result['errors'] !== [], 'the conflicting selection is reported');
		eq('staff', $manifest['instances'][VPN_UUID_A]['profile'], 'the valid instance remains guarded');
		eq('1', $manifest['instances'][VPN_UUID_B]['blocked'], 'the conflicting instance is guarded and cannot be restarted by the supervisor');
		eq(['float'], vpnFlags($tree, VPN_UUID_B), 'the conflicting instance remains untouched');
	} finally {
		unlink($manifestPath);
	}
}

T::group('OpenVpnIntegration: authentication tokens cannot bypass revocation');
foreach (['0', '3600'] as $tokenLifetime) {
	$instance = vpnInstance(VPN_UUID_A) + ['auth-gen-token' => $tokenLifetime];
	$tree = vpnTree([vpnProfile('staff')], [$instance]);
	$result = OpenVpnIntegration::reconcile($tree);
	eq([], $result['instances'], 'token-enabled instances are not authorized, lifetime=' . $tokenLifetime);
	truthy(str_contains(implode(' ', $result['errors']), 'bypasses SSO revocation'), 'the configuration error explains the revocation bypass');
}
$tree = vpnTree([vpnProfile('staff')], [vpnInstance(VPN_UUID_A, 'auth-gen-token 3600')]);
$result = OpenVpnIntegration::reconcile($tree);
eq([], $result['instances'], 'a custom token directive is rejected too');
if (stateDirUsable()) {
	\OPNsense\Core\Config::useTree($tree);
	$manifestPath = tempnam(sys_get_temp_dir(), 'os-sso-token-manifest-');
	try {
		OpenVpnIntegration::synchronize($manifestPath);
		$manifest = json_decode((string)file_get_contents($manifestPath), true);
		eq('1', $manifest['instances'][VPN_UUID_A]['blocked'], 'a token-enabled instance remains in the guard manifest as blocked');
	} finally {
		unlink($manifestPath);
	}
}

T::group('OpenVPN hook: pending logins outlive the shortest profile');

// Every profile shares the hook's state directory, so the sweep has to wait for the
// longest timeout the GUI allows, whichever profile happens to run it.
$hook = (string)file_get_contents(__DIR__ . '/../../src/opnsense/scripts/OPNsense/SSO/auth-user-pass-verify.sh');
$model = (string)file_get_contents(__DIR__ . '/../../src/opnsense/mvc/app/models/OPNsense/SSO/Settings.xml');
preg_match('/^SWEEP_AFTER=(\d+)$/m', $hook, $sweep);
preg_match('#<timeout type="IntegerField">.*?<MaximumValue>(\d+)</MaximumValue>#s', $model, $max);
truthy(isset($sweep[1], $max[1]) && (int)$sweep[1] >= (int)$max[1], 'the sweep waits at least the longest timeout a profile may set');
falsy(str_contains($hook, '-mmin "+$((TIMEOUT'), 'and not the current profile\'s');

T::group('OpenVpnIntegration: a core form save cannot remove held authentication');
$tree = vpnTree([vpnProfile('staff', VPN_UUID_A, '0')], [vpnInstance(VPN_UUID_A)]);
$result = OpenVpnIntegration::reconcile($tree, [VPN_UUID_A => ['profile' => 'staff']]);
eq([VPN_UUID_A], $result['held'], 'the prior manifest remembers the managed instance');
truthy(str_contains(implode(',', vpnFlags($tree, VPN_UUID_A)), OpenVpnIntegration::HELD_PROFILE), 'the rejecting hook is restored after a form save');
eq(OpenVpnIntegration::HELD_PROFILE, $result['guard'][VPN_UUID_A]['profile'], 'held instance remains in the guard');
$tree = vpnTree([], [vpnInstance(VPN_UUID_A) + ['auth-gen-token' => '0']]);
$result = OpenVpnIntegration::reconcile($tree, [VPN_UUID_A => ['profile' => 'staff']]);
eq('1', $result['guard'][VPN_UUID_A]['blocked'], 'held instance cannot restart with native auth tokens');
$tree = vpnTree([], [vpnInstance(VPN_UUID_A, 'float', 'Local Database')]);
$result = OpenVpnIntegration::reconcile($tree, [VPN_UUID_A => ['profile' => 'staff']]);
eq([], $result['guard'], 'explicit native authentication releases the guard ownership');
