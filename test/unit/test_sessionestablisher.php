<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * The account is checked against config.xml as it is on disk when the session opens,
 * not as this request loaded it before the IdP round-trip.
 */

use OPNsense\Core\Config;
use OPNsense\SSO\SessionEstablisher;
use OPNsense\SSO\Test\Tree;

T::group('SessionEstablisher: the account is checked as it stands now');

// A real native PHP session needs a separate process, before any test output.
foreach (['success', 'disabled'] as $mode) {
    $pipes = [];
    $proc = proc_open([PHP_BINARY, dirname(__DIR__) . '/integration/webgui_session.php', $mode],
        [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
    if (!is_resource($proc)) {
        T::ko('native session fixture starts', $mode);
        continue;
    }
    fclose($pipes[0]);
    $data = json_decode(stream_get_contents($pipes[1]), true);
    $error = stream_get_contents($pipes[2]);
    fclose($pipes[1]);
    fclose($pipes[2]);
    eq(0, proc_close($proc), 'native fixture exits cleanly ' . $error);
    eq($mode === 'success', $data['accepted'] ?? null, 'freshly checked account: ' . $mode);
    eq($mode === 'success' ? 'alice' : '', $data['username'] ?? null, 'only enabled account gets username');
    truthy(($data['reloads'] ?? 0) >= 2 && ($data['locks'] ?? 0) >= 1, 'config is reloaded and checked under the core lock');
}
