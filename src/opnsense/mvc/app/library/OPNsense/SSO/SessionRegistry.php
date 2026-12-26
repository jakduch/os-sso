<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 */

namespace OPNsense\SSO;

use OPNsense\Core\Backend;
use OPNsense\Core\Config;

/**
 * A record of everything os-sso granted -- a WebGUI session, a captive-portal client on
 * the network, an OpenVPN tunnel -- so it can be taken away from outside the browser,
 * the device or the tunnel that holds it.
 *
 * Everything else in this plugin happens during a login. Afterwards the IdP is out of
 * the loop: disable the account there, revoke its groups, and what was already granted
 * carries on until it times out on its own. That is the gap this closes -- it is what a
 * back-channel logout needs to find (which access belongs to that IdP subject), what an
 * absolute session lifetime needs to enforce, and what makes a SCIM deactivation reach
 * the wifi and the VPN rather than only the WebGUI.
 *
 * Killing a WebGUI session means deleting its PHP session file: the next request from
 * that browser finds no session and lands on the login page. The file path is recorded
 * at login rather than recomputed later, because the sweeper runs as root from configd
 * and its own session.save_path is not necessarily php-fpm's. The other two are handed
 * to configd, which owns the portal database and the OpenVPN management sockets.
 */
final class SessionRegistry
{
    /** What a record grants, and therefore how it is taken away. */
    public const WEBGUI = 'webgui';
    /** Cause for a record whose PHP session ended on its own: forgotten, not revoked. */
    private const GONE = 'gone';
    public const PORTAL = 'portal';
    public const VPN = 'vpn';

    /**
     * How long a portal or VPN grant stays on the books when nothing revokes it, and the
     * ceiling on the provider's own maximum session lifetime here.
     *
     * Neither is a PHP session we can look at to see whether it is still there: the
     * portal ends its own on an idle timeout, and a tunnel ends when the client leaves.
     * The record is only useful for revoking, so it outlives a working day and no more,
     * rather than accumulating one row per login for good.
     */
    private const GRANT_TTL = 86400;

    /**
     * Remember the session just established. Call with the native session active.
     *
     * @param array $meta provider, issuer, sub, sid (IdP session id), lifetime (s), and
     *        refresh_token + dpop_key when the provider revalidates its sessions
     */
    public static function record(array $meta): bool
    {
        $sessionId = session_id();
        if (session_status() !== PHP_SESSION_ACTIVE || $sessionId === '' || $sessionId === false) {
            return false;
        }
        if (ini_get('session.save_handler') !== 'files') {
            return false; // The revoker requires the native PHP file handler.
        }
        $sessionFile = self::sessionFile($sessionId);
        if (!is_file($sessionFile)) {
            return false;
        }
        $lifetime = max(0, (int)($meta['lifetime'] ?? 0));
        return self::write(hash('sha256', $sessionId), [
            'kind' => self::WEBGUI,
            'file' => $sessionFile,
            'username' => (string)($meta['username'] ?? ''),
            'provider' => (string)($meta['provider'] ?? ''),
            'issuer' => (string)($meta['issuer'] ?? ''),
            'sub' => (string)($meta['sub'] ?? ''),
            'sid' => (string)($meta['sid'] ?? ''),
            'started' => time(),
            'expires_at' => $lifetime > 0 ? time() + $lifetime : 0,
        ] + self::accountReference($meta, true) + self::refreshOf($meta));
    }

    /**
     * Remember an access that is not a WebGUI session: a captive-portal client that was
     * let onto the network, or an OpenVPN tunnel that was allowed up.
     *
     * Without these, a revocation only reached the WebGUI. The IdP would end a session,
     * SCIM would deactivate the account, and the person stayed on the wifi and inside
     * the tunnel until those timed out on their own -- which is the half of "revoked"
     * that matters on a firewall.
     *
     * The provider's maximum session lifetime applies here as much as it does to a WebGUI
     * session, and for a better reason: a tab that idles out is at least a session that
     * ends by itself, while a tunnel and a portal client have nothing that reconsiders
     * them at all. Ignoring it meant a provider set to an hour still left both on the
     * network for a day. Bounded by GRANT_TTL either way, so the record cannot outlive
     * the point of keeping it.
     *
     * @param array $meta kind (portal|vpn), username, provider, issuer, sub, sid,
     *        lifetime (s, 0 = none), plus what it takes to take it away: cp_session +
     *        zone, or vpn_username
     * @return bool whether the record was actually written -- a caller that grants
     *         network access has to know, since an access nothing recorded is one
     *         nothing can revoke
     */
    public static function recordGrant(array $meta): bool
    {
        return self::createGrant($meta) !== null;
    }

    public static function createGrant(array $meta): ?string
    {
        $kind = (string)($meta['kind'] ?? '');
        if (!in_array($kind, [self::PORTAL, self::VPN], true)) {
            return null;
        }
        $id = hash('sha256', $kind . '|' . bin2hex(random_bytes(16)));
        $lifetime = max(0, (int)($meta['lifetime'] ?? 0));
        $written = self::write($id, [
            'kind' => $kind,
            'username' => (string)($meta['username'] ?? ''),
            'provider' => (string)($meta['provider'] ?? ''),
            'issuer' => (string)($meta['issuer'] ?? ''),
            'sub' => (string)($meta['sub'] ?? ''),
            'sid' => (string)($meta['sid'] ?? ''),
            'cp_session' => (string)($meta['cp_session'] ?? ''),
            'zone' => (string)($meta['zone'] ?? ''),
            'vpn_cn' => (string)($meta['vpn_cn'] ?? ''),
            'vpn_username' => (string)($meta['vpn_username'] ?? $meta['vpn_cn'] ?? ''),
            'started' => time(),
            'expires_at' => time() + ($lifetime > 0 ? min($lifetime, self::GRANT_TTL) : self::GRANT_TTL),
        ] + self::accountReference($meta, $kind === self::VPN) + self::refreshOf($meta));
        return $written ? $id : null;
    }

    /**
     * What a revalidation needs, kept with the record: the refresh token, the DPoP key
     * it may be bound to, and when the IdP was last asked.
     *
     * Secrets, on disk: the record is 0600 in a 0700 directory, as the session files the
     * WebGUI keeps are, and listActive() never hands them out.
     */
    private static function refreshOf(array $meta): array
    {
        $token = (string)($meta['refresh_token'] ?? '');
        if ($token === '') {
            return [];
        }
        return ['refresh' => ['token' => $token, 'dpop' => (string)($meta['dpop_key'] ?? ''), 'checked' => time()]];
    }

    /**
     * The records a revalidation can ask the IdP about.
     *
     * @return array<string,array> handle => entry
     */
    public static function refreshable(): array
    {
        $out = [];
        foreach (self::entries() as $entry) {
            if ((string)($entry['refresh']['token'] ?? '') !== '' && empty($entry['revocation_pending'])) {
                $out[(string)$entry['id']] = $entry;
            }
        }
        return $out;
    }

    /**
     * Keep what a revalidation got back (a rotated token, the time it asked) -- unless
     * the record went away meanwhile: a session that ended must not come back.
     */
    public static function keepRefresh(string $id, array $refresh): bool
    {
        if (!preg_match('/^[a-f0-9]{64}$/', $id)) {
            return false;
        }
        return self::mutate(function () use ($id, $refresh): bool {
            foreach (self::entries() as $entry) {
                if ((string)$entry['id'] === $id && empty($entry['revocation_pending'])) {
                    unset($entry['id']);
                    $entry['refresh'] = $refresh;
                    return self::writeLocked($id, $entry);
                }
            }
            return false;
        }, false);
    }

	/** Pins grants to an existing local account while allowing accountless portal guests. */
	private static function accountReference(array $meta, bool $required): array
	{
		$accounts = new LocalAccountWriter();
		$provider = (string)($meta['provider'] ?? '');
		$subject = (string)($meta['sub'] ?? '');
		$node = $provider !== '' && $subject !== ''
			? $accounts->findBySubject($provider . '|' . $subject)
			: null;
		$node ??= $accounts->findByName((string)($meta['username'] ?? ''));
		return [
			'account_required' => $required || $node !== null,
			'account_uid' => (string)($node->uid ?? ''),
			'account_name' => (string)($node->name ?? ''),
			'account_uuid' => $node === null ? '' : (string)($node->attributes()['uuid'] ?? ''),
		];
	}


    /**
     * Persist one record, 0600, named by the handle the diagnostics page hands back.
     *
     * @return bool whether the record is on disk. A failure used to be a warning and
     *         nothing else, which is fine for a WebGUI session -- it still has a session
     *         file, an idle timeout and an account behind it -- and not fine for a grant
     *         whose record is the ONLY handle anything has on it.
     */
    private static function mutate(callable $action, mixed $failure): mixed
    {
        try {
            $lock = @fopen(StateDir::path('sessions') . '/registry.lock', 'c');
        } catch (\RuntimeException $error) {
            return $failure;
        }
        if ($lock === false) {
            return $failure;
        }
        try {
            if (!flock($lock, LOCK_EX)) {
                return $failure;
            }
            @chmod(StateDir::path('sessions') . '/registry.lock', 0600);
            try {
                return $action();
            } finally {
                flock($lock, LOCK_UN);
            }
        } finally {
            fclose($lock);
        }
    }

    private static function write(string $handle, array $entry): bool
    {
        return self::mutate(fn() => self::writeLocked($handle, $entry), false);
    }

    private static function writeLocked(string $handle, array $entry): bool
    {
        try {
            $file = StateDir::path('sessions') . '/' . $handle . '.json';
        } catch (\RuntimeException $e) {
            \OPNsense\SSO\Syslog::write(LOG_WARNING, 'os-sso: cannot record the session: ' . $e->getMessage());
            return false;
        }
        $data = json_encode($entry);
        if ($data === false) {
            return false;
        }
        $temporary = $file . '.' . bin2hex(random_bytes(8)) . '.tmp';
        try {
            if (@file_put_contents($temporary, $data, LOCK_EX) !== strlen($data)) {
                \OPNsense\SSO\Syslog::write(LOG_WARNING, 'os-sso: cannot write the complete session record');
                return false;
            }
            if (!@chmod($temporary, 0600) || !@rename($temporary, $file)) {
                \OPNsense\SSO\Syslog::write(LOG_WARNING, 'os-sso: cannot publish the session record');
                return false;
            }
            return true;
        } finally {
            if (is_file($temporary)) {
                @unlink($temporary); // @ - failed writes leave no partial registry entry
            }
        }
    }

    /** Drop the record for a session that ended normally. */
    public static function forget(string $sessionId): void
    {
        self::mutate(function () use ($sessionId) {
            @unlink(self::recordFile($sessionId));
        }, null);
    }

    /**
     * End every recorded session matching a filter, deleting the PHP session file.
     *
     * @param callable $matches fn(array $entry): bool|string -- a string is the cause
     *                 for that entry, overriding $cause
     * @param string $cause why, for the audit log (scim_deactivated, idp_logout, …)
     * @return int how many sessions were ended
     */
    public static function destroyWhere(callable $matches, string $cause = 'revoked'): int
    {
        return self::mutate(fn() => self::destroyWhereLocked($matches, $cause), 0);
    }

    private static function destroyWhereLocked(callable $matches, string $cause): int
    {
        $killed = 0;
        foreach (self::entries() as $file => $entry) {
            $verdict = $matches($entry);
            if ($verdict === false || $verdict === null || $verdict === '') {
                continue;
            }
            try {
                $revoked = self::revoke($entry, is_string($verdict) ? $verdict : $cause);
            } catch (\Throwable $error) {
                \OPNsense\SSO\Syslog::write(LOG_ERR, 'os-sso: revocation backend failed: ' . $error->getMessage());
                $revoked = false;
            }
            if (!$revoked) {
                $entry['revocation_pending'] = true;
                unset($entry['id']);
                self::writeLocked(basename($file, '.json'), $entry);
                \OPNsense\SSO\Syslog::write(LOG_ERR, 'os-sso: revocation failed; retaining the session record for retry');
                continue;
            }
            if (@unlink($file) || !is_file($file)) {
                self::auditRevocation($entry, is_string($verdict) ? $verdict : $cause);
                $killed++;
            }
        }
        return $killed;
    }

    /**
     * Follow an account rename: records name the account a session belongs to, and
     * everything that ends sessions later (a SCIM deactivation, the sweeper) finds them
     * by that name.
     *
     * @return int records rewritten
     */
    public static function renameUser(string $from, string $to): int
    {
        if ($from === '' || $to === '' || $from === $to) {
            return 0;
        }
        return self::mutate(fn() => self::renameUserLocked($from, $to), 0);
    }

    private static function renameUserLocked(string $from, string $to): int
    {
        $renamed = 0;
        foreach (self::entries() as $file => $entry) {
            if ((string)($entry['username'] ?? '') !== $from) {
                continue;
            }
            unset($entry['id']); // added by entries(), not stored
            $entry['username'] = $to;
            if (self::writeLocked(basename($file, '.json'), $entry)) {
                $renamed++;
            }
        }
        return $renamed;
    }

    /**
     * Take away whatever a record granted.
     *
     * Three different things, one intent: delete the PHP session file so the next
     * request lands on the login page, ask configd to drop the captive-portal session
     * (which also removes the client's address from the zone's pf table), or ask it to
     * kill the tunnels of that common name.
     */
    private static function revoke(array $entry, string $cause): bool
    {
        $kind = (string)($entry['kind'] ?? self::WEBGUI);
        switch ($kind) {
            case self::PORTAL:
                $session = (string)($entry['cp_session'] ?? '');
                if ($session === '') {
                    return false;
                }
                $response = json_decode((string)(new Backend())->configdpRun(
                    'captiveportal disconnect', [$session, 'os-sso revocation']
                ), true);
                // Core returns terminateCause=UNKNOWN when the session is already gone.
                return is_array($response) && is_string($response['terminateCause'] ?? null);
            case self::VPN:
                // Older grants named the client username vpn_cn; it was never the certificate CN.
                $clientUsername = (string)($entry['vpn_username'] ?? $entry['vpn_cn'] ?? '');
                if ($clientUsername === '') {
                    return false;
                }
                $response = json_decode((string)(new Backend())->configdpRun('sso vpn_kill', [$clientUsername]), true);
                if (!is_array($response) || ($response['status'] ?? '') !== 'ok') {
                    return false; // incomplete management response must be retried
                }
                if ((int)($response['killed'] ?? 0) === 0) {
                    AuditLog::event('revocation_missed', [
                        'service' => self::VPN, 'user' => (string)($entry['username'] ?? ''),
                        'vpn_username' => $clientUsername, 'ip' => '',
                    ], LOG_WARNING);
                }
                return true; // complete status scan: a missing client is already disconnected

            default:
                $target = (string)($entry['file'] ?? '');
                if ($target === '' || !str_starts_with(basename($target), 'sess_')) {
                    return false;
                }
                return !is_file($target) || @unlink($target);
        }
    }

    private static function auditRevocation(array $entry, string $cause): void
    {
        $kind = (string)($entry['kind'] ?? self::WEBGUI);
        // A WebGUI record whose PHP session already ended (logout, idle timeout) is
        // bookkeeping, not a revocation: nothing is taken from anyone.
        if ($cause !== self::GONE) {
            AuditLog::event('session_revoked', [
                'service' => $kind,
                'user' => (string)($entry['username'] ?? ''),
                'provider' => (string)($entry['provider'] ?? ''),
                'cause' => $cause,
                'ip' => '',
            ]);
        }
    }

    /**
     * End sessions that reached their absolute lifetime, and forget records whose
     * PHP session is already gone (logout, session GC) or idle past the WebGUI timeout.
     *
     * @param int|null $idle the WebGUI idle timeout in seconds (default: core's setting)
     * @return int sessions ended
     */
    public static function sweep(?int $idle = null): int
    {
        $now = time();
        $idle ??= self::webguiIdleTimeout();
        $accounts = [];
        $byUid = [];
        foreach ((new LocalAccountWriter())->users() as $node) {
            $accounts[(string)$node->name] = $node;
            $byUid[(string)$node->uid] = $node;
        }
        return self::destroyWhere(function (array $entry) use ($now, $accounts, $byUid, $idle) {
            if (!empty($entry['revocation_pending'])) {
                return "revocation_pending";
            }
            $expires = (int)($entry['expires_at'] ?? 0);
            if ($expires > 0 && $expires <= $now) {
                return 'expired';
            }
            // An account disabled or expired since the login keeps whatever it was
            // granted until it makes a request -- and a captive-portal client or a
            // tunnel never makes one to us at all. The operator's own checkbox, an
            // <expires> date and anything that disabled the account outside the two
            // paths that end sessions themselves all land here.
			$username = (string)($entry['username'] ?? '');
			$uid = (string)($entry['account_uid'] ?? '');
			$required = $entry['account_required'] ?? ((string)($entry['kind'] ?? self::WEBGUI) !== self::PORTAL);
			$node = $uid !== '' ? ($byUid[$uid] ?? null) : ($accounts[$username] ?? null);
			if ($required && $node === null) {
				return "account_changed";
			}
			if ($node !== null) {
				if (!LocalAccount::isUsable($node)) {
					return "account_changed";
				}
				if ($uid !== '' && (string)$node->name !== (string)$entry['account_name']) {
					return "account_changed"; // The browser still carries the old username.
				}
				$uuid = (string)($entry['account_uuid'] ?? '');
				if ($uuid !== '' && $uuid !== (string)($node->attributes()['uuid'] ?? '')) {
					return "account_changed";
				}
			}
            // A portal or VPN grant has no PHP session behind it; its own deadline is
            // the only thing that retires it (see GRANT_TTL).
            if ((string)($entry['kind'] ?? self::WEBGUI) !== self::WEBGUI) {
                return false;
            }
            $file = (string)($entry['file'] ?? '');
            if (!is_file($file)) {
                return self::GONE;
            }
            // Core ends an idle session on its next request, but leaves the file to PHP's
            // garbage collector, which runs on a fraction of requests: a browser that just
            // went away (a closed laptop, a discarded cookie) kept its record -- listed as
            // open on the diagnostics page and the widget -- for hours. PHP touches the
            // file on every request, so its age is the session's idle time.
            $mtime = @filemtime($file);
            return $mtime !== false && $mtime < $now - $idle ? self::GONE : false;
        });
    }

	/** Revokes every grant attached to this local account, including IdP username aliases. */
	public static function destroyForAccount(\SimpleXMLElement $account, string $cause = 'account_changed'): int
	{
		$uid = (string)($account->uid ?? '');
		$username = (string)($account->name ?? '');
		if ($uid === '' && $username === '') {
			return 0;
		}
		return self::destroyWhere(function (array $entry) use ($uid, $username): bool {
			$recordedUid = (string)($entry['account_uid'] ?? '');
			if ($recordedUid !== '') {
				return $uid !== '' && hash_equals($recordedUid, $uid);
			}
			// Compatibility with grants recorded before local account references.
			return $username !== '' && (
				(string)($entry['username'] ?? '') === $username
				|| (string)($entry['account_name'] ?? '') === $username
			);
		}, $cause);
	}


    /** The WebGUI idle timeout, as core computes it (ControllerRoot). */
    private static function webguiIdleTimeout(): int
    {
        try {
            $minutes = (int)(string)(Config::getInstance()->object()->system->webgui->session_timeout ?? '');
        } catch (\Throwable $e) {
            $minutes = 0;
        }
        return $minutes > 0 ? $minutes * 60 : 14400;
    }

    /**
     * End the sessions of one IdP subject -- what a back-channel logout asks for.
     * Matching on the IdP session id when the logout token carries one, otherwise on
     * the subject, always scoped to the issuer that vouched for it.
     */
    public static function destroyForSubject(string $issuer, string $sub, string $sid, string $provider): int
    {
        if ($issuer === '' || $provider === '' || ($sub === '' && $sid === '')) {
            return 0;
        }
        return self::destroyWhere(function (array $entry) use ($issuer, $sub, $sid, $provider) {
            if ((string)($entry['issuer'] ?? '') !== $issuer || (string)($entry['provider'] ?? '') !== $provider) {
                return false;
            }
			if ($sid !== '' && !hash_equals((string)($entry['sid'] ?? ''), $sid)) {
				return false;
			}
			return $sub === '' || hash_equals((string)($entry['sub'] ?? ''), $sub);
        }, 'idp_logout');
    }

    /**
     * Every recorded session still backed by a live PHP session, newest first.
     * Read-only view for the diagnostics page.
     *
     * @return array<int,array>
     */
    public static function listActive(): array
    {
        $out = [];
        foreach (self::entries() as $entry) {
            $isWebgui = (string)($entry['kind'] ?? self::WEBGUI) === self::WEBGUI;
            if ($isWebgui && !is_file((string)($entry['file'] ?? ''))) {
                continue;
            }
            unset($entry['file']); // a filesystem path is not diagnostics material
            // Nor is a refresh token; when the IdP last vouched for the session is.
            if (isset($entry['refresh'])) {
                $entry['revalidated'] = (int)($entry['refresh']['checked'] ?? 0);
                unset($entry['refresh']);
            }
            $entry['kind'] = (string)($entry['kind'] ?? self::WEBGUI);
            $out[] = $entry;
        }
        usort($out, fn($a, $b) => (int)($b['started'] ?? 0) <=> (int)($a['started'] ?? 0));
        return $out;
    }

    /**
     * End one recorded session, named by the handle listActive() reports.
     *
     * The handle is the digest of the session id, never the id itself: it is enough to
     * say which row an administrator clicked, and it cannot be turned back into a
     * cookie by anyone who reads it off the diagnostics page.
     *
     * @return int 1 when a session was ended, 0 when the handle matched nothing
     */
    public static function destroyById(string $id, string $cause = 'administrator'): int
    {
        if (!preg_match('/^[a-f0-9]{64}$/', $id)) {
            return 0;
        }
        return self::destroyWhere(fn(array $entry) => hash_equals((string)($entry['id'] ?? ''), $id), $cause);
    }

    /** End every session os-sso opened, whoever they belong to. */
    public static function destroyAll(): int
    {
        return self::destroyWhere(fn(array $entry) => true, 'administrator');
    }

    /** @return array<string,array> record path => entry (each carrying its handle) */
    private static function entries(): array
    {
        try {
            $dir = StateDir::path('sessions');
        } catch (\RuntimeException $e) {
            // Say so: everything here degrades to "no sessions known", which reads
            // exactly like "nothing to expire" in the sweeper's output.
            \OPNsense\SSO\Syslog::write(LOG_WARNING, 'os-sso: the session registry is unreachable: ' . $e->getMessage());
            return [];
        }
        $out = [];
        foreach (glob($dir . '/*.json') ?: [] as $file) {
            $entry = json_decode((string)@file_get_contents($file), true);
            if (is_array($entry)) {
                // The record's own name is the digest of the session id, which is what
                // the diagnostics page hands back to end one.
                $entry['id'] = basename($file, '.json');
                $out[$file] = $entry;
            } else {
                // Do not unlink a record that another writer might have replaced.
            }
        }
        return $out;
    }

    private static function recordFile(string $sessionId): string
    {
        return StateDir::path('sessions') . '/' . hash('sha256', $sessionId) . '.json';
    }

    private static function sessionFile(string $sessionId): string
    {
		$parts = explode(';', (string)session_save_path());
		$path = (string)end($parts);
		$depth = count($parts) > 1 ? (int)$parts[0] : 0;
		$path = $path !== '' ? $path : sys_get_temp_dir();
		// PHP's N;[MODE;]/path layout uses one session-ID character per directory.
		for ($index = 0; $index < min($depth, strlen($sessionId)); $index++) {
			$path .= '/' . $sessionId[$index];
		}
		return $path . '/sess_' . $sessionId;
    }
}
