<?php

declare(strict_types=1);

namespace Oarkflow\Licensing;

use RuntimeException;

final class License
{
    /**
     * Load license activation credentials from a JSON file.
     *
     * The file should contain:
     * {
     *   "email": "user@example.com",
     *   "client_id": "client-123",
     *   "license_key": "XXXX-XXXX-..."
     * }
     *
     * @param string $path Path to the credentials JSON file
     * @return array{email:string, client_id:string, license_key:string}
     * @throws RuntimeException if the file cannot be read/parsed or fields are missing
     */
    public static function loadCredentialsFile(string $path): array
    {
        if (!file_exists($path)) {
            throw new RuntimeException("Credentials file not found: {$path}");
        }

        $content = file_get_contents($path);
        if ($content === false) {
            throw new RuntimeException("Failed to read credentials file: {$path}");
        }

        /** @var array<string,string>|null $data */
        $data = json_decode($content, true);
        if ($data === null) {
            throw new RuntimeException("Failed to parse credentials file: " . json_last_error_msg());
        }

        if (!isset($data['email']) || $data['email'] === '') {
            throw new RuntimeException("Credentials file missing 'email' field");
        }
        if (!isset($data['client_id']) || $data['client_id'] === '') {
            throw new RuntimeException("Credentials file missing 'client_id' field");
        }
        if (!isset($data['license_key']) || $data['license_key'] === '') {
            throw new RuntimeException("Credentials file missing 'license_key' field");
        }

        return [
            'email' => $data['email'],
            'client_id' => $data['client_id'],
            'license_key' => $data['license_key'],
        ];
    }

    /**
     * @param array{
     *   encrypted_data:string,
     *   nonce:string,
     *   signature:string,
     *   public_key:string,
     *   device_fingerprint:string,
     *   expires_at:string
     * } $stored
     * @return array{sessionKey:string, license:array<string,mixed>}
     */
    /**
     * Verify a stored license's v2 envelope signature and decrypt it
     * with the enrolled device secret key (Crypto::openDeviceEnvelope).
     * Without $deviceSecretKey this fails closed after signature
     * verification — there is no legacy fingerprint-derived fallback
     * (computable from public data). Legacy v1 stored licenses are
     * rejected outright. RSA-OAEP envelopes fail closed (see Crypto).
     *
     * @param array<string,mixed> $stored
     * @param string[] $trustedSigningPublicKeysPem
     * @return array{sessionKey:string, license:array<string,mixed>}
     */
    public static function decrypt(array $stored, string $currentFingerprint, array $trustedSigningPublicKeysPem, bool $allowExpired = false, ?string $expectedProductId = null, ?string $deviceSecretKey = null): array
    {
        if ($currentFingerprint === '' || $currentFingerprint !== ($stored['device_fingerprint'] ?? null)) {
            throw new RuntimeException('device fingerprint mismatch - license is tied to different device');
        }
        if (empty($stored['envelope']) || !is_string($stored['envelope'])) {
            throw new RuntimeException('legacy license format rejected; re-activate against a 0.2.0 server');
        }
        $envelopeRaw = base64_decode($stored['envelope'], true);
        $signature = isset($stored['signature']) ? base64_decode((string)$stored['signature'], true) : false;
        $publicKeyDer = isset($stored['public_key']) ? base64_decode((string)$stored['public_key'], true) : false;
        if ($envelopeRaw === false || $signature === false || $publicKeyDer === false) {
            throw new RuntimeException('Failed to decode stored license blobs');
        }
        $envelope = json_decode($envelopeRaw, true);
        if (!is_array($envelope) || ($envelope['v'] ?? null) !== 2 || ($envelope['alg'] ?? null) !== 'x25519-hkdf-sha256-aes256gcm') {
            throw new RuntimeException('unsupported license envelope; this SDK supports v2 x25519-hkdf-sha256-aes256gcm signatures only');
        }
        if (($envelope['fingerprint'] ?? null) !== $stored['device_fingerprint']) {
            throw new RuntimeException('stored license fingerprint mismatch - license may be tampered');
        }
        if (($envelope['signing_key_id'] ?? null) !== ($stored['signing_key_id'] ?? null)
            || (int)($envelope['serial'] ?? 0) !== (int)($stored['serial'] ?? 0)) {
            throw new RuntimeException('stored license metadata mismatch - license may be tampered');
        }
        self::assertTrustedKey($publicKeyDer, $trustedSigningPublicKeysPem);
        if (!hash_equals(hash('sha256', $publicKeyDer), (string)$envelope['signing_key_id'])) {
            throw new RuntimeException('stored license signing key mismatch');
        }
        $publicKeyPem = self::derToPem($publicKeyDer, 'PUBLIC KEY');
        $preimage = "licensing/license-envelope/v2\n" . $envelopeRaw . "\x00" . trim((string)$stored['device_fingerprint']);
        if (!Crypto::verifySignature($preimage, $signature, $publicKeyPem)) {
            throw new RuntimeException('Stored license signature invalid');
        }
        if ($deviceSecretKey === null || $deviceSecretKey === '') {
            throw new RuntimeException('unsupported envelope: v2 device-sealed license requires the enrolled device secret key to decrypt (pass $deviceSecretKey / use Client)');
        }
        $decrypted = Crypto::openDeviceEnvelope($envelope, $deviceSecretKey);
        if (strlen($decrypted) <= 32) {
            throw new RuntimeException('decrypted payload missing session key');
        }
        $sessionKey = substr($decrypted, 0, 32);
        $license = json_decode(substr($decrypted, 32), true);
        if (!is_array($license)) {
            throw new RuntimeException('decrypted license payload is not valid JSON');
        }
        if (isset($stored['expires_at'], $license['expires_at'])
            && strtotime((string)$stored['expires_at']) !== strtotime((string)$license['expires_at'])) {
            throw new RuntimeException('stored expiry does not match signed license expiry');
        }
        $expiresAt = isset($license['expires_at']) ? strtotime((string)$license['expires_at']) : false;
        if (!$allowExpired && ($expiresAt === false || $expiresAt <= time())) {
            throw new RuntimeException('license expired');
        }
        if (!empty($license['is_revoked'])) {
            throw new RuntimeException('license revoked'); // allowExpired never waives revocation
        }
        if ($expectedProductId !== null && $expectedProductId !== ''
            && ($license['product_id'] ?? null) !== $expectedProductId) {
            throw new RuntimeException('license product does not match configured product');
        }
        $license['device_fingerprint'] = $stored['device_fingerprint'];
        return ['sessionKey' => $sessionKey, 'license' => $license];
    }

    /** @param string[] $trustedSigningPublicKeysPem */
    public static function assertTrustedKey(string $publicKeyDer, array $trustedSigningPublicKeysPem): void
    {
        if ($trustedSigningPublicKeysPem === []) {
            throw new RuntimeException('trusted signing public keys are required');
        }
        foreach ($trustedSigningPublicKeysPem as $trustedPem) {
            $key = openssl_pkey_get_public((string)$trustedPem);
            if ($key === false) {
                continue;
            }
            $details = openssl_pkey_get_details($key);
            if ($details !== false && hash_equals(self::pemToDer($details['key']), $publicKeyDer)) {
                return;
            }
        }
        throw new RuntimeException('license signing key is not in the trusted key set');
    }

    /** Clock-rollback watermark (tamper-evidence; see SECURITY.md limits). */
    public static function checkAndAdvanceClockWatermark(string $configDir, ?int $now = null): void
    {
        $now ??= time();
        if (!is_dir($configDir)) {
            mkdir($configDir, 0700, true);
        }
        $file = rtrim($configDir, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR . '.clock-watermark.json';
        $last = 0;
        $raw = @file_get_contents($file);
        if ($raw !== false) {
            $data = json_decode($raw, true);
            $last = is_array($data) ? (int)($data['last_seen'] ?? 0) : 0;
        }
        if ($now + 300 < $last) {
            throw new RuntimeException('system clock is before last verified time; refusing (possible clock rollback)');
        }
        if ($now > $last) {
            $tmp = $file . '.tmp';
            file_put_contents($tmp, json_encode(['last_seen' => $now], JSON_THROW_ON_ERROR), LOCK_EX);
            chmod($tmp, 0600);
            rename($tmp, $file);
        }
    }

    private static function derToPem(string $der, string $label): string
    {
        $base64 = chunk_split(base64_encode($der), 64, "\n");
        return "-----BEGIN {$label}-----\n{$base64}-----END {$label}-----\n";
    }

    private static function pemToDer(string $pem): string
    {
        $base64 = preg_replace('/-----[^-]+-----|\\s+/', '', $pem);
        $decoded = base64_decode((string)$base64, true);
        if ($decoded === false) {
            throw new RuntimeException('invalid trusted public key');
        }
        return $decoded;
    }

    /**
     * Check if the license has access to a specific feature.
     *
     * @param array<string,mixed> $license The decrypted license data
     * @param string $featureSlug The slug of the feature to check
     * @return bool true if the feature is enabled
     */
    public static function hasFeature(array $license, string $featureSlug): bool
    {
        if (!isset($license['entitlements']['features'][$featureSlug])) {
            return false;
        }
        return $license['entitlements']['features'][$featureSlug]['enabled'] ?? false;
    }

    /**
     * Get a feature grant from the license.
     *
     * @param array<string,mixed> $license The decrypted license data
     * @param string $featureSlug The slug of the feature to get
     * @return array<string,mixed>|null The feature grant if found and enabled, null otherwise
     */
    public static function getFeature(array $license, string $featureSlug): ?array
    {
        if (!self::hasFeature($license, $featureSlug)) {
            return null;
        }
        return $license['entitlements']['features'][$featureSlug];
    }

    /**
     * Check if the license has access to a specific scope within a feature.
     *
     * @param array<string,mixed> $license The decrypted license data
     * @param string $featureSlug The slug of the feature
     * @param string $scopeSlug The slug of the scope to check
     * @return bool true if the scope is allowed
     */
    public static function hasScope(array $license, string $featureSlug, string $scopeSlug): bool
    {
        $feature = self::getFeature($license, $featureSlug);
        if ($feature === null || !isset($feature['scopes'][$scopeSlug])) {
            return false;
        }
        $scope = $feature['scopes'][$scopeSlug];
        return ($scope['permission'] ?? 'deny') !== 'deny';
    }

    /**
     * Get a scope grant from the license.
     *
     * @param array<string,mixed> $license The decrypted license data
     * @param string $featureSlug The slug of the feature
     * @param string $scopeSlug The slug of the scope to get
     * @return array<string,mixed>|null The scope grant if found and allowed, null otherwise
     */
    public static function getScope(array $license, string $featureSlug, string $scopeSlug): ?array
    {
        $feature = self::getFeature($license, $featureSlug);
        if ($feature === null || !isset($feature['scopes'][$scopeSlug])) {
            return null;
        }
        $scope = $feature['scopes'][$scopeSlug];
        if (($scope['permission'] ?? 'deny') === 'deny') {
            return null;
        }
        return $scope;
    }

    /**
     * Check if the license allows performing an operation (scope) on a feature.
     *
     * @param array<string,mixed> $license The decrypted license data
     * @param string $featureSlug The slug of the feature
     * @param string $scopeSlug The slug of the scope/operation
     * @return array{allowed:bool, limit:int} allowed status and limit (0 if no limit)
     */
    public static function canPerform(array $license, string $featureSlug, string $scopeSlug): array
    {
        $scope = self::getScope($license, $featureSlug, $scopeSlug);
        if ($scope === null) {
            return ['allowed' => false, 'limit' => 0];
        }
        return ['allowed' => true, 'limit' => $scope['limit'] ?? 0];
    }

    /**
     * Evaluate scope restrictions against a usage context.
     * Context is an array with optional keys: subject_type ('storage'|'user'|'device'), subject_id, amount (int)
     * Returns ['allowed'=>bool, 'limit'=>int, 'reason'=>string|null]
     *
     * @param array<string,mixed> $license
     * @param string $featureSlug
     * @param string $scopeSlug
     * @param array<string,mixed> $ctx
     * @return array{allowed:bool, limit:int, reason:string|null}
     */
    public static function canPerformWithContext(array $license, string $featureSlug, string $scopeSlug, array $ctx): array
    {
        $scope = self::getScope($license, $featureSlug, $scopeSlug);
        if ($scope === null) {
            return ['allowed' => false, 'limit' => 0, 'reason' => 'scope not granted'];
        }
        if (($scope['permission'] ?? 'deny') === 'deny') {
            return ['allowed' => false, 'limit' => 0, 'reason' => 'scope denied'];
        }

        $effectiveLimit = $scope['limit'] ?? 0;

        if (!isset($scope['restrictions']) || !is_array($scope['restrictions']) || count($scope['restrictions']) === 0) {
            $amount = isset($ctx['amount']) ? (int) $ctx['amount'] : 0;
            if (($scope['permission'] ?? '') === 'limit' && $effectiveLimit > 0 && $amount > $effectiveLimit) {
                return ['allowed' => false, 'limit' => $effectiveLimit, 'reason' => 'exceeds configured limit'];
            }
            return ['allowed' => true, 'limit' => $effectiveLimit, 'reason' => null];
        }

        $amount = isset($ctx['amount']) ? (int) $ctx['amount'] : 1;
        $subjectType = $ctx['subject_type'] ?? null;

        foreach ($scope['restrictions'] as $r) {
            $rtype = $r['type'] ?? '';
            $rlimit = isset($r['limit']) ? (int) $r['limit'] : 0;
            if ($rtype === 'storage') {
                if ($subjectType === null || $subjectType === 'storage') {
                    if ($rlimit > 0 && $amount > $rlimit) {
                        return ['allowed' => false, 'limit' => $rlimit, 'reason' => 'storage limit exceeded'];
                    }
                    if ($effectiveLimit === 0 || ($rlimit > 0 && $rlimit < $effectiveLimit)) $effectiveLimit = $rlimit ?: $effectiveLimit;
                }
            }
            if ($rtype === 'user') {
                if ($subjectType === 'user') {
                    if ($rlimit > 0 && $amount > $rlimit) {
                        return ['allowed' => false, 'limit' => $rlimit, 'reason' => 'user limit exceeded'];
                    }
                    if ($effectiveLimit === 0 || ($rlimit > 0 && $rlimit < $effectiveLimit)) $effectiveLimit = $rlimit ?: $effectiveLimit;
                }
            }
            if ($rtype === 'device') {
                if ($subjectType === 'device') {
                    if ($rlimit > 0 && $amount > $rlimit) {
                        return ['allowed' => false, 'limit' => $rlimit, 'reason' => 'device limit exceeded'];
                    }
                    if ($effectiveLimit === 0 || ($rlimit > 0 && $rlimit < $effectiveLimit)) $effectiveLimit = $rlimit ?: $effectiveLimit;
                }
            }
        }

        return ['allowed' => true, 'limit' => $effectiveLimit, 'reason' => null];
    }

    // Trial-related methods

    /**
     * Trial status constants.
     */
    public const TRIAL_STATUS_NOT_TRIAL = 'not_trial';
    public const TRIAL_STATUS_ACTIVE = 'active';
    public const TRIAL_STATUS_EXPIRED = 'expired';

    /**
     * Get detailed information about the trial status of a license.
     *
     * @param array<string,mixed> $license The decrypted license data
     * @param string|null $subscriptionUrl Optional URL to display when trial expires
     * @return array{status:string, is_trial:bool, is_expired:bool, days_remaining:int, expires_at:string|null, message:string, subscription_url:string|null}
     */
    public static function getTrialInfo(array $license, ?string $subscriptionUrl = null): array
    {
        $info = [
            'status' => self::TRIAL_STATUS_NOT_TRIAL,
            'is_trial' => (bool) ($license['is_trial'] ?? false),
            'is_expired' => false,
            'days_remaining' => 0,
            'expires_at' => null,
            'message' => '',
            'subscription_url' => $subscriptionUrl,
        ];

        if (!$info['is_trial']) {
            $info['status'] = self::TRIAL_STATUS_NOT_TRIAL;
            $info['message'] = 'This is a licensed version.';
            return $info;
        }

        $expiresAtStr = $license['trial_expires_at'] ?? $license['expires_at'] ?? null;
        if ($expiresAtStr === null) {
            $info['message'] = 'Trial expiration date not available.';
            return $info;
        }

        $info['expires_at'] = $expiresAtStr;
        $expiresAt = strtotime($expiresAtStr);
        $now = time();

        if ($now > $expiresAt) {
            $info['status'] = self::TRIAL_STATUS_EXPIRED;
            $info['is_expired'] = true;
            $info['days_remaining'] = 0;
            $info['message'] = 'Your trial has expired. Please subscribe to continue using the application.';
            return $info;
        }

        $remainingSeconds = $expiresAt - $now;
        $info['days_remaining'] = (int) floor($remainingSeconds / 86400);
        $info['status'] = self::TRIAL_STATUS_ACTIVE;
        $info['is_expired'] = false;

        if ($info['days_remaining'] <= 3) {
            $info['message'] = sprintf(
                'Your trial expires in %d day(s). Please subscribe to continue using the application.',
                $info['days_remaining']
            );
        } else {
            $info['message'] = sprintf('Trial active: %d days remaining.', $info['days_remaining']);
        }

        return $info;
    }

    /**
     * Check if the license is a trial that has expired.
     *
     * @param array<string,mixed> $license The decrypted license data
     * @return bool true if this is an expired trial license
     */
    public static function isTrialExpired(array $license): bool
    {
        if (!($license['is_trial'] ?? false)) {
            return false;
        }

        $expiresAtStr = $license['trial_expires_at'] ?? $license['expires_at'] ?? null;
        if ($expiresAtStr === null) {
            return false;
        }

        return time() > strtotime($expiresAtStr);
    }

    /**
     * Check if the license is an active (non-expired) trial.
     *
     * @param array<string,mixed> $license The decrypted license data
     * @return bool true if this is an active trial license
     */
    public static function isTrialActive(array $license): bool
    {
        if (!($license['is_trial'] ?? false)) {
            return false;
        }

        $expiresAtStr = $license['trial_expires_at'] ?? $license['expires_at'] ?? null;
        if ($expiresAtStr === null) {
            return false;
        }

        return time() < strtotime($expiresAtStr);
    }

    /**
     * Get the number of days remaining in the trial.
     *
     * @param array<string,mixed> $license The decrypted license data
     * @return int Number of days remaining, or 0 if not a trial or expired
     */
    public static function trialDaysRemaining(array $license): int
    {
        if (!($license['is_trial'] ?? false)) {
            return 0;
        }

        $expiresAtStr = $license['trial_expires_at'] ?? $license['expires_at'] ?? null;
        if ($expiresAtStr === null) {
            return 0;
        }

        $expiresAt = strtotime($expiresAtStr);
        $remainingSeconds = $expiresAt - time();
        if ($remainingSeconds <= 0) {
            return 0;
        }

        return (int) floor($remainingSeconds / 86400);
    }

    /**
     * Check if the license is a trial license (regardless of status).
     *
     * @param array<string,mixed> $license The decrypted license data
     * @return bool true if this is a trial license
     */
    public static function isTrial(array $license): bool
    {
        return (bool) ($license['is_trial'] ?? false);
    }
}
