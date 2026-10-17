<?php

declare(strict_types=1);

namespace Oarkflow\Licensing;

use RuntimeException;

final class Offline
{
    public static function rawEd25519ToPem(string $raw): string
    {
        if (strlen($raw) !== 32) {
            throw new RuntimeException('invalid Ed25519 public key length');
        }
        $der = hex2bin('302a300506032b6570032100') . $raw;
        return "-----BEGIN PUBLIC KEY-----\n" . chunk_split(base64_encode($der), 64, "\n") . "-----END PUBLIC KEY-----\n";
    }

    public static function fetchActiveSigningKey(string $serverUrl): array
    {
        $url = rtrim($serverUrl, '/') . '/api/keys/offline-signing-public';
        $payload = @file_get_contents($url);
        if ($payload === false) {
            throw new RuntimeException("failed to fetch signing key from server: $url");
        }
        $data = json_decode($payload, true);
        $raw = is_array($data) ? base64_decode((string)($data['public_key'] ?? ''), true) : false;
        if (!is_array($data) || empty($data['key_id']) || $raw === false) {
            throw new RuntimeException('invalid signing key response');
        }
        return [$data['key_id'], self::rawEd25519ToPem($raw)];
    }

    /** @param array<string,string> $trustedKeys key ID to provisioned Ed25519 public key PEM */
    public static function verifySignedBundle(string $bundleJson, string $serverUrl, ?string $cacheDir = null, ?string $deviceFingerprint = null, array $trustedKeys = [], int $maxManifestAgeSeconds = 86400): array
    {
        $obj = json_decode($bundleJson, true);
        $payload = is_array($obj) ? ($obj['payload'] ?? null) : null;
        $keyID = is_array($payload) ? ($payload['signing_key_id'] ?? null) : null;
        if (!is_string($keyID) || !isset($trustedKeys[$keyID]) || !is_string($obj['signature'] ?? null)) {
            throw new RuntimeException('trusted bundle signing key required');
        }
        if (!Crypto::verifyEd25519($trustedKeys[$keyID], self::signedJson($payload), $obj['signature'])) {
            throw new RuntimeException('invalid bundle signature');
        }
        if (!is_string($payload['token'] ?? null) || $payload['token'] === '' ||
            !is_string($payload['license_key'] ?? null) || $payload['license_key'] === '') {
            throw new RuntimeException('bundle token and license_key required');
        }
        $expires = isset($payload['valid_until']) && is_string($payload['valid_until']) ? strtotime($payload['valid_until']) : false;
        if ($expires === false || $expires <= time()) {
            throw new RuntimeException('bundle expired or has invalid valid_until');
        }
        if ($deviceFingerprint === null || $deviceFingerprint === '' || ($payload['device_fingerprint'] ?? null) !== $deviceFingerprint) {
            throw new RuntimeException('device fingerprint mismatch');
        }
        if ($maxManifestAgeSeconds <= 0 || $cacheDir === null) {
            throw new RuntimeException('bounded revocation manifest required');
        }
        $manifestFile = rtrim($cacheDir, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR . 'revocation_manifest.json';
        $raw = @file_get_contents($manifestFile);
        $cached = $raw === false ? null : json_decode($raw, true);
        if (!is_array($cached)) {
            throw new RuntimeException('revocation manifest required');
        }
        $manifest = self::verifyManifest($cached, $trustedKeys);
        $generated = isset($manifest['generated_at']) ? strtotime((string)$manifest['generated_at']) : false;
        if ($generated === false || $generated > time() || time() - $generated > $maxManifestAgeSeconds) {
            throw new RuntimeException('revocation manifest is stale');
        }
        foreach ($manifest['revoked_offline_tokens'] ?? [] as $item) {
            if (($item['token'] ?? null) === ($payload['token'] ?? null)) {
                throw new RuntimeException('token revoked in manifest');
            }
        }
        foreach ($manifest['revoked_licenses'] ?? [] as $item) {
            if (($item['license_key'] ?? null) === ($payload['license_key'] ?? null)) {
                throw new RuntimeException('license revoked in manifest');
            }
        }
        return $payload;
    }

    /** @param array<string,string> $trustedKeys */
    private static function verifyManifest(array $wrapper, array $trustedKeys): array
    {
        $keyID = $wrapper['signing_key_id'] ?? null;
        $manifest = $wrapper['manifest'] ?? null;
        $signature = $wrapper['signature'] ?? null;
        if (!is_string($keyID) || !isset($trustedKeys[$keyID]) || !is_array($manifest) || !is_string($signature)) {
            throw new RuntimeException('signed revocation manifest required');
        }
        if (!Crypto::verifyEd25519($trustedKeys[$keyID], self::signedJson($manifest), $signature)) {
            throw new RuntimeException('manifest signature verification failed');
        }
        return $manifest;
    }

    private static function signedJson(array $value): string
    {
        $encoded = json_encode($value, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        return str_replace(['<', '>', '&', "\u{2028}", "\u{2029}"], ['\\u003c', '\\u003e', '\\u0026', '\\u2028', '\\u2029'], $encoded);
    }

    /** @param array<string,string> $trustedKeys */
    public static function syncManifest(string $serverUrl, ?string $cacheDir = null, ?string $since = null, array $trustedKeys = []): array
    {
        // Full snapshots preserve their original signature in the cache.
        $url = rtrim($serverUrl, '/') . '/api/licenses/offline-revocations';
        $payload = @file_get_contents($url);
        if ($payload === false) {
            throw new RuntimeException("failed to fetch manifest from server: $url");
        }
        $wrapper = json_decode($payload, true);
        if (!is_array($wrapper)) {
            throw new RuntimeException('invalid manifest response');
        }
        $manifest = self::verifyManifest($wrapper, $trustedKeys);
        if ($cacheDir !== null) {
            if (!is_dir($cacheDir) && !mkdir($cacheDir, 0700, true)) {
                throw new RuntimeException('failed to create manifest cache directory');
            }
            $target = rtrim($cacheDir, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR . 'revocation_manifest.json';
            $temp = $target . '.tmp';
            if (file_put_contents($temp, json_encode($wrapper, JSON_THROW_ON_ERROR), LOCK_EX) === false || !rename($temp, $target)) {
                throw new RuntimeException('failed to cache revocation manifest');
            }
            chmod($target, 0600);
        }
        return $manifest;
    }
}
