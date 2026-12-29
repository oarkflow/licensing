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

    /**
     * Fetch the active offline signing key ID, but ONLY accept it if it exactly
     * matches a caller-provisioned trusted key. The server can never introduce
     * a new trust anchor through this call.
     * @param array<string,string> $trustedKeys key ID to provisioned Ed25519 PEM
     */
    public static function fetchActiveSigningKey(string $serverUrl, array $trustedKeys, bool $allowInsecureHttp = false): array
    {
        if ($trustedKeys === []) {
            throw new RuntimeException('trusted keys are required');
        }
        if (!$allowInsecureHttp && str_starts_with($serverUrl, 'http://')) {
            throw new RuntimeException('insecure HTTP requires allowInsecureHttp=true');
        }
        $url = rtrim($serverUrl, '/') . '/api/keys/offline-signing-public';
        $ctx = stream_context_create(['http' => ['follow_location' => 0, 'timeout' => 15], 'ssl' => ['verify_peer' => true, 'verify_peer_name' => true]]);
        $payload = @file_get_contents($url, false, $ctx);
        if ($payload === false) {
            throw new RuntimeException("failed to fetch signing key from server: $url");
        }
        $data = json_decode($payload, true);
        $raw = is_array($data) ? base64_decode((string)($data['public_key'] ?? ''), true) : false;
        if (!is_array($data) || empty($data['key_id']) || $raw === false) {
            throw new RuntimeException('invalid signing key response');
        }
        $pem = self::rawEd25519ToPem($raw);
        if (!isset($trustedKeys[$data['key_id']]) || !hash_equals(trim($trustedKeys[$data['key_id']]), trim($pem))) {
            throw new RuntimeException('server returned an untrusted signing key');
        }
        return [$data['key_id'], $pem];
    }

    /**
     * Verify a v2 offline bundle against the cached signed revocation
     * manifest. Signatures cover a domain prefix + the EXACT payload bytes
     * transmitted; raw bytes are extracted and verified verbatim (never
     * re-marshalled). Bundles/manifests carry only SHA-256 hashes of
     * tokens/license keys.
     * @param array<string,string> $trustedKeys key ID to provisioned Ed25519 public key PEM
     * @return array<string,mixed>
     */
    public static function verifySignedBundle(string $bundleJson, string $serverUrl, ?string $cacheDir = null, ?string $deviceFingerprint = null, array $trustedKeys = [], int $maxManifestAgeSeconds = 86400): array
    {
        $obj = json_decode($bundleJson, true);
        $payload = is_array($obj) ? ($obj['payload'] ?? null) : null;
        if (!is_array($payload) || ($payload['version'] ?? null) !== 2) {
            throw new RuntimeException('unsupported offline bundle version');
        }
        $keyID = $payload['signing_key_id'] ?? null;
        if (!is_string($keyID) || !isset($trustedKeys[$keyID]) || !is_string($obj['signature'] ?? null)) {
            throw new RuntimeException('trusted bundle signing key required');
        }
        $rawPayload = self::extractRawJsonValue($bundleJson, 'payload');
        if (!Crypto::verifyEd25519($trustedKeys[$keyID], "licensing/offline-bundle/v2\n" . $rawPayload, $obj['signature'])) {
            throw new RuntimeException('invalid bundle signature');
        }
        foreach (['token_hash', 'license_key_hash', 'license_id', 'client_id'] as $field) {
            if (!is_string($payload[$field] ?? null) || $payload[$field] === '') {
                throw new RuntimeException('offline bundle missing required fields');
            }
        }
        $issued = isset($payload['issued_at']) ? strtotime((string)$payload['issued_at']) : false;
        $notBefore = isset($payload['not_before']) ? strtotime((string)$payload['not_before']) : false;
        $expires = isset($payload['valid_until']) ? strtotime((string)$payload['valid_until']) : false;
        if ($issued === false || $notBefore === false || $expires === false || $issued > $notBefore || $notBefore > $expires) {
            throw new RuntimeException('offline bundle validity window is invalid');
        }
        if (time() + 300 < $notBefore) {
            throw new RuntimeException('offline bundle is not valid yet');
        }
        if (time() > $expires) {
            throw new RuntimeException('offline bundle has expired');
        }
        if ($deviceFingerprint === null || $deviceFingerprint === '' || ($payload['device_fingerprint'] ?? null) !== $deviceFingerprint) {
            throw new RuntimeException('device fingerprint mismatch');
        }
        $maxUses = (int)($payload['max_uses'] ?? 0);
        if ($maxUses <= 0) {
            throw new RuntimeException('offline bundle has invalid max_uses');
        }
        if ($maxManifestAgeSeconds <= 0 || $cacheDir === null) {
            throw new RuntimeException('bounded revocation manifest required');
        }
        $manifestFile = rtrim($cacheDir, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR . 'revocation_manifest.json';
        $raw = @file_get_contents($manifestFile);
        if ($raw === false) {
            throw new RuntimeException('revocation manifest required');
        }
        $manifest = self::verifyManifestRaw($raw, $trustedKeys);
        $mIssued = strtotime((string)($manifest['issued_at'] ?? ''));
        $mExpires = strtotime((string)($manifest['expires_at'] ?? ''));
        if ($mIssued === false || $mExpires === false || time() >= $mExpires || time() - $mIssued > $maxManifestAgeSeconds) {
            throw new RuntimeException('revocation manifest is stale');
        }
        if (in_array($payload['token_hash'], $manifest['revoked_token_hashes'] ?? [], true)
            || in_array($payload['license_key_hash'], $manifest['revoked_license_key_hashes'] ?? [], true)
            || in_array($keyID, $manifest['revoked_signing_key_ids'] ?? [], true)) {
            throw new RuntimeException('bundle revoked in manifest');
        }
        // Anti-rollback floor (manifest serial) persisted beside the manifest.
        $floorFile = rtrim($cacheDir, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR . '.manifest-floor.json';
        $floorRaw = @file_get_contents($floorFile);
        $floor = $floorRaw === false ? 0 : (int)((json_decode($floorRaw, true)['serial'] ?? 0));
        $serial = (int)$manifest['serial'];
        if ($serial < $floor) {
            throw new RuntimeException('revocation manifest rollback detected');
        }
        if ($serial > $floor) {
            file_put_contents($floorFile . '.tmp', json_encode(['serial' => $serial], JSON_THROW_ON_ERROR), LOCK_EX);
            chmod($floorFile . '.tmp', 0600);
            rename($floorFile . '.tmp', $floorFile);
        }
        // Local max_uses counter (tamper-evidence only; deleting cache resets).
        $counterFile = rtrim($cacheDir, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR . 'offline-use-counts.json';
        $countsRaw = @file_get_contents($counterFile);
        $counts = $countsRaw === false ? [] : (json_decode($countsRaw, true) ?: []);
        $used = (int)($counts[$payload['token_hash']] ?? 0);
        if ($used >= $maxUses) {
            throw new RuntimeException('bundle max_uses exceeded');
        }
        $counts[$payload['token_hash']] = $used + 1;
        file_put_contents($counterFile . '.tmp', json_encode($counts, JSON_THROW_ON_ERROR), LOCK_EX);
        chmod($counterFile . '.tmp', 0600);
        rename($counterFile . '.tmp', $counterFile);
        $payload['uses_remaining'] = $maxUses - $used - 1;
        return $payload;
    }

    /**
     * Verify a manifest wrapper's exact raw manifest bytes.
     * @param array<string,string> $trustedKeys
     * @return array<string,mixed>
     */
    private static function verifyManifestRaw(string $wrapperJson, array $trustedKeys): array
    {
        $wrapper = json_decode($wrapperJson, true);
        $keyID = is_array($wrapper) ? ($wrapper['signing_key_id'] ?? null) : null;
        $signature = is_array($wrapper) ? ($wrapper['signature'] ?? null) : null;
        if (!is_string($keyID) || !isset($trustedKeys[$keyID]) || !is_string($signature)) {
            throw new RuntimeException('signed revocation manifest required');
        }
        $rawManifest = self::extractRawJsonValue($wrapperJson, 'manifest');
        if (!Crypto::verifyEd25519($trustedKeys[$keyID], "licensing/revocation-manifest/v2\n" . $rawManifest, $signature)) {
            throw new RuntimeException('manifest signature verification failed');
        }
        $manifest = json_decode($rawManifest, true);
        if (!is_array($manifest) || ($manifest['version'] ?? null) !== '2' || (int)($manifest['serial'] ?? 0) <= 0) {
            throw new RuntimeException('unsupported revocation manifest version/serial');
        }
        if (in_array($keyID, $manifest['revoked_signing_key_ids'] ?? [], true)) {
            throw new RuntimeException('manifest signer is revoked by the manifest');
        }
        return $manifest;
    }

    /** Extract the exact raw JSON span of a top-level key's value. */
    private static function extractRawJsonValue(string $text, string $key): string
    {
        $keyPos = strpos($text, json_encode($key));
        if ($keyPos === false) {
            throw new RuntimeException("missing {$key} in JSON");
        }
        $i = strpos($text, ':', $keyPos + strlen($key) + 2);
        if ($i === false) {
            throw new RuntimeException("malformed JSON for {$key}");
        }
        $i++;
        $len = strlen($text);
        while ($i < $len && ctype_space($text[$i])) {
            $i++;
        }
        $start = $i;
        if ($i < $len && ($text[$i] === '{' || $text[$i] === '[')) {
            $open = $text[$i];
            $close = $open === '{' ? '}' : ']';
            $depth = 0;
            $inStr = false;
            $esc = false;
            for (; $i < $len; $i++) {
                $ch = $text[$i];
                if ($inStr) {
                    if ($esc) {
                        $esc = false;
                    } elseif ($ch === '\\') {
                        $esc = true;
                    } elseif ($ch === '"') {
                        $inStr = false;
                    }
                    continue;
                }
                if ($ch === '"') {
                    $inStr = true;
                } elseif ($ch === $open) {
                    $depth++;
                } elseif ($ch === $close) {
                    $depth--;
                    if ($depth === 0) {
                        $i++;
                        break;
                    }
                }
            }
            if ($depth !== 0) {
                throw new RuntimeException("unterminated JSON value for {$key}");
            }
        } elseif ($i < $len && $text[$i] === '"') {
            $i++;
            while ($i < $len && $text[$i] !== '"') {
                if ($text[$i] === '\\') {
                    $i++;
                }
                $i++;
            }
            $i++;
        } else {
            while ($i < $len && !ctype_space($text[$i]) && $text[$i] !== ',' && $text[$i] !== '}') {
                $i++;
            }
        }
        return substr($text, $start, $i - $start);
    }

    /** @param array<string,string> $trustedKeys */
    public static function syncManifest(string $serverUrl, ?string $cacheDir = null, ?string $since = null, array $trustedKeys = []): array
    {
        // Full snapshots preserve their original signature in the cache.
        if (str_starts_with($serverUrl, 'http://') && !str_starts_with($serverUrl, 'http://127.0.0.1') && !str_starts_with($serverUrl, 'http://localhost')) {
            throw new RuntimeException('insecure HTTP manifest sync refused');
        }
        $url = rtrim($serverUrl, '/') . '/api/licenses/offline-revocations';
        $ctx = stream_context_create(['http' => ['follow_location' => 0, 'timeout' => 15], 'ssl' => ['verify_peer' => true, 'verify_peer_name' => true]]);
        $payload = @file_get_contents($url, false, $ctx);
        if ($payload === false) {
            throw new RuntimeException("failed to fetch manifest from server: $url");
        }
        $manifest = self::verifyManifestRaw($payload, $trustedKeys);
        if ($cacheDir !== null) {
            $floorFile = rtrim($cacheDir, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR . '.manifest-floor.json';
            $floorRaw = @file_get_contents($floorFile);
            $floor = $floorRaw === false ? 0 : (int)((json_decode($floorRaw, true)['serial'] ?? 0));
            if ((int)$manifest['serial'] < $floor) {
                throw new RuntimeException('revocation manifest rollback detected; refusing older manifest');
            }
            if (!is_dir($cacheDir) && !mkdir($cacheDir, 0700, true)) {
                throw new RuntimeException('failed to create manifest cache directory');
            }
            $target = rtrim($cacheDir, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR . 'revocation_manifest.json';
            $temp = $target . '.tmp';
            if (file_put_contents($temp, $payload, LOCK_EX) // exact signed bytes verbatim === false || !rename($temp, $target)) {
                throw new RuntimeException('failed to cache revocation manifest');
            }
            chmod($target, 0600);
        }
        return $manifest;
    }
}
