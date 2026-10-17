<?php

declare(strict_types=1);

use Oarkflow\Licensing\Crypto;
use Oarkflow\Licensing\Offline;

require __DIR__ . '/../vendor/autoload.php';

$keys = Crypto::generateEd25519KeyPair();
$trusted = ['k1' => $keys['public']];
$cacheDir = sys_get_temp_dir() . '/licensing-php-offline-' . bin2hex(random_bytes(8));
if (!mkdir($cacheDir, 0700)) {
    throw new RuntimeException('failed to create test cache');
}

function signedBundle(array $payload, string $private): string
{
    return json_encode(['payload' => $payload, 'signature' => Crypto::signEd25519($private, json_encode($payload, JSON_THROW_ON_ERROR))], JSON_THROW_ON_ERROR);
}

function expectRejected(callable $verify): void
{
    try {
        $verify();
    } catch (RuntimeException) {
        return;
    }
    throw new RuntimeException('expected offline bundle rejection');
}

try {
    $manifest = [
        'version' => '1',
        'generated_at' => gmdate('Y-m-d\TH:i:s\Z'),
        'revoked_offline_tokens' => [],
        'revoked_licenses' => [],
    ];
    $wrapper = ['manifest' => $manifest, 'signature' => Crypto::signEd25519($keys['private'], json_encode($manifest, JSON_THROW_ON_ERROR)), 'signing_key_id' => 'k1'];
    file_put_contents($cacheDir . '/revocation_manifest.json', json_encode($wrapper, JSON_THROW_ON_ERROR));
    $payload = ['token' => 'tok', 'license_key' => 'LIC-1', 'device_fingerprint' => 'dev', 'valid_until' => gmdate('Y-m-d\TH:i:s\Z', time() + 3600), 'signing_key_id' => 'k1'];
    $bundle = signedBundle($payload, $keys['private']);
    Offline::verifySignedBundle($bundle, 'https://example.invalid', $cacheDir, 'dev', $trusted);

    // A Go map is sorted before signing and encoding/json escapes ampersands.
    $goPayload = ['client_id' => 'client&A', 'device_fingerprint' => 'dev', 'issued_at' => gmdate('Y-m-d\TH:i:s\Z'), 'license_key' => 'LIC/1&A', 'max_uses' => 5, 'signing_key_id' => 'k1', 'token' => 'go-token', 'valid_until' => gmdate('Y-m-d\TH:i:s\Z', time() + 3600)];
    $goJSON = str_replace('&', '\\u0026', json_encode($goPayload, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE));
    $goBundle = json_encode(['payload' => $goPayload, 'signature' => Crypto::signEd25519($keys['private'], $goJSON)], JSON_THROW_ON_ERROR);
    Offline::verifySignedBundle($goBundle, 'https://example.invalid', $cacheDir, 'dev', $trusted);

    $expired = $payload;
    $expired['valid_until'] = gmdate('Y-m-d\TH:i:s\Z', time() - 60);
    expectRejected(fn() => Offline::verifySignedBundle(signedBundle($expired, $keys['private']), 'https://example.invalid', $cacheDir, 'dev', $trusted));

    $manifest['revoked_licenses'] = [['license_key' => 'LIC-1']];
    $wrapper['manifest'] = $manifest;
    $wrapper['signature'] = Crypto::signEd25519($keys['private'], json_encode($manifest, JSON_THROW_ON_ERROR));
    file_put_contents($cacheDir . '/revocation_manifest.json', json_encode($wrapper, JSON_THROW_ON_ERROR));
    expectRejected(fn() => Offline::verifySignedBundle($bundle, 'https://example.invalid', $cacheDir, 'dev', $trusted));

    $wrapper['signature'] = base64_encode(str_repeat("\0", 64));
    file_put_contents($cacheDir . '/revocation_manifest.json', json_encode($wrapper, JSON_THROW_ON_ERROR));
    expectRejected(fn() => Offline::verifySignedBundle($bundle, 'https://example.invalid', $cacheDir, 'dev', $trusted));
    echo "PHP offline security checks passed\n";
} finally {
    @unlink($cacheDir . '/revocation_manifest.json');
    @rmdir($cacheDir);
}
