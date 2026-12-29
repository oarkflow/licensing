<?php
declare(strict_types=1);

// Verifies Go-produced v2 fixtures (docs/fixtures/v2): the PHP SDK verifies
// envelope/manifest/bundle signatures over exact raw bytes and fails closed
// on envelope decryption (not yet implemented) and legacy v1 files.
use Oarkflow\Licensing\Client;
use Oarkflow\Licensing\License;
use Oarkflow\Licensing\Offline;

require __DIR__ . '/../vendor/autoload.php';
$repoRoot = realpath(__DIR__ . '/../../..');
if ($repoRoot === false) {
    throw new RuntimeException('Failed to resolve repository root');
}
$v2 = $repoRoot . '/docs/fixtures/v2';
$meta = json_decode(file_get_contents($v2 . '/fixture_meta.json'), true, 512, JSON_THROW_ON_ERROR);
$resp = json_decode(file_get_contents($v2 . '/activation_response_v2.json'), true, 512, JSON_THROW_ON_ERROR);
$fp = $resp['_fixture_device_fingerprint'];

$stored = Client::storedLicenseFromActivationResponse($resp, $fp, [$resp['public_key']]);
try {
    License::decrypt($stored, $fp, [$resp['public_key']]);
    throw new RuntimeException('expected unsupported-envelope failure');
} catch (RuntimeException $e) {
    if (!str_contains($e->getMessage(), 'unsupported envelope')) {
        throw $e;
    }
}
$legacy = json_decode(file_get_contents($repoRoot . '/docs/fixtures/v1/stored_license.json'), true, 512, JSON_THROW_ON_ERROR);
try {
    License::decrypt($legacy, $legacy['device_fingerprint'], [$resp['public_key']], true);
    throw new RuntimeException('expected legacy rejection');
} catch (RuntimeException $e) {
    if (!str_contains($e->getMessage(), 'legacy license format rejected')) {
        throw $e;
    }
}

// Offline: cache the fixture manifest verbatim, then verify the bundle.
// Trusted keys are PEM in this SDK; build PEM from the raw fixture key.
$cacheDir = sys_get_temp_dir() . '/lic-php-fixture-' . bin2hex(random_bytes(4));
mkdir($cacheDir, 0700, true);
file_put_contents($cacheDir . '/revocation_manifest.json', file_get_contents($v2 . '/revocation_manifest_response.json'));
$trusted = [$meta['signing_key_id'] => Offline::rawEd25519ToPem(base64_decode($meta['public_key_base64'], true))];
// Fixture timestamps are fixed; use a wide max age for verification.
$payload = Offline::verifySignedBundle(
    file_get_contents($v2 . '/offline_bundle.json'),
    'https://fixture.invalid',
    $cacheDir,
    $meta['device_fingerprint'],
    $trusted,
    3650 * 86400
);
if (($payload['license_id'] ?? null) !== 'lic-fixture-1' || ($payload['uses_remaining'] ?? null) !== 2) {
    throw new RuntimeException('offline bundle fixture mismatch');
}
echo "PHP SDK v2 fixture verification passed (envelope decrypt fails closed)" . PHP_EOL;
