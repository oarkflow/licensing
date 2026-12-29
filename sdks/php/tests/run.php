<?php
// Dependency-free unit tests: php tests/run.php (requires ext-openssl, ext-sodium;
// signature verification uses phpseclib via vendor/autoload.php when present).
declare(strict_types=1);
$autoload = __DIR__ . '/../vendor/autoload.php';
if (file_exists($autoload)) { require $autoload; }
foreach (glob(__DIR__ . '/../src/*.php') as $f) { require_once $f; }
use Oarkflow\Licensing\Client;
use Oarkflow\Licensing\License;

$fail = 0;
function check(string $name, callable $fn): void {
    global $fail;
    try { $fn(); echo "ok - $name\n"; }
    catch (Throwable $e) { $fail++; echo "FAIL - $name: {$e->getMessage()}\n"; }
}
function expectThrow(callable $fn, string $needle): void {
    try { $fn(); } catch (Throwable $e) {
        if (str_contains($e->getMessage(), $needle)) { return; }
        throw new RuntimeException("wrong error: {$e->getMessage()}");
    }
    throw new RuntimeException('expected exception, got none');
}

check('client fails closed without trusted keys', function () {
    expectThrow(fn() => new Client(['server_url' => 'https://example.com']), 'trusted_signing_public_keys_pem is required');
});

check('malformed hex in activation response rejected (not empty blob)', function () {
    $key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
    $pem = openssl_pkey_get_details($key)['key'];
    expectThrow(fn() => Client::storedLicenseFromActivationResponse([
        'encrypted_license' => 'zz', 'nonce' => 'aabb', 'signature' => 'aabb',
        'public_key' => $pem, 'expires_at' => '2999-01-01T00:00:00Z',
    ], 'fp:v2:ed25519:' . str_repeat('ab', 32), [$pem]), 'not valid hex');
});

check('forged self-signed response rejected against trusted set', function () {
    $server = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
    $attacker = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
    $trustedPem = openssl_pkey_get_details($server)['key'];
    $attackerPem = openssl_pkey_get_details($attacker)['key'];
    expectThrow(fn() => Client::storedLicenseFromActivationResponse([
        'encrypted_license' => bin2hex('ciphertext'), 'nonce' => bin2hex(random_bytes(12)),
        'signature' => bin2hex(random_bytes(256)), 'public_key' => $attackerPem,
        'expires_at' => '2999-01-01T00:00:00Z',
    ], 'fp:v2:ed25519:' . str_repeat('ab', 32), [$trustedPem]), 'legacy license format rejected');
});

check('clock watermark rollback fails closed', function () {
    $dir = sys_get_temp_dir() . '/lic-wm-' . bin2hex(random_bytes(4));
    License::checkAndAdvanceClockWatermark($dir, time() + 86400);
    expectThrow(fn() => License::checkAndAdvanceClockWatermark($dir, time()), 'rollback');
});

check('legacy stored license decrypt rejected', function () {
    expectThrow(fn() => License::decrypt([
        'encrypted_data' => base64_encode('x'), 'nonce' => base64_encode('y'),
        'signature' => base64_encode('z'), 'public_key' => base64_encode('k'),
        'device_fingerprint' => 'fp:v2:ed25519:' . str_repeat('ab', 32),
        'expires_at' => '2999-01-01T00:00:00Z',
    ], 'fp:v2:ed25519:' . str_repeat('ab', 32), ['pem'], true), 'legacy license format rejected');
});


// Go-produced v2 fixtures (docs/fixtures/v2): envelope decrypt + adversarial.
// Requires vendor/autoload.php (phpseclib RSA-PSS verify) + ext-sodium/bcmath.
$v2dir = __DIR__ . '/../../../docs/fixtures/v2';
check('Go v2 device envelope fixture decrypts only with device secret', function () use ($v2dir) {
    if (!class_exists('phpseclib3\\Crypt\\RSA')) {
        echo "skip - phpseclib not installed (composer install)\n";
        return;
    }
    $resp = json_decode(file_get_contents($v2dir . '/activation_response_v2.json'), true, 512, JSON_THROW_ON_ERROR);
    $fp = $resp['_fixture_device_fingerprint'];
    $stored = Client::storedLicenseFromActivationResponse($resp, $fp, [$resp['public_key']]);
    // Fixture device key is PKCS8 PEM; seed is the last 32 DER bytes.
    $pem = file_get_contents($v2dir . '/test_only_device_key.pem');
    $der = base64_decode(preg_replace('/-----[^-]+-----|\s+/', '', $pem), true);
    $seed = substr($der, -32);
    $result = License::decrypt($stored, $fp, [$resp['public_key']], false, 'prod-fixture', $seed);
    if (($result['license']['id'] ?? null) !== 'lic-fixture-1') {
        throw new RuntimeException('unexpected license id');
    }
    // No device secret: fail closed after signature verification.
    expectThrow(fn() => License::decrypt($stored, $fp, [$resp['public_key']]), 'requires the enrolled device secret key');
    // Wrong device secret: GCM authentication must fail.
    $other = sodium_crypto_sign_seed_keypair(random_bytes(32));
    expectThrow(
        fn() => License::decrypt($stored, $fp, [$resp['public_key']], false, null, sodium_crypto_sign_secretkey($other)),
        'decryption failed'
    );
    // Tampered signature: rejected before decryption.
    $tampered = $stored;
    $tampered['signature'] = base64_encode(random_bytes(256));
    expectThrow(fn() => License::decrypt($tampered, $fp, [$resp['public_key']], false, null, $seed), 'signature invalid');
    // Tampered expiry: stored expiry must match signed license expiry.
    $tampered = $stored;
    $tampered['expires_at'] = '2999-01-01T00:00:00Z';
    expectThrow(fn() => License::decrypt($tampered, $fp, [$resp['public_key']], false, null, $seed), 'expiry does not match');
});

check('offline bundle tamper and manifest rollback fail closed', function () use ($v2dir) {
    if (!class_exists('phpseclib3\\Crypt\\RSA')) {
        echo "skip - phpseclib not installed (composer install)\n";
        return;
    }
    $meta = json_decode(file_get_contents($v2dir . '/fixture_meta.json'), true, 512, JSON_THROW_ON_ERROR);
    $trusted = [$meta['signing_key_id'] => \Oarkflow\Licensing\Offline::rawEd25519ToPem(base64_decode($meta['public_key_base64']))];
    $bundle = file_get_contents($v2dir . '/offline_bundle.json');
    $dir = sys_get_temp_dir() . '/lic-off-' . bin2hex(random_bytes(4));
    mkdir($dir, 0700, true);
    copy($v2dir . '/revocation_manifest_response.json', $dir . '/revocation_manifest.json');
    $tampered = str_replace('lic-fixture-1', 'lic-fixture-9', $bundle);
    expectThrow(
        fn() => \Oarkflow\Licensing\Offline::verifySignedBundle($tampered, 'https://x.example', $dir, $meta['device_fingerprint'], $trusted, 3650 * 86400),
        'signature'
    );
    // Rollback: floor above the fixture manifest serial must refuse it.
    file_put_contents($dir . '/.manifest-floor.json', json_encode(['serial' => 999]));
    expectThrow(
        fn() => \Oarkflow\Licensing\Offline::verifySignedBundle($bundle, 'https://x.example', $dir, $meta['device_fingerprint'], $trusted, 3650 * 86400),
        'rollback'
    );
});

exit($fail === 0 ? 0 : 1);
