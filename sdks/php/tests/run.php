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

exit($fail === 0 ? 0 : 1);
