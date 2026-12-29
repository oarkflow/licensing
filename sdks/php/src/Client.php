<?php

declare(strict_types=1);

namespace Oarkflow\Licensing;

use RuntimeException;

final class Client
{
    private string $serverUrl;
    private bool $allowInsecureHttp;
    private string $configDir;
    private string $licenseFile;
    private string $deviceKeyFile;
    private ?string $productID;
    private string $appName;
    private string $appVersion;
    private int $timeoutSeconds;
    /** @var string[] */
    private array $trustedSigningPublicKeysPem;
    private int $maxOfflineGraceSeconds;

    /**
     * @param array{server_url:string, trusted_signing_public_keys_pem:string[], allow_insecure_http?:bool, config_dir?:string, license_file?:string, device_key_file?:string, product_id?:string, app_name?:string, app_version?:string, timeout_seconds?:int, max_offline_grace_seconds?:int} $options trusted_signing_public_keys_pem is REQUIRED: server RSA signing public key(s) provisioned with the app, never fetched from the server/license.
     */
    public function __construct(array $options)
    {
        $this->serverUrl = rtrim((string)($options['server_url'] ?? ''), '/');
        if ($this->serverUrl === '') {
            throw new RuntimeException('server_url is required');
        }
        $this->allowInsecureHttp = (bool)($options['allow_insecure_http'] ?? false);
        if (!$this->allowInsecureHttp && str_starts_with($this->serverUrl, 'http://')) {
            throw new RuntimeException('insecure HTTP requires allow_insecure_http=true');
        }
        $home = getenv('HOME') ?: getcwd() ?: '.';
        $this->configDir = (string)($options['config_dir'] ?? ($home . DIRECTORY_SEPARATOR . '.licensing'));
        $this->licenseFile = (string)($options['license_file'] ?? ($this->configDir . DIRECTORY_SEPARATOR . '.license.dat'));
        $this->deviceKeyFile = (string)($options['device_key_file'] ?? ($this->configDir . DIRECTORY_SEPARATOR . 'device_ed25519.json'));
        $this->productID = isset($options['product_id']) ? (string)$options['product_id'] : null;
        $this->appName = (string)($options['app_name'] ?? 'php-sdk');
        $this->appVersion = (string)($options['app_version'] ?? '0.1.0');
        $this->timeoutSeconds = (int)($options['timeout_seconds'] ?? 15);
        $trusted = $options['trusted_signing_public_keys_pem'] ?? [];
        if (!is_array($trusted) || $trusted === []) {
            throw new RuntimeException('trusted_signing_public_keys_pem is required: provision the server signing public key with the application');
        }
        $this->trustedSigningPublicKeysPem = array_values(array_map('strval', $trusted));
        $this->maxOfflineGraceSeconds = (int)($options['max_offline_grace_seconds'] ?? 7 * 86400);
        $this->appVersion = $this->appVersion === '0.1.0' && !isset($options['app_version']) ? '0.3.0' : $this->appVersion;
    }

    public function licenseFile(): string
    {
        return $this->licenseFile;
    }

    /**
     * @return array{secret_key:string, public_key:string, fingerprint:string, key_id:string, key_provider:string}
     */
    public function deviceIdentity(): array
    {
        if (!is_dir($this->configDir)) {
            mkdir($this->configDir, 0700, true);
        }
        return Device::loadOrCreateIdentity($this->deviceKeyFile);
    }

    /**
     * @return array<string,mixed>
     */
    public function requestDeviceChallenge(string $purpose): array
    {
        return $this->request('POST', '/api/device/challenge', ['purpose' => $purpose]);
    }

    /**
     * @param array{email:string, client_id:string, license_key:string} $credentials
     * @param array{product_id?:string, replacement_token?:string, license_file?:string} $options
     * @return array{response:array<string,mixed>, stored:array<string,string>}
     */
    public function activate(array $credentials, array $options = []): array
    {
        $identity = $this->deviceIdentity();
        $request = [
            'email' => $credentials['email'],
            'client_id' => $credentials['client_id'],
            'license_key' => $credentials['license_key'],
            'device_fingerprint' => $identity['fingerprint'],
            'product_id' => $options['product_id'] ?? $this->productID,
            'replacement_token' => $options['replacement_token'] ?? null,
        ];
        $request = array_filter($request, static fn($value) => $value !== null && $value !== '');
        $request['device_proof'] = Device::buildProof($identity, $this->requestDeviceChallenge('activate'), 'activate', $request);
        $response = $this->request('POST', '/api/activate', $request, $request);
        if (empty($response['success'])) {
            throw new RuntimeException((string)($response['message'] ?? 'activation failed'));
        }
        $stored = self::storedLicenseFromActivationResponse($response, $identity['fingerprint'], $this->trustedSigningPublicKeysPem);
        // Decrypt + expiry/revocation/product check BEFORE persisting.
        License::decrypt($stored, $identity['fingerprint'], $this->trustedSigningPublicKeysPem, false, $options['product_id'] ?? $this->productID, $identity['secret_key']);
        License::checkAndAdvanceClockWatermark($this->configDir);
        $this->saveStoredLicense((string)($options['license_file'] ?? $this->licenseFile), $stored);
        return ['response' => $response, 'stored' => $stored];
    }

    /**
     * @param array{email:string, client_id:string, license_key:string} $credentials
     * @param array{product_id?:string, license_file?:string} $options
     * @return array{response:array<string,mixed>, stored:array<string,string>}
     */
    public function verify(array $credentials, array $options = []): array
    {
        $identity = $this->deviceIdentity();
        $request = [
            'email' => $credentials['email'],
            'client_id' => $credentials['client_id'],
            'license_key' => $credentials['license_key'],
            'device_fingerprint' => $identity['fingerprint'],
            'product_id' => $options['product_id'] ?? $this->productID,
        ];
        $request = array_filter($request, static fn($value) => $value !== null && $value !== '');
        $request['device_proof'] = Device::buildProof($identity, $this->requestDeviceChallenge('verify'), 'verify', $request);
        $response = $this->request('POST', '/api/verify', $request, $request);
        if (empty($response['success'])) {
            throw new RuntimeException((string)($response['message'] ?? 'verification failed'));
        }
        $stored = self::storedLicenseFromActivationResponse($response, $identity['fingerprint'], $this->trustedSigningPublicKeysPem);
        // Decrypt + expiry/revocation/product check BEFORE persisting.
        License::decrypt($stored, $identity['fingerprint'], $this->trustedSigningPublicKeysPem, false, $options['product_id'] ?? $this->productID, $identity['secret_key']);
        License::checkAndAdvanceClockWatermark($this->configDir);
        $this->saveStoredLicense((string)($options['license_file'] ?? $this->licenseFile), $stored);
        return ['response' => $response, 'stored' => $stored];
    }

    /** Verify the stored license locally (trusted signature, expiry,
     * revocation, product, clock watermark, offline grace). */
    public function verifyLocal(array $options = []): array
    {
        $identity = $this->deviceIdentity();
        $path = (string)($options['license_file'] ?? $this->licenseFile);
        $raw = @file_get_contents($path);
        $stored = $raw === false ? null : json_decode($raw, true);
        if (!is_array($stored)) {
            throw new RuntimeException('stored license not found or invalid');
        }
        License::checkAndAdvanceClockWatermark($this->configDir);
        $result = License::decrypt($stored, $identity['fingerprint'], $this->trustedSigningPublicKeysPem, false, $options['product_id'] ?? $this->productID, $identity['secret_key']);
        $lastCheck = isset($result['license']['last_check_at']) ? strtotime((string)$result['license']['last_check_at']) : false;
        if ($lastCheck !== false && time() - $lastCheck > $this->maxOfflineGraceSeconds && ($result['license']['check_mode'] ?? '') !== 'none') {
            throw new RuntimeException('offline grace exceeded; server verification required');
        }
        return $result['license'];
    }

    /**
     * @param array<string,mixed> $request
     * @return array<string,mixed>
     */
    public function startTrial(array $request): array
    {
        $identity = $this->deviceIdentity();
        $request['device_fingerprint'] = $identity['fingerprint'];
        $request['product_id'] = $request['product_id'] ?? $this->productID;
        $proofRequest = [
            'email' => (string)($request['email'] ?? ''),
            'client_id' => '',
            'license_key' => '',
            'device_fingerprint' => $identity['fingerprint'],
            'product_id' => (string)($request['product_id'] ?? ''),
        ];
        $request['device_proof'] = Device::buildProof($identity, $this->requestDeviceChallenge('trial'), 'trial', $proofRequest);
        $response = $this->request('POST', '/api/trial', $request);
        if (empty($response['success']) || empty($response['encrypted_license'])) {
            throw new RuntimeException((string)($response['message'] ?? 'trial response missing signed license payload; refusing unverified trial'));
        }
        $stored = self::storedLicenseFromActivationResponse($response, $identity['fingerprint'], $this->trustedSigningPublicKeysPem);
        License::decrypt($stored, $identity['fingerprint'], $this->trustedSigningPublicKeysPem, false, $this->productID, $identity['secret_key']);
        License::checkAndAdvanceClockWatermark($this->configDir);
        $this->saveStoredLicense($this->licenseFile, $stored);
        return ['response' => $response, 'stored' => $stored];
    }

    /**
     * @return array<string,mixed>
     */
    public function checkTrial(?string $deviceFingerprint = null): array
    {
        $fingerprint = $deviceFingerprint ?: $this->deviceIdentity()['fingerprint'];
        return $this->request('POST', '/api/trial/check', ['device_fingerprint' => $fingerprint, 'product_id' => $this->productID]);
    }

    /**
     * @param array<string,mixed> $response
     * @return array<string,string>
     */
    public static function storedLicenseFromActivationResponse(array $response, string $deviceFingerprint, array $trustedSigningPublicKeysPem): array
    {
        foreach (['encrypted_license', 'signature', 'public_key', 'expires_at'] as $field) {
            if (empty($response[$field])) {
                throw new RuntimeException("activation response missing {$field}");
            }
        }
        $hex = static function (string $field) use ($response): string {
            $value = (string)$response[$field];
            if ($value === '' || strlen($value) % 2 !== 0 || !ctype_xdigit($value)) {
                throw new RuntimeException("activation response field {$field} is not valid hex");
            }
            $bin = hex2bin($value);
            if ($bin === false) {
                throw new RuntimeException("activation response field {$field} is not valid hex");
            }
            return $bin;
        };
        $envelopeRaw = $hex('encrypted_license');
        $signature = $hex('signature');
        $publicKeyDer = self::pemToDer((string)$response['public_key']);
        $envelope = json_decode($envelopeRaw, true);
        if (!is_array($envelope) || ($envelope['v'] ?? null) !== 2 || ($envelope['alg'] ?? null) !== 'x25519-hkdf-sha256-aes256gcm') {
            throw new RuntimeException('legacy license format rejected; re-activate against a 0.2.0 server');
        }
        if (($envelope['fingerprint'] ?? null) !== trim($deviceFingerprint)) {
            throw new RuntimeException('license envelope fingerprint mismatch');
        }
        // Verify BEFORE returning anything for persistence: response key must
        // be in the caller-provisioned trusted set and the RSA-PSS signature
        // over the v2 envelope digest preimage must verify.
        License::assertTrustedKey($publicKeyDer, $trustedSigningPublicKeysPem);
        if (!hash_equals(hash('sha256', $publicKeyDer), (string)($envelope['signing_key_id'] ?? ''))) {
            throw new RuntimeException('license envelope signing key mismatch');
        }
        $preimage = "licensing/license-envelope/v2\n" . $envelopeRaw . "\x00" . trim($deviceFingerprint);
        if (!Crypto::verifySignature($preimage, $signature, (string)$response['public_key'])) {
            throw new RuntimeException('activation response signature invalid');
        }
        return [
            'version' => 2,
            'envelope' => base64_encode($envelopeRaw),
            'signing_key_id' => (string)$envelope['signing_key_id'],
            'serial' => (int)$envelope['serial'],
            'signature' => base64_encode($signature),
            'public_key' => base64_encode($publicKeyDer),
            'device_fingerprint' => $deviceFingerprint,
            'expires_at' => (string)$response['expires_at'],
        ];
    }

    /**
     * @param array<string,string> $stored
     */
    public function saveStoredLicense(string $path, array $stored): void
    {
        $dir = dirname($path);
        if (!is_dir($dir)) {
            mkdir($dir, 0700, true);
        }
        $tmp = $path . '.tmp';
        $fh = fopen($tmp, 'wb');
        if ($fh === false) {
            throw new RuntimeException('failed to write stored license');
        }
        chmod($tmp, 0600);
        fwrite($fh, json_encode($stored, JSON_PRETTY_PRINT | JSON_THROW_ON_ERROR));
        fclose($fh);
        rename($tmp, $path);
    }

    /**
     * @param array<string,mixed>|null $body
     * @param array<string,mixed>|null $licenseHeaders
     * @return array<string,mixed>
     */
    private function request(string $method, string $path, ?array $body = null, ?array $licenseHeaders = null): array
    {
        $headers = [
            'Content-Type: application/json',
            'User-Agent: ' . $this->appName . '/' . $this->appVersion,
            'X-App-Version: ' . $this->appVersion,
        ];
        if ($licenseHeaders !== null) {
            if (!empty($licenseHeaders['device_fingerprint'])) {
                $headers[] = 'X-Device-Fingerprint: ' . $licenseHeaders['device_fingerprint'];
            }
            if (!empty($licenseHeaders['license_key'])) {
                $headers[] = 'X-License-Key: ' . strtoupper(str_replace(['-', ' '], '', (string)$licenseHeaders['license_key']));
            }
        }
        $payload = $body === null ? '' : json_encode($body, JSON_THROW_ON_ERROR);
        $status = 0;
        if (function_exists('curl_init')) {
            $ch = curl_init($this->serverUrl . $path);
            if ($ch === false) {
                throw new RuntimeException('failed to initialize curl');
            }
            curl_setopt_array($ch, [
                CURLOPT_CUSTOMREQUEST => $method,
                CURLOPT_HTTPHEADER => $headers,
                CURLOPT_RETURNTRANSFER => true,
                CURLOPT_TIMEOUT => $this->timeoutSeconds,
                CURLOPT_FOLLOWLOCATION => false, // never resend license-key headers on redirect
                CURLOPT_SSL_VERIFYPEER => true,
                CURLOPT_SSL_VERIFYHOST => 2,
            ]);
            if ($method !== 'GET') {
                curl_setopt($ch, CURLOPT_POSTFIELDS, $payload);
            }
            $raw = curl_exec($ch);
            if ($raw === false) {
                $err = curl_error($ch);
                curl_close($ch);
                throw new RuntimeException("request failed: {$method} {$path}: {$err}");
            }
            $status = (int)curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
            curl_close($ch);
        } else {
            $context = stream_context_create([
                'http' => [
                    'method' => $method,
                    'header' => implode("\r\n", $headers),
                    'content' => $payload,
                    'timeout' => $this->timeoutSeconds,
                    'ignore_errors' => true,
                    'follow_location' => 0,
                ],
            ]);
            $raw = file_get_contents($this->serverUrl . $path, false, $context);
            if ($raw === false) {
                throw new RuntimeException("request failed: {$method} {$path}");
            }
            foreach ($http_response_header ?? [] as $header) {
                if (preg_match('/^HTTP\/\S+\s+(\d+)/', $header, $m)) {
                    $status = (int)$m[1];
                    break;
                }
            }
        }
        $json = json_decode($raw, true);
        if (!is_array($json)) {
            throw new RuntimeException("invalid JSON response from {$path}");
        }
        if ($status >= 300) {
            throw new RuntimeException((string)($json['error'] ?? $json['message'] ?? "request failed with status {$status}"));
        }
        return $json;
    }

    private static function pemToDer(string $pem): string
    {
        $clean = preg_replace('/-----BEGIN [^-]+-----|-----END [^-]+-----|\s+/', '', $pem);
        if ($clean === null || $clean === '') {
            throw new RuntimeException('invalid PEM public key');
        }
        $der = base64_decode($clean, true);
        if ($der === false) {
            throw new RuntimeException('failed to decode PEM public key');
        }
        return $der;
    }
}
