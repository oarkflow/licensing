<?php

declare(strict_types=1);

namespace Oarkflow\Licensing;

use phpseclib3\Crypt\PublicKeyLoader;
use phpseclib3\Crypt\RSA;
use phpseclib3\Crypt\RSA\PublicKey;
use phpseclib3\Crypt\Common\PrivateKey;
use phpseclib3\Crypt\EC;

/**
 * Cryptographic utilities for licensing SDK
 *
 * Provides secure cryptographic operations including:
 * - AES-256-GCM encryption/decryption
 * - RSA-PSS signature verification
 * - Ed25519 key generation and signing (v2.0+)
 * - SHA-256 hashing
 * - Secure random bytes generation
 */
final class Crypto
{
    private const TAG_LENGTH = 16;

    public static function hexToBinary(string $hex): string
    {
        if (strlen($hex) % 2 !== 0) {
            throw new \InvalidArgumentException('Hex string must have even length');
        }
        return hex2bin($hex) ?: '';
    }

    public static function deriveTransportKey(string $fingerprint, string $nonceHex): string
    {
        $material = $fingerprint . strtolower($nonceHex);
        return hash('sha256', $material, true);
    }

    public static function decryptAesGcm(string $ciphertext, string $nonce, string $key): string
    {
        if (strlen($ciphertext) <= self::TAG_LENGTH) {
            throw new \RuntimeException('Ciphertext too small for AES-GCM tag');
        }
        $tag = substr($ciphertext, -self::TAG_LENGTH);
        $payload = substr($ciphertext, 0, -self::TAG_LENGTH);
        $plaintext = openssl_decrypt($payload, 'aes-256-gcm', $key, \OPENSSL_RAW_DATA, $nonce, $tag);
        if ($plaintext === false) {
            throw new \RuntimeException('AES-GCM decryption failed: ' . openssl_error_string());
        }
        return $plaintext;
    }

    public static function encryptAesGcm(string $plaintext, string $nonce, string $key): string
    {
        $tag = '';
        $ciphertext = openssl_encrypt($plaintext, 'aes-256-gcm', $key, \OPENSSL_RAW_DATA, $nonce, $tag);
        if ($ciphertext === false) {
            throw new \RuntimeException('AES-GCM encryption failed: ' . openssl_error_string());
        }
        return $ciphertext . $tag;
    }

    public static function verifySignature(string $payload, string $signature, string $publicKeyPem): bool
    {
        try {
            $baseKey = PublicKeyLoader::loadPublicKey($publicKeyPem);
        } catch (\Throwable $e) {
            throw new \RuntimeException('Failed to parse public key', 0, $e);
        }
        if (!$baseKey instanceof PublicKey) {
            throw new \RuntimeException('Loaded key is not an RSA public key');
        }
        // Go's rsa.SignPSS with nil options uses PSSSaltLengthAuto which equals
        // the maximum possible salt length: (keyBits/8) - hashLen - 2.
        // For 2048-bit RSA with SHA-256: 256 - 32 - 2 = 222 bytes.
        // We calculate this dynamically from the key size.
        $keyBits = $baseKey->getLength();
        $hashLen = 32; // SHA-256
        $maxSaltLen = (int)($keyBits / 8) - $hashLen - 2;
        /** @var PublicKey $rsaKey */
        $rsaKey = $baseKey
            ->withPadding(RSA::SIGNATURE_PSS)
            ->withHash('sha256')
            ->withMGFHash('sha256')
            ->withSaltLength($maxSaltLen);
        return $rsaKey->verify($payload, $signature);
    }

    /**
     * Generate Ed25519 key pair for SSH authentication
     *
     * @return array{private: string, public: string} PEM-encoded keys
     */
    public static function generateEd25519KeyPair(): array
    {
        $privateKey = EC::createKey('Ed25519');
        $publicKey = $privateKey->getPublicKey();

        return [
            'private' => $privateKey->toString('PKCS8'),
            'public' => $publicKey->toString('PKCS8'),
        ];
    }

    /**
     * Sign data with Ed25519 private key
     *
     * @param string $privateKeyPem PEM-encoded Ed25519 private key
     * @param string $data Data to sign
     * @return string Base64-encoded signature
     */
    public static function signEd25519(string $privateKeyPem, string $data): string
    {
        $privateKey = PublicKeyLoader::load($privateKeyPem);
        if (!$privateKey instanceof PrivateKey) {
            throw new \RuntimeException('Invalid Ed25519 private key');
        }
        $signature = $privateKey->sign($data);
        return base64_encode($signature);
    }

    /**
     * Verify Ed25519 signature
     *
     * @param string $publicKeyPem PEM-encoded Ed25519 public key
     * @param string $data Original data
     * @param string $signature Base64-encoded signature
     * @return bool True if signature is valid
     */
    public static function verifyEd25519(string $publicKeyPem, string $data, string $signature): bool
    {
        try {
            $publicKey = PublicKeyLoader::load($publicKeyPem);
            $signatureBytes = base64_decode($signature, true);
            if ($signatureBytes === false) {
                return false;
            }
            return $publicKey->verify($data, $signatureBytes);
        } catch (\Throwable $e) {
            return false;
        }
    }

    /**
     * Compute SHA-256 hash of data
     *
     * @param string $data Data to hash
     * @param bool $binary Return binary hash instead of hex
     * @return string Hash value
     */
    public static function computeSHA256(string $data, bool $binary = false): string
    {
        return hash('sha256', $data, $binary);
    }

    /**
     * Compute SHA-256 hash of file
     *
     * @param string $filepath Path to file
     * @param bool $binary Return binary hash instead of hex
     * @return string Hash value
     */
    public static function computeFileSHA256(string $filepath, bool $binary = false): string
    {
        $hash = hash_file('sha256', $filepath, $binary);
        if ($hash === false) {
            throw new \RuntimeException("Failed to compute hash of file: $filepath");
        }
        return $hash;
    }

    /**
     * Generate cryptographically secure random bytes
     *
     * @param int $length Number of bytes
     * @return string Random bytes
     */
    public static function secureRandomBytes(int $length): string
    {
        if ($length < 1) {
            throw new \InvalidArgumentException('Length must be positive');
        }
        return random_bytes($length);
    }

    /**
     * Securely delete a file by overwriting with random data
     *
     * @param string $filepath Path to file
     * @return bool True on success
     */
    public static function secureDelete(string $filepath): bool
    {
        if (!file_exists($filepath)) {
            return true;
        }

        $size = filesize($filepath);
        if ($size === false || $size === 0) {
            return unlink($filepath);
        }

        // Overwrite with random data 3 times
        $fp = fopen($filepath, 'r+b');
        if ($fp === false) {
            throw new \RuntimeException("Cannot open file for secure deletion: $filepath");
        }

        try {
            for ($i = 0; $i < 3; $i++) {
                fseek($fp, 0);
                fwrite($fp, self::secureRandomBytes($size));
                fflush($fp);
            }
            fclose($fp);
            return unlink($filepath);
        } catch (\Throwable $e) {
            fclose($fp);
            throw $e;
        }
    }

    /**
     * Open a v2 device-sealed envelope (x25519-hkdf-sha256-aes256gcm)
     * with the enrolled Ed25519 device secret key (sodium secret key:
     * 64-byte seed||public, or bare 32-byte seed). Mirrors Go
     * pkg/crypto/device_envelope.go and the TypeScript SDK exactly:
     * private scalar = clamp(SHA-512(seed)[0:32]), public point
     * u=(1+y)/(1-y) mod 2^255-19, ephemeral X25519 ECDH via libsodium
     * scalarmult, HKDF-SHA256 bound to both public keys + fingerprint,
     * AES-256-GCM with the length-prefixed header as AAD.
     *
     * Requires ext-sodium and ext-bcmath or ext-gmp (public-point
     * conversion). Missing extensions fail closed; there is no legacy
     * fingerprint-derived fallback.
     *
     * RSA-OAEP envelopes (rsa-oaep-sha256-aes256gcm, TPM/RSA devices)
     * are NOT supported here: PHP's openssl_private_decrypt cannot set
     * OAEP SHA-256/MGF1-SHA-256 or the label Go uses, so attempting it
     * would either fail or silently weaken parameters. Use the Go SDK
     * for RSA/TPM device keys.
     *
     * @param array<string,mixed> $envelope decoded envelope JSON
     */
    public static function openDeviceEnvelope(array $envelope, string $deviceSecretKey): string
    {
        if (($envelope['v'] ?? null) !== 2) {
            throw new \RuntimeException('unsupported license envelope version');
        }
        $alg = (string)($envelope['alg'] ?? '');
        if ($alg === 'rsa-oaep-sha256-aes256gcm') {
            throw new \RuntimeException('unsupported envelope: PHP SDK cannot open RSA-OAEP device envelopes (openssl_private_decrypt cannot set OAEP SHA-256/label); use the Go SDK for RSA/TPM device keys');
        }
        if ($alg !== 'x25519-hkdf-sha256-aes256gcm') {
            throw new \RuntimeException('unsupported license envelope algorithm: ' . $alg);
        }
        if (!function_exists('sodium_crypto_scalarmult')) {
            throw new \RuntimeException('PHP sodium extension is required to decrypt v2 device-sealed licenses');
        }
        $seed = null;
        $public = null;
        if (strlen($deviceSecretKey) === SODIUM_CRYPTO_SIGN_SECRETKEYBYTES) {
            $seed = substr($deviceSecretKey, 0, 32);
            $public = substr($deviceSecretKey, 32, 32);
        } elseif (strlen($deviceSecretKey) === SODIUM_CRYPTO_SIGN_SEEDBYTES) {
            $seed = $deviceSecretKey;
            $pair = sodium_crypto_sign_seed_keypair($seed);
            $public = sodium_crypto_sign_publickey($pair);
        } else {
            throw new \RuntimeException('device secret key must be a sodium Ed25519 secret key (64 bytes) or seed (32 bytes)');
        }
        $ephemeralRaw = base64_decode((string)($envelope['ephemeral_public_key'] ?? ''), true);
        $nonce = base64_decode((string)($envelope['nonce'] ?? ''), true);
        $ciphertext = base64_decode((string)($envelope['ciphertext'] ?? ''), true);
        if ($ephemeralRaw === false || strlen($ephemeralRaw) !== 32
            || $nonce === false || strlen($nonce) !== 12
            || $ciphertext === false || strlen($ciphertext) <= self::TAG_LENGTH) {
            throw new \RuntimeException('license envelope is malformed');
        }
        $scalar = substr(hash('sha512', $seed, true), 0, 32);
        $scalar[0] = chr(ord($scalar[0]) & 248);
        $scalar[31] = chr((ord($scalar[31]) & 127) | 64);
        try {
            $shared = sodium_crypto_scalarmult($scalar, $ephemeralRaw);
        } catch (\Throwable $e) {
            throw new \RuntimeException('device envelope decryption failed (invalid ephemeral key)', 0, $e);
        }
        if (hash_equals(str_repeat("\x00", 32), $shared)) {
            throw new \RuntimeException('device envelope decryption failed (small-order ephemeral key)');
        }
        $deviceXPublic = self::ed25519PublicKeyToX25519($public);
        $salt = hash('sha256', $ephemeralRaw . $deviceXPublic, true);
        $info = 'licensing/device-envelope/v2/' . trim((string)($envelope['fingerprint'] ?? ''));
        $contentKey = hash_hkdf('sha256', $shared, 32, $info, $salt);
        $tag = substr($ciphertext, -self::TAG_LENGTH);
        $payload = substr($ciphertext, 0, -self::TAG_LENGTH);
        $plaintext = openssl_decrypt(
            $payload,
            'aes-256-gcm',
            $contentKey,
            \OPENSSL_RAW_DATA,
            $nonce,
            $tag,
            self::envelopeHeaderBytes($envelope)
        );
        if ($plaintext === false) {
            throw new \RuntimeException('device envelope decryption failed (wrong device key or tampered envelope)');
        }
        return $plaintext;
    }

    /** Ed25519 public key (raw 32B) -> X25519 u-coordinate (raw 32B, LE). */
    public static function ed25519PublicKeyToX25519(string $public): string
    {
        if (strlen($public) !== 32) {
            throw new \RuntimeException('invalid ed25519 public key size');
        }
        $yBytes = $public;
        $yBytes[31] = chr(ord($yBytes[31]) & 0x7f);
        if (function_exists('gmp_init')) {
            $p = gmp_sub(gmp_pow(2, 255), 19);
            $y = gmp_import(strrev($yBytes), 1, GMP_MSW_FIRST | GMP_BIG_ENDIAN);
            if (gmp_cmp($y, $p) >= 0) {
                throw new \RuntimeException('ed25519 public key y-coordinate out of range');
            }
            $denom = gmp_mod(gmp_sub(1, $y), $p);
            if (gmp_cmp($denom, 0) === 0) {
                throw new \RuntimeException('ed25519 public key maps to infinity');
            }
            $inv = gmp_powm($denom, gmp_sub($p, 2), $p);
            $u = gmp_mod(gmp_mul(gmp_mod(gmp_add(1, $y), $p), $inv), $p);
            $be = gmp_export($u, 1, GMP_MSW_FIRST | GMP_BIG_ENDIAN);
            return strrev(str_pad($be, 32, "\x00", STR_PAD_LEFT));
        }
        if (!function_exists('bcadd')) {
            throw new \RuntimeException('PHP ext-bcmath or ext-gmp is required to decrypt v2 device-sealed licenses');
        }
        $p = bcsub(bcpow('2', '255'), '19');
        $y = '0';
        for ($i = 31; $i >= 0; $i--) {
            $y = bcadd(bcmul($y, '256'), (string)ord($yBytes[$i]));
        }
        if (bccomp($y, $p) >= 0) {
            throw new \RuntimeException('ed25519 public key y-coordinate out of range');
        }
        $denom = bcmod(bcsub('1', $y), $p);
        if (bccomp($denom, '0') < 0) {
            $denom = bcadd($denom, $p);
        }
        if ($denom === '0') {
            throw new \RuntimeException('ed25519 public key maps to infinity');
        }
        $inv = bcpowmod($denom, bcsub($p, '2'), $p);
        $u = bcmod(bcmul(bcmod(bcadd('1', $y), $p), $inv), $p);
        $out = '';
        for ($i = 0; $i < 32; $i++) {
            $out .= chr((int)bcmod($u, '256'));
            $u = bcdiv($u, '256', 0);
        }
        return $out;
    }

    /** @param array<string,mixed> $envelope */
    private static function envelopeHeaderBytes(array $envelope): string
    {
        $fields = [
            'licensing/device-envelope/v2',
            (string)($envelope['v'] ?? ''),
            (string)($envelope['alg'] ?? ''),
            (string)($envelope['signing_key_id'] ?? ''),
            (string)($envelope['fingerprint'] ?? ''),
            self::uint64BE((int)($envelope['issued_at'] ?? 0)),
            self::uint64BE((int)($envelope['serial'] ?? 0)),
            (string)($envelope['ephemeral_public_key'] ?? ''),
            (string)($envelope['wrapped_key'] ?? ''),
        ];
        $out = '';
        foreach ($fields as $field) {
            $out .= self::uint64BE(strlen($field)) . $field;
        }
        return $out;
    }

    private static function uint64BE(int $value): string
    {
        return pack('NN', ($value >> 32) & 0xffffffff, $value & 0xffffffff);
    }
}
