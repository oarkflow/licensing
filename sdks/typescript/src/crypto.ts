import type { KeyLike } from "node:crypto";
import {
    constants,
    createCipheriv,
    createDecipheriv,
    createHash,
    createPrivateKey,
    createPublicKey,
    diffieHellman,
    generateKeyPairSync,
    hkdfSync,
    randomBytes,
    sign as signData,
    verify as verifyRSA,
} from "node:crypto";
import { readFileSync, unlinkSync, writeFileSync } from "node:fs";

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

export function hexToBuffer(hex: string): Buffer {
    if (hex.length % 2 !== 0) {
        throw new Error("hex payload must have an even length");
    }
    return Buffer.from(hex, "hex");
}

/**
 * @deprecated Legacy v1 transport key: SHA256(fingerprint || hex(nonce)) is
 * computable from public data, so it provides no confidentiality. Kept only
 * so old imports fail loudly at the license layer, not here; 0.2.0 SDK code
 * never uses it to decrypt licenses.
 */
export function deriveTransportKey(fingerprint: string, nonce: Buffer): Buffer {
    const material = Buffer.from(fingerprint + nonce.toString("hex"), "utf8");
    return createHash("sha256").update(material).digest();
}

export function decryptAesGcm(encrypted: Buffer, nonce: Buffer, key: Buffer, aad?: Buffer): Buffer {
    if (encrypted.length <= 16) {
        throw new Error("encrypted payload too small for GCM tag");
    }
    const tag = encrypted.subarray(encrypted.length - 16);
    const ciphertext = encrypted.subarray(0, encrypted.length - 16);
    const decipher = createDecipheriv("aes-256-gcm", key, nonce);
    if (aad) decipher.setAAD(aad);
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
}

// ---- v2 device envelope (licensing 0.2.0) ----
// Mirrors Go pkg/crypto/device_envelope.go exactly: Ed25519 device key is
// converted to X25519 (SHA-512 of seed, clamped, for the private scalar;
// u=(1+y)/(1-y) mod 2^255-19 for the public point), ephemeral X25519 ECDH,
// HKDF-SHA256 bound to both public keys + fingerprint, AES-256-GCM with the
// length-prefixed header as AAD.

export interface DeviceEnvelope {
    v: number;
    alg: string;
    signing_key_id: string;
    fingerprint: string;
    issued_at: number;
    serial: number;
    ephemeral_public_key?: string;
    wrapped_key?: string;
    nonce: string;
    ciphertext: string;
}

export const DEVICE_ENVELOPE_ALG_X25519 = "x25519-hkdf-sha256-aes256gcm";

export function parseDeviceEnvelope(raw: Buffer): DeviceEnvelope {
    let env: DeviceEnvelope;
    try { env = JSON.parse(raw.toString("utf8")) as DeviceEnvelope; }
    catch { throw new Error("legacy license format rejected; re-activate against a 0.2.0 server"); }
    if (env.v !== 2 || env.alg !== DEVICE_ENVELOPE_ALG_X25519 || !env.signing_key_id || !env.fingerprint || !env.nonce || !env.ciphertext || !env.ephemeral_public_key) {
        throw new Error(`unsupported license envelope (v=${env.v} alg=${env.alg}); this SDK supports v2 ${DEVICE_ENVELOPE_ALG_X25519} only`);
    }
    return env;
}

/** Preimage of the RSA-PSS signed digest (Node hashes it with SHA-256). */
export function licenseEnvelopeSigningPreimage(envelopeRaw: Buffer, fingerprint: string): Buffer {
    return Buffer.concat([
        Buffer.from("licensing/license-envelope/v2\n", "utf8"),
        envelopeRaw,
        Buffer.from([0]),
        Buffer.from(fingerprint.trim(), "utf8"),
    ]);
}

function envelopeHeaderBytes(env: DeviceEnvelope): Buffer {
    const fields: Buffer[] = [];
    const writeField = (b: Buffer) => {
        const len = Buffer.alloc(8);
        len.writeBigUInt64BE(BigInt(b.length));
        fields.push(len, b);
    };
    const num = (n: number) => { const b = Buffer.alloc(8); b.writeBigUInt64BE(BigInt(n)); return b; };
    writeField(Buffer.from("licensing/device-envelope/v2", "utf8"));
    writeField(Buffer.from(String(env.v), "utf8"));
    writeField(Buffer.from(env.alg, "utf8"));
    writeField(Buffer.from(env.signing_key_id, "utf8"));
    writeField(Buffer.from(env.fingerprint, "utf8"));
    writeField(num(env.issued_at));
    writeField(num(env.serial));
    writeField(Buffer.from(env.ephemeral_public_key ?? "", "utf8"));
    writeField(Buffer.from(env.wrapped_key ?? "", "utf8"));
    return Buffer.concat(fields);
}

/** Ed25519 public key (raw 32B) -> X25519 u-coordinate (raw 32B, LE). Public data only. */
export function ed25519PublicKeyToX25519(pub: Buffer): Buffer {
    if (pub.length !== 32) throw new Error("invalid ed25519 public key size");
    const yBytes = Buffer.from(pub);
    yBytes[31] &= 0x7f;
    let y = 0n;
    for (let i = 31; i >= 0; i--) y = (y << 8n) | BigInt(yBytes[i]);
    const p = (1n << 255n) - 19n;
    if (y >= p) throw new Error("ed25519 public key y-coordinate out of range");
    const denom = ((1n - y) % p + p) % p;
    if (denom === 0n) throw new Error("ed25519 public key maps to infinity");
    // Fermat inverse: denom^(p-2) mod p
    let inv = 1n, base = denom, exp = p - 2n;
    while (exp > 0n) { if (exp & 1n) inv = (inv * base) % p; base = (base * base) % p; exp >>= 1n; }
    let u = (((1n + y) % p) * inv) % p;
    const out = Buffer.alloc(32);
    for (let i = 0; i < 32; i++) { out[i] = Number(u & 0xffn); u >>= 8n; }
    return out;
}

const X25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b656e04220420", "hex");
const X25519_SPKI_PREFIX = Buffer.from("302a300506032b656e032100", "hex");

/** Open a v2 envelope with the enrolled Ed25519 device private key (PEM PKCS8). */
export function openDeviceEnvelope(env: DeviceEnvelope, devicePrivateKeyPem: string): Buffer {
    const priv = createPrivateKey(devicePrivateKeyPem);
    if (priv.asymmetricKeyType !== "ed25519") throw new Error("device key is not Ed25519; unsupported envelope key type");
    const der = priv.export({ type: "pkcs8", format: "der" }) as Buffer;
    const seed = der.subarray(der.length - 32);
    const h = createHash("sha512").update(seed).digest();
    const scalar = Buffer.from(h.subarray(0, 32));
    scalar[0] &= 248; scalar[31] &= 127; scalar[31] |= 64;
    const xPriv = createPrivateKey({ key: Buffer.concat([X25519_PKCS8_PREFIX, scalar]), format: "der", type: "pkcs8" });
    const ephemeralRaw = Buffer.from(env.ephemeral_public_key!, "base64");
    if (ephemeralRaw.length !== 32) throw new Error("invalid ephemeral public key");
    const ephPub = createPublicKey({ key: Buffer.concat([X25519_SPKI_PREFIX, ephemeralRaw]), format: "der", type: "spki" });
    const shared = diffieHellman({ privateKey: xPriv, publicKey: ephPub });
    const devicePubRaw = (createPublicKey(priv).export({ type: "spki", format: "der" }) as Buffer).subarray(-32);
    const deviceXPub = ed25519PublicKeyToX25519(Buffer.from(devicePubRaw));
    const salt = createHash("sha256").update(Buffer.concat([ephemeralRaw, deviceXPub])).digest();
    const info = Buffer.from(`licensing/device-envelope/v2/${env.fingerprint.trim()}`, "utf8");
    const contentKey = Buffer.from(hkdfSync("sha256", shared, salt, info, 32));
    const nonce = Buffer.from(env.nonce, "base64");
    const ciphertext = Buffer.from(env.ciphertext, "base64");
    try {
        return decryptAesGcm(ciphertext, nonce, contentKey, envelopeHeaderBytes(env));
    } catch {
        throw new Error("device envelope decryption failed (wrong device key or tampered envelope)");
    }
}

export function encryptAesGcm(plaintext: Buffer, nonce: Buffer, key: Buffer): Buffer {
    const cipher = createCipheriv("aes-256-gcm", key, nonce);
    const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    const tag = cipher.getAuthTag();
    return Buffer.concat([encrypted, tag]);
}

export function verifySignature(payload: Buffer, signature: Buffer, publicKey: KeyLike): boolean {
    try {
        return verifyRSA("sha256", payload, {
            key: publicKey as Parameters<typeof verifyRSA>[2] extends { key: infer K } ? K : never,
            padding: constants.RSA_PKCS1_PSS_PADDING,
            saltLength: constants.RSA_PSS_SALTLEN_AUTO,
        } as Parameters<typeof verifyRSA>[2], signature);
    } catch {
        return false;
    }
}

/**
 * Generate Ed25519 key pair for SSH authentication
 *
 * @returns Object with privateKey and publicKey in PEM format
 */
export function generateEd25519KeyPair(): { privateKey: string; publicKey: string } {
    const { privateKey, publicKey } = generateKeyPairSync("ed25519", {
        privateKeyEncoding: { type: "pkcs8", format: "pem" },
        publicKeyEncoding: { type: "spki", format: "pem" },
    });
    return { privateKey, publicKey };
}

/**
 * Sign data with Ed25519 private key
 *
 * @param privateKeyPem PEM-encoded Ed25519 private key
 * @param data Data to sign
 * @returns Base64-encoded signature
 */
export function signEd25519(privateKeyPem: string, data: Buffer): string {
    const signature = signData(null, data, {
        key: privateKeyPem,
        format: "pem",
    });
    return signature.toString("base64");
}

/**
 * Verify Ed25519 signature
 *
 * @param publicKeyPem PEM-encoded Ed25519 public key
 * @param data Original data
 * @param signatureBase64 Base64-encoded signature
 * @returns True if signature is valid
 */
export function verifyEd25519(publicKeyPem: string, data: Buffer, signatureBase64: string): boolean {
    try {
        const signature = Buffer.from(signatureBase64, "base64");
        return verifyRSA(null, data, {
            key: publicKeyPem,
            format: "pem",
        }, signature);
    } catch {
        return false;
    }
}

/**
 * Compute SHA-256 hash of data
 *
 * @param data Data to hash
 * @param encoding Output encoding (default: 'hex')
 * @returns Hash value
 */
export function computeSHA256(data: Buffer, encoding: "hex" | "base64" = "hex"): string {
    return createHash("sha256").update(data).digest(encoding);
}

/**
 * Compute SHA-256 hash of file
 *
 * @param filepath Path to file
 * @param encoding Output encoding (default: 'hex')
 * @returns Hash value
 */
export function computeFileSHA256(filepath: string, encoding: "hex" | "base64" = "hex"): string {
    const content = readFileSync(filepath);
    return createHash("sha256").update(content).digest(encoding);
}

/**
 * Generate cryptographically secure random bytes
 *
 * @param length Number of bytes
 * @returns Random bytes as Buffer
 */
export function secureRandomBytes(length: number): Buffer {
    if (length < 1) {
        throw new Error("length must be positive");
    }
    return randomBytes(length);
}

/**
 * Securely delete a file by overwriting with random data
 *
 * @param filepath Path to file
 */
export function secureDelete(filepath: string): void {
    try {
        const stats = readFileSync(filepath);
        const size = stats.length;

        // Overwrite with random data 3 times
        for (let i = 0; i < 3; i++) {
            writeFileSync(filepath, secureRandomBytes(size));
        }

        // Delete the file
        unlinkSync(filepath);
    } catch (err) {
        if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
            throw err;
        }
        // File doesn't exist, nothing to do
    }
}
