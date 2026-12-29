import { promises as fs, readFileSync, writeFileSync, mkdirSync, renameSync, chmodSync } from "node:fs";
import path from "node:path";
import { createHash, createPublicKey } from "node:crypto";
import { licenseEnvelopeSigningPreimage, openDeviceEnvelope, parseDeviceEnvelope, verifySignature } from "./crypto.js";
import { TrialStatus } from "./types.js";
import type { LicenseData, FeatureGrant, ScopeGrant, CredentialsFile, TrialInfo, ActivationResponse } from "./types.js";
import type { ScopeRestriction, UsageContext } from "./types.js";

export interface StoredLicenseFile {
    /** 2 = device-sealed envelope (0.2.0). Legacy v1 files are rejected. */
    version?: number;
    /** base64 of exact v2 envelope JSON bytes */
    envelope?: string;
    signing_key_id?: string;
    serial?: number;
    /** @deprecated legacy v1 fields; present only in pre-0.2.0 files, rejected on load */
    encrypted_data?: string;
    nonce?: string;
    signature: string;
    public_key: string;
    device_fingerprint: string;
    expires_at: string;
}

export interface DecryptedLicense {
    sessionKey: Buffer;
    license: LicenseData;
}

export function storedLicenseFromActivationResponse(resp: ActivationResponse, deviceFingerprint: string, trustedSigningPublicKeysPem: string[]): StoredLicenseFile {
    if (!resp.encrypted_license || !resp.signature || !resp.public_key || !resp.expires_at) {
        throw new Error(resp.message || "activation response missing encrypted license payload");
    }
    const publicKeyDer = createPublicKey(resp.public_key).export({ type: "spki", format: "der" }) as Buffer;
    // Verify BEFORE returning anything for persistence: response key must be
    // in the caller-provisioned trusted set and the RSA-PSS signature over
    // the v2 envelope digest must verify. Legacy v1 payloads are rejected.
    assertTrustedKey(publicKeyDer, trustedSigningPublicKeysPem);
    const envelopeRaw = Buffer.from(resp.encrypted_license, "hex");
    const envelope = parseDeviceEnvelope(envelopeRaw);
    if (envelope.fingerprint !== deviceFingerprint.trim()) {
        throw new Error("license envelope fingerprint mismatch");
    }
    const keyID = createHash("sha256").update(publicKeyDer).digest("hex");
    if (envelope.signing_key_id !== keyID) {
        throw new Error("license envelope signing key mismatch");
    }
    const preimage = licenseEnvelopeSigningPreimage(envelopeRaw, deviceFingerprint);
    if (!verifySignature(preimage, Buffer.from(resp.signature, "hex"), createPublicKey(resp.public_key))) {
        throw new Error("activation response signature invalid");
    }
    return {
        version: 2,
        envelope: envelopeRaw.toString("base64"),
        signing_key_id: envelope.signing_key_id,
        serial: envelope.serial,
        signature: Buffer.from(resp.signature, "hex").toString("base64"),
        public_key: publicKeyDer.toString("base64"),
        device_fingerprint: deviceFingerprint,
        expires_at: resp.expires_at,
    };
}

export function assertTrustedKey(publicKeyDer: Buffer, trustedSigningPublicKeysPem: string[]): void {
    if (!trustedSigningPublicKeysPem?.length) throw new Error("trustedSigningPublicKeysPem is required");
    const ok = trustedSigningPublicKeysPem.some(pem => {
        try { return (createPublicKey(pem).export({ type: "spki", format: "der" }) as Buffer).equals(publicKeyDer); }
        catch { return false; }
    });
    if (!ok) throw new Error("license signing key is not in the trusted key set");
}

export async function saveStoredLicense(filePath: string, stored: StoredLicenseFile): Promise<void> {
    mkdirSync(path.dirname(filePath), { recursive: true, mode: 0o700 });
    const tmp = filePath + ".tmp";
    await fs.writeFile(tmp, JSON.stringify(stored, null, 2), { encoding: "utf8", mode: 0o600 });
    chmodSync(tmp, 0o600);
    renameSync(tmp, filePath); // atomic replace; existing file keeps 0600
}

// Clock-rollback watermark (tamper-evidence; see SECURITY.md limits).
export function checkAndAdvanceClockWatermark(configDir: string, nowMs = Date.now()): void {
    mkdirSync(configDir, { recursive: true, mode: 0o700 });
    const file = path.join(configDir, ".clock-watermark.json");
    let last = 0;
    try { last = JSON.parse(readFileSync(file, "utf8")).last_seen_ms ?? 0; } catch { /* first run */ }
    if (nowMs + 5 * 60 * 1000 < last) {
        throw new Error("system clock is before last verified time; refusing (possible clock rollback)");
    }
    if (nowMs > last) {
        const tmp = file + ".tmp";
        writeFileSync(tmp, JSON.stringify({ last_seen_ms: nowMs }), { mode: 0o600 });
        chmodSync(tmp, 0o600);
        renameSync(tmp, file);
    }
}

/**
 * Load license activation credentials from a JSON file.
 *
 * @param path - Path to the credentials JSON file
 * @returns Promise resolving to the parsed credentials
 * @throws Error if the file cannot be read or parsed, or if required fields are missing
 *
 * @example
 * ```typescript
 * const creds = await loadCredentialsFile('./license-credentials.json');
 * // creds.email, creds.client_id, creds.license_key
 * ```
 */
export async function loadCredentialsFile(path: string): Promise<CredentialsFile> {
    const raw = await fs.readFile(path, "utf8");
    const parsed = JSON.parse(raw) as Partial<CredentialsFile>;

    if (!parsed.email) {
        throw new Error("credentials file missing 'email' field");
    }
    if (!parsed.client_id) {
        throw new Error("credentials file missing 'client_id' field");
    }
    if (!parsed.license_key) {
        throw new Error("credentials file missing 'license_key' field");
    }

    return parsed as CredentialsFile;
}

export async function loadLicenseFile(path: string): Promise<StoredLicenseFile> {
    const raw = await fs.readFile(path, "utf8");
    return JSON.parse(raw) as StoredLicenseFile;
}

export function decryptStoredLicense(stored: StoredLicenseFile, currentFingerprint: string, trustedSigningPublicKeysPem: string[], allowExpired = false, expectedProductId?: string, devicePrivateKeyPem?: string): DecryptedLicense {
    if (!currentFingerprint || currentFingerprint !== stored.device_fingerprint) {
        throw new Error("device fingerprint mismatch - license is tied to different device");
    }
    if (!stored.envelope) {
        throw new Error("legacy license format rejected; re-activate against a 0.2.0 server");
    }
    const envelopeRaw = Buffer.from(stored.envelope, "base64");
    const envelope = parseDeviceEnvelope(envelopeRaw);
    if (envelope.fingerprint !== stored.device_fingerprint) {
        throw new Error("stored license fingerprint mismatch - license may be tampered");
    }
    if (envelope.signing_key_id !== stored.signing_key_id || envelope.serial !== stored.serial) {
        throw new Error("stored license metadata mismatch - license may be tampered");
    }
    const signature = Buffer.from(stored.signature, "base64");
    const publicKeyDer = Buffer.from(stored.public_key, "base64");
    assertTrustedKey(publicKeyDer, trustedSigningPublicKeysPem);
    if (envelope.signing_key_id !== createHash("sha256").update(publicKeyDer).digest("hex")) {
        throw new Error("stored license signing key mismatch");
    }
    const publicKey = createPublicKey({ key: publicKeyDer, format: "der", type: "spki" });
    if (!verifySignature(licenseEnvelopeSigningPreimage(envelopeRaw, stored.device_fingerprint), signature, publicKey)) {
        throw new Error("stored license signature invalid");
    }
    if (!devicePrivateKeyPem) {
        throw new Error("unsupported envelope: v2 device-sealed license requires the enrolled device private key to decrypt (pass devicePrivateKeyPem / use LicensingClient)");
    }
    const decrypted = openDeviceEnvelope(envelope, devicePrivateKeyPem);
    if (decrypted.length <= 32) {
        throw new Error("decrypted payload missing session key");
    }
    const sessionKey = decrypted.subarray(0, 32);
    const licensePayload = decrypted.subarray(32);
    const license = JSON.parse(licensePayload.toString("utf8")) as LicenseData;
    if (Date.parse(stored.expires_at) !== Date.parse(license.expires_at)) {
        throw new Error("stored expiry does not match signed license expiry");
    }
    if (!allowExpired && (!Number.isFinite(Date.parse(license.expires_at)) || Date.parse(license.expires_at) <= Date.now())) {
        throw new Error("license expired");
    }
    if (license.is_revoked) throw new Error("license revoked"); // allowExpired never waives revocation
    if (expectedProductId && license.product_id !== expectedProductId) throw new Error("license product does not match configured product");
    license.device_fingerprint = stored.device_fingerprint;
    return { sessionKey, license };
}

/**
 * Check if the license has access to a specific feature.
 * @param license - The license data to check.
 * @param featureSlug - The slug of the feature to check.
 * @returns true if the feature is enabled, false otherwise.
 */
export function hasFeature(license: LicenseData, featureSlug: string): boolean {
    if (!license.entitlements?.features) {
        return false;
    }
    const feature = license.entitlements.features[featureSlug];
    return feature?.enabled ?? false;
}

/**
 * Get a feature grant from the license.
 * @param license - The license data to check.
 * @param featureSlug - The slug of the feature to get.
 * @returns The feature grant if found and enabled, undefined otherwise.
 */
export function getFeature(license: LicenseData, featureSlug: string): FeatureGrant | undefined {
    if (!license.entitlements?.features) {
        return undefined;
    }
    const feature = license.entitlements.features[featureSlug];
    return feature?.enabled ? feature : undefined;
}

/**
 * Check if the license has access to a specific scope within a feature.
 * @param license - The license data to check.
 * @param featureSlug - The slug of the feature.
 * @param scopeSlug - The slug of the scope to check.
 * @returns true if the scope is allowed, false otherwise.
 */
export function hasScope(license: LicenseData, featureSlug: string, scopeSlug: string): boolean {
    const feature = getFeature(license, featureSlug);
    if (!feature?.scopes) {
        return false;
    }
    const scope = feature.scopes[scopeSlug];
    return scope != null && scope.permission !== "deny";
}

/**
 * Get a scope grant from the license.
 * @param license - The license data to check.
 * @param featureSlug - The slug of the feature.
 * @param scopeSlug - The slug of the scope to get.
 * @returns The scope grant if found and allowed, undefined otherwise.
 */
export function getScope(license: LicenseData, featureSlug: string, scopeSlug: string): ScopeGrant | undefined {
    const feature = getFeature(license, featureSlug);
    if (!feature?.scopes) {
        return undefined;
    }
    const scope = feature.scopes[scopeSlug];
    return scope != null && scope.permission !== "deny" ? scope : undefined;
}

/**
 * Check if the license allows performing an operation (scope) on a feature.
 * @param license - The license data to check.
 * @param featureSlug - The slug of the feature.
 * @param scopeSlug - The slug of the scope/operation.
 * @returns An object with allowed (boolean) and limit (number, 0 if no limit).
 */
export function canPerform(license: LicenseData, featureSlug: string, scopeSlug: string): { allowed: boolean; limit: number } {
    const scope = getScope(license, featureSlug, scopeSlug);
    if (!scope) {
        return { allowed: false, limit: 0 };
    }
    return { allowed: true, limit: scope.limit ?? 0 };
}

/**
 * Evaluate scope restrictions against a usage context.
 * Returns { allowed, limit, reason } where limit=0 means unlimited.
 */
export function canPerformWithContext(license: LicenseData, featureSlug: string, scopeSlug: string, ctx: UsageContext): { allowed: boolean; limit: number; reason?: string } {
    const scope = getScope(license, featureSlug, scopeSlug);
    if (!scope) return { allowed: false, limit: 0, reason: 'scope not granted' };
    if (scope.permission === 'deny') return { allowed: false, limit: 0, reason: 'scope denied' };

    let effectiveLimit = scope.limit ?? 0;

    if (!scope.restrictions || scope.restrictions.length === 0) {
        // No server-provided restrictions, fall back to simple limit semantics
        if (scope.permission === 'limit' && effectiveLimit > 0 && (ctx.amount ?? 0) > effectiveLimit) {
            return { allowed: false, limit: effectiveLimit, reason: 'exceeds configured limit' };
        }
        return { allowed: true, limit: effectiveLimit };
    }

    const amount = (ctx.amount ?? 0) || 1;
    for (const r of scope.restrictions as ScopeRestriction[]) {
        if (r.type === 'storage') {
            if (!ctx.subjectType || ctx.subjectType === 'storage') {
                if ((r.limit ?? 0) > 0 && amount > (r.limit ?? 0)) {
                    return { allowed: false, limit: r.limit ?? 0, reason: 'storage limit exceeded' };
                }
                if (effectiveLimit === 0 || (r.limit ?? 0) > 0 && (r.limit ?? 0) < effectiveLimit) effectiveLimit = r.limit ?? effectiveLimit;
            }
        }
        if (r.type === 'user') {
            if (ctx.subjectType === 'user') {
                if ((r.limit ?? 0) > 0 && amount > (r.limit ?? 0)) {
                    return { allowed: false, limit: r.limit ?? 0, reason: 'user limit exceeded' };
                }
                if (effectiveLimit === 0 || (r.limit ?? 0) > 0 && (r.limit ?? 0) < effectiveLimit) effectiveLimit = r.limit ?? effectiveLimit;
            }
        }
        if (r.type === 'device') {
            if (ctx.subjectType === 'device') {
                if ((r.limit ?? 0) > 0 && amount > (r.limit ?? 0)) {
                    return { allowed: false, limit: r.limit ?? 0, reason: 'device limit exceeded' };
                }
                if (effectiveLimit === 0 || (r.limit ?? 0) > 0 && (r.limit ?? 0) < effectiveLimit) effectiveLimit = r.limit ?? effectiveLimit;
            }
        }
    }

    return { allowed: true, limit: effectiveLimit };
}

// Trial-related helper functions

/**
 * Get detailed information about the trial status of a license.
 * @param license - The license data to check.
 * @param subscriptionUrl - Optional URL to display when trial expires.
 * @returns TrialInfo object with status, expiration info, and messages.
 */
export function getTrialInfo(license: LicenseData, subscriptionUrl?: string): TrialInfo {
    const info: TrialInfo = {
        status: TrialStatus.NotTrial,
        isTrial: license.is_trial,
        isExpired: false,
        daysRemaining: 0,
        message: '',
        subscriptionUrl
    };

    if (!license.is_trial) {
        info.status = TrialStatus.NotTrial;
        info.message = 'This is a licensed version.';
        return info;
    }

    const now = new Date();
    const expiresAtStr = license.trial_expires_at ?? license.expires_at;
    const expiresAt = new Date(expiresAtStr);
    info.expiresAt = expiresAt;

    if (now > expiresAt) {
        info.status = TrialStatus.Expired;
        info.isExpired = true;
        info.daysRemaining = 0;
        info.message = 'Your trial has expired. Please subscribe to continue using the application.';
        return info;
    }

    const remainingMs = expiresAt.getTime() - now.getTime();
    info.daysRemaining = Math.floor(remainingMs / (1000 * 60 * 60 * 24));
    info.status = TrialStatus.Active;
    info.isExpired = false;

    if (info.daysRemaining <= 3) {
        info.message = `Your trial expires in ${info.daysRemaining} day(s). Please subscribe to continue using the application.`;
    } else {
        info.message = `Trial active: ${info.daysRemaining} days remaining.`;
    }

    return info;
}

/**
 * Check if the license is a trial that has expired.
 * @param license - The license data to check.
 * @returns true if this is an expired trial license.
 */
export function isTrialExpired(license: LicenseData): boolean {
    if (!license.is_trial) {
        return false;
    }
    const expiresAtStr = license.trial_expires_at ?? license.expires_at;
    const expiresAt = new Date(expiresAtStr);
    return new Date() > expiresAt;
}

/**
 * Check if the license is an active (non-expired) trial.
 * @param license - The license data to check.
 * @returns true if this is an active trial license.
 */
export function isTrialActive(license: LicenseData): boolean {
    if (!license.is_trial) {
        return false;
    }
    const expiresAtStr = license.trial_expires_at ?? license.expires_at;
    const expiresAt = new Date(expiresAtStr);
    return new Date() < expiresAt;
}

/**
 * Get the number of days remaining in the trial.
 * @param license - The license data to check.
 * @returns Number of days remaining, or 0 if not a trial or expired.
 */
export function trialDaysRemaining(license: LicenseData): number {
    if (!license.is_trial) {
        return 0;
    }
    const expiresAtStr = license.trial_expires_at ?? license.expires_at;
    const expiresAt = new Date(expiresAtStr);
    const remainingMs = expiresAt.getTime() - new Date().getTime();
    if (remainingMs <= 0) {
        return 0;
    }
    return Math.floor(remainingMs / (1000 * 60 * 60 * 24));
}
