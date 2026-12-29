import { createHash, createPublicKey, verify as verifyEd25519 } from 'node:crypto';
import fs from 'fs';
import path from 'path';

// Offline bundle / revocation manifest verification (licensing 0.2.0 v2).
// Signatures cover a domain prefix + the EXACT payload bytes transmitted;
// this client extracts those raw bytes and verifies them verbatim. It never
// re-marshals parsed JSON (the pre-0.2.0 canonical-form mismatch meant
// genuine server manifests could not verify). Manifests/bundles carry only
// SHA-256 hashes of tokens/license keys, never plaintext secrets.

export type Config = {
    serverUrl: string;
    cacheDir?: string;
    fetcher?: typeof fetch;
    trustedSigningKeys: Record<string, string>; // key ID to base64 Ed25519 public key, provisioned independently
    maxManifestAgeMs?: number; // defaults to 24 hours
    allowInsecureHttp?: boolean; // dev only; https required otherwise
    expectedProductId?: string; // if set, bundle payload product_id must match
};

export type RevocationManifest = {
    version: string;
    serial: number;
    issued_at: string;
    expires_at: string;
    revoked_token_hashes: string[];
    revoked_license_key_hashes: string[];
    revoked_signing_key_ids?: string[];
};

const MANIFEST_DOMAIN = 'licensing/revocation-manifest/v2\n';
const BUNDLE_DOMAIN = 'licensing/offline-bundle/v2\n';
const CLOCK_SKEW_MS = 5 * 60 * 1000;

/** Extract the exact raw JSON span of a top-level key's value. */
export function extractRawJSONValue(text: string, key: string): string {
    const keyIdx = text.indexOf(JSON.stringify(key));
    if (keyIdx < 0) throw new Error(`missing ${key} in JSON`);
    let i = text.indexOf(':', keyIdx + key.length + 2);
    if (i < 0) throw new Error(`malformed JSON for ${key}`);
    i++;
    while (i < text.length && /\s/.test(text[i])) i++;
    const start = i;
    if (text[i] === '{' || text[i] === '[') {
        const open = text[i], close = open === '{' ? '}' : ']';
        let depth = 0, inStr = false, esc = false;
        for (; i < text.length; i++) {
            const ch = text[i];
            if (inStr) { if (esc) esc = false; else if (ch === '\\') esc = true; else if (ch === '"') inStr = false; continue; }
            if (ch === '"') inStr = true;
            else if (ch === open) depth++;
            else if (ch === close) { depth--; if (depth === 0) { i++; break; } }
        }
        if (depth !== 0) throw new Error(`unterminated JSON value for ${key}`);
    } else if (text[i] === '"') {
        i++;
        while (i < text.length && text[i] !== '"') { if (text[i] === '\\') i++; i++; }
        i++;
    } else {
        while (i < text.length && !/[\s,}]/.test(text[i])) i++;
    }
    return text.slice(start, i);
}

function ed25519Verify(rawPublicKey: Buffer, message: Buffer, signature: Buffer): boolean {
    try {
        const key = createPublicKey({ key: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), rawPublicKey]), format: 'der', type: 'spki' });
        return verifyEd25519(null, message, key, signature);
    } catch { return false; }
}

export class OfflineClient {
    private serverUrl: string;
    private cacheDir?: string;
    private fetcher: typeof fetch;
    private signingKeys: Map<string, Buffer> = new Map();
    private maxManifestAgeMs: number;
    private manifest: RevocationManifest | null = null;
    private manifestSerialFloor = 0; // anti-rollback: highest serial accepted
    private manifestHash = '';
    private expectedProductId?: string;

    constructor(cfg: Config) {
        if (!cfg.serverUrl) throw new Error('serverUrl required');
        if (!cfg.allowInsecureHttp && cfg.serverUrl.trim().startsWith('http://')) throw new Error('insecure HTTP requires allowInsecureHttp=true');
        if (!cfg.trustedSigningKeys || Object.keys(cfg.trustedSigningKeys).length === 0) throw new Error('trusted signing keys required');
        this.serverUrl = cfg.serverUrl.replace(/\/$/, '');
        this.cacheDir = cfg.cacheDir;
        this.fetcher = cfg.fetcher ?? fetch;
        this.maxManifestAgeMs = cfg.maxManifestAgeMs ?? 24 * 60 * 60 * 1000;
        this.expectedProductId = cfg.expectedProductId;
        if (!Number.isFinite(this.maxManifestAgeMs) || this.maxManifestAgeMs <= 0) throw new Error('maxManifestAgeMs must be positive');
        for (const [id, encoded] of Object.entries(cfg.trustedSigningKeys)) {
            const key = Buffer.from(encoded, 'base64');
            if (!id || key.length !== 32) throw new Error('invalid trusted signing key');
            this.signingKeys.set(id, key);
        }
        if (this.cacheDir) {
            fs.mkdirSync(this.cacheDir, { recursive: true, mode: 0o700 });
            this.loadCachedManifest();
        }
    }

    private verifyManifestRaw(raw: string, signature: string, keyID: string): RevocationManifest {
        const key = this.signingKeys.get(keyID);
        if (!key || !signature || !raw) throw new Error('signed revocation manifest required');
        const message = Buffer.concat([Buffer.from(MANIFEST_DOMAIN, 'utf8'), Buffer.from(raw, 'utf8')]);
        if (!ed25519Verify(key, message, Buffer.from(signature, 'base64'))) throw new Error('manifest signature invalid');
        const manifest = JSON.parse(raw) as RevocationManifest;
        if (manifest.version !== '2' || !Number.isInteger(manifest.serial) || manifest.serial <= 0) {
            throw new Error('unsupported revocation manifest version/serial');
        }
        if ((manifest.revoked_signing_key_ids ?? []).includes(keyID)) throw new Error('manifest signer is revoked by the manifest');
        return manifest;
    }

    private acceptManifest(raw: string, signature: string, keyID: string, persist: boolean): RevocationManifest {
        const manifest = this.verifyManifestRaw(raw, signature, keyID);
        const now = Date.now();
        const issued = Date.parse(manifest.issued_at);
        const expires = Date.parse(manifest.expires_at);
        if (!Number.isFinite(issued) || !Number.isFinite(expires)) throw new Error('revocation manifest has invalid timestamps');
        if (issued > now + CLOCK_SKEW_MS) throw new Error('revocation manifest issued in the future');
        if (now >= expires || now - issued > this.maxManifestAgeMs) throw new Error('revocation manifest is stale');
        const hash = createHash('sha256').update(raw).digest('hex');
        if (manifest.serial < this.manifestSerialFloor) throw new Error('revocation manifest rollback rejected');
        if (manifest.serial === this.manifestSerialFloor && this.manifestHash && this.manifestHash !== hash) {
            throw new Error('revocation manifest serial conflict rejected');
        }
        this.manifest = manifest;
        this.manifestSerialFloor = manifest.serial;
        this.manifestHash = hash;
        if (persist && this.cacheDir) {
            const target = path.join(this.cacheDir, 'revocation_manifest.json');
            const temp = target + '.tmp';
            // Store the exact signed bytes verbatim inside the wrapper.
            fs.writeFileSync(temp, `{"manifest":${raw},"signature":${JSON.stringify(signature)},"signing_key_id":${JSON.stringify(keyID)}}`, { mode: 0o600 });
            fs.renameSync(temp, target);
        }
        return manifest;
    }

    private loadCachedManifest(): void {
        if (!this.cacheDir) return;
        try {
            const text = fs.readFileSync(path.join(this.cacheDir, 'revocation_manifest.json'), 'utf8');
            const obj = JSON.parse(text);
            this.acceptManifest(extractRawJSONValue(text, 'manifest'), obj.signature, obj.signing_key_id, false);
        } catch {
            this.manifest = null;
        }
    }

    private acceptFetchedKey(id: string, encoded: string): void {
        const trusted = this.signingKeys.get(id);
        const fetched = Buffer.from(encoded, 'base64');
        if (!trusted || !trusted.equals(fetched)) throw new Error('server returned an untrusted signing key');
    }

    async fetchActiveSigningKey(): Promise<string> {
        const res = await this.fetcher(this.serverUrl + '/api/keys/offline-signing-public', { redirect: 'error' });
        if (!res.ok) throw new Error('fetch signing key failed: ' + res.status);
        const json = await res.json() as { key_id: string; public_key: string };
        this.acceptFetchedKey(json.key_id, json.public_key);
        return json.key_id;
    }

    async fetchSigningKeyByID(keyID: string): Promise<string> {
        if (!keyID) throw new Error('keyID required');
        const res = await this.fetcher(this.serverUrl + '/api/keys/offline-signing-public/' + encodeURIComponent(keyID), { redirect: 'error' });
        if (!res.ok) throw new Error('fetch signing key by id failed: ' + res.status);
        const json = await res.json() as { key_id: string; public_key: string };
        if (json.key_id !== keyID) throw new Error('signing key ID mismatch');
        this.acceptFetchedKey(json.key_id, json.public_key);
        return json.key_id;
    }

    async verifySignedBundle(bundleJSON: string, deviceFingerprint: string): Promise<Record<string, unknown>> {
        if (!deviceFingerprint) throw new Error('device fingerprint is required');
        const rawPayload = extractRawJSONValue(bundleJSON, 'payload');
        const bundle = JSON.parse(bundleJSON) as { payload: Record<string, any>; signature?: string };
        const payload = bundle.payload;
        if (payload?.version !== 2) throw new Error(`unsupported offline bundle version ${payload?.version}`);
        const key = this.signingKeys.get(payload.signing_key_id);
        if (!key || typeof bundle.signature !== 'string') throw new Error('untrusted bundle signing key');
        const message = Buffer.concat([Buffer.from(BUNDLE_DOMAIN, 'utf8'), Buffer.from(rawPayload, 'utf8')]);
        if (!ed25519Verify(key, message, Buffer.from(bundle.signature, 'base64'))) {
            throw new Error('invalid bundle signature');
        }
        if (!payload.token_hash || !payload.license_key_hash || !payload.license_id || !payload.client_id) {
            throw new Error('offline bundle missing required fields');
        }
        if (payload.device_fingerprint !== deviceFingerprint) throw new Error('device fingerprint mismatch');
        if (this.expectedProductId && payload.product_id !== this.expectedProductId) throw new Error('bundle product does not match configured product');
        if (payload.product_id && !payload.entitlements) throw new Error('offline bundle missing entitlements');
        const maxUses = Number(payload.max_uses ?? 0);
        if (!Number.isInteger(maxUses) || maxUses <= 0) throw new Error('offline bundle has invalid max_uses');
        const issued = Date.parse(payload.issued_at);
        const notBefore = Date.parse(payload.not_before);
        const expires = Date.parse(payload.valid_until);
        if (![issued, notBefore, expires].every(Number.isFinite) || issued > notBefore || notBefore > expires) {
            throw new Error('offline bundle validity window is invalid');
        }
        const now = Date.now();
        if (now + CLOCK_SKEW_MS < notBefore) throw new Error('offline bundle is not valid yet');
        if (now > expires) throw new Error('offline bundle has expired');
        if (!this.manifest) throw new Error('revocation manifest required; sync the manifest first');
        const mIssued = Date.parse(this.manifest.issued_at);
        if (now >= Date.parse(this.manifest.expires_at) || now - mIssued > this.maxManifestAgeMs) {
            throw new Error('revocation manifest is stale');
        }
        if (this.manifest.serial < this.manifestSerialFloor) throw new Error('revocation manifest rollback detected');
        if ((this.manifest.revoked_token_hashes ?? []).includes(payload.token_hash) ||
            (this.manifest.revoked_license_key_hashes ?? []).includes(payload.license_key_hash) ||
            (this.manifest.revoked_signing_key_ids ?? []).includes(payload.signing_key_id)) {
            throw new Error('bundle revoked in manifest');
        }
        // Local max_uses counter (tamper-evidence only: deleting cache resets
        // it; server-side counting remains authoritative when online).
        if (!this.cacheDir) throw new Error('cacheDir required to enforce bundle max_uses');
        const counterFile = path.join(this.cacheDir, 'offline-use-counts.json');
        let counts: Record<string, number> = {};
        try { counts = JSON.parse(fs.readFileSync(counterFile, 'utf8')); } catch { /* first use */ }
        const used = counts[payload.token_hash] ?? 0;
        if (used >= maxUses) throw new Error('bundle max_uses exceeded');
        counts[payload.token_hash] = used + 1;
        const tmp = counterFile + '.tmp';
        fs.writeFileSync(tmp, JSON.stringify(counts), { mode: 0o600 });
        fs.renameSync(tmp, counterFile);
        return { ...payload, uses_remaining: maxUses - used - 1 };
    }

    async syncManifest(_since?: string): Promise<RevocationManifest> {
        // Full snapshots only: deltas cannot be merged under a signature.
        const res = await this.fetcher(this.serverUrl + '/api/licenses/offline-revocations', { redirect: 'error' });
        if (!res.ok) throw new Error('failed to fetch manifest: ' + res.status);
        const text = await res.text();
        const json = JSON.parse(text) as { signature: string; signing_key_id: string };
        return this.acceptManifest(extractRawJSONValue(text, 'manifest'), json.signature, json.signing_key_id, true);
    }
}

export default OfflineClient;
