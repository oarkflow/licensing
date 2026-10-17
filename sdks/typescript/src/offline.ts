import fetch from 'cross-fetch';
import nacl from 'tweetnacl';
import fs from 'fs';
import path from 'path';

export type Config = {
    serverUrl: string;
    cacheDir?: string;
    fetcher?: typeof fetch;
    trustedSigningKeys: Record<string, string>; // key ID to base64 Ed25519 public key, provisioned independently
    maxManifestAgeMs?: number; // defaults to 24 hours
};

type Manifest = {
    generated_at: string;
    revoked_offline_tokens?: Array<{ token: string }>;
    revoked_licenses?: Array<{ license_key: string }>;
    [key: string]: unknown;
};

// Match Go encoding/json, which signs map payloads after HTML-safe escaping.
function signedJSON(value: unknown): Uint8Array {
    const encoded = JSON.stringify(value)
        .replace(/</g, '\\u003c')
        .replace(/>/g, '\\u003e')
        .replace(/&/g, '\\u0026')
        .replace(/\u2028/g, '\\u2028')
        .replace(/\u2029/g, '\\u2029');
    return new TextEncoder().encode(encoded);
}

export class OfflineClient {
    private serverUrl: string;
    private cacheDir?: string;
    private fetcher: typeof fetch;
    private signingKeys: Map<string, Uint8Array> = new Map();
    private maxManifestAgeMs: number;
    private manifest: Manifest | null = null;

    constructor(cfg: Config) {
        if (!cfg.serverUrl) throw new Error('serverUrl required');
        if (!cfg.trustedSigningKeys || Object.keys(cfg.trustedSigningKeys).length === 0) throw new Error('trusted signing keys required');
        this.serverUrl = cfg.serverUrl.replace(/\/$/, '');
        this.cacheDir = cfg.cacheDir;
        this.fetcher = cfg.fetcher ?? fetch;
        this.maxManifestAgeMs = cfg.maxManifestAgeMs ?? 24 * 60 * 60 * 1000;
        if (!Number.isFinite(this.maxManifestAgeMs) || this.maxManifestAgeMs <= 0) throw new Error('maxManifestAgeMs must be positive');
        for (const [id, encoded] of Object.entries(cfg.trustedSigningKeys)) {
            const key = Buffer.from(encoded, 'base64');
            if (!id || key.length !== nacl.sign.publicKeyLength) throw new Error('invalid trusted signing key');
            this.signingKeys.set(id, key);
        }
        if (this.cacheDir) {
            fs.mkdirSync(this.cacheDir, { recursive: true, mode: 0o700 });
            this.loadCachedManifest();
        }
    }

    private verifyManifest(manifest: Manifest, signature: string, keyID: string): void {
        const key = this.signingKeys.get(keyID);
        if (!key || !signature || !manifest) throw new Error('signed revocation manifest required');
        const payload = signedJSON(manifest);
        if (!nacl.sign.detached.verify(payload, Buffer.from(signature, 'base64'), key)) throw new Error('manifest signature invalid');
    }

    private loadCachedManifest(): void {
        if (!this.cacheDir) return;
        try {
            const obj = JSON.parse(fs.readFileSync(path.join(this.cacheDir, 'revocation_manifest.json'), 'utf8'));
            this.verifyManifest(obj.manifest, obj.signature, obj.signing_key_id);
            this.manifest = obj.manifest;
        } catch {
            this.manifest = null;
        }
    }

    private acceptFetchedKey(id: string, encoded: string): void {
        const trusted = this.signingKeys.get(id);
        const fetched = Buffer.from(encoded, 'base64');
        if (!trusted || !Buffer.from(trusted).equals(fetched)) throw new Error('server returned an untrusted signing key');
    }

    async fetchActiveSigningKey(): Promise<string> {
        const res = await this.fetcher(this.serverUrl + '/api/keys/offline-signing-public');
        if (!res.ok) throw new Error('fetch signing key failed: ' + res.status);
        const json = await res.json();
        this.acceptFetchedKey(json.key_id, json.public_key);
        return json.key_id;
    }

    async fetchSigningKeyByID(keyID: string): Promise<string> {
        if (!keyID) throw new Error('keyID required');
        const res = await this.fetcher(this.serverUrl + '/api/keys/offline-signing-public/' + encodeURIComponent(keyID));
        if (!res.ok) throw new Error('fetch signing key by id failed: ' + res.status);
        const json = await res.json();
        if (json.key_id !== keyID) throw new Error('signing key ID mismatch');
        this.acceptFetchedKey(json.key_id, json.public_key);
        return json.key_id;
    }

    async verifySignedBundle(bundleJSON: string, deviceFingerprint: string): Promise<Record<string, unknown>> {
        const bundle = JSON.parse(bundleJSON);
        const payload = bundle.payload;
        const key = this.signingKeys.get(payload?.signing_key_id);
        if (!key || typeof bundle.signature !== 'string') throw new Error('untrusted bundle signing key');
        if (!nacl.sign.detached.verify(signedJSON(payload), Buffer.from(bundle.signature, 'base64'), key)) {
            throw new Error('invalid bundle signature');
        }
        if (typeof payload.token !== 'string' || !payload.token || typeof payload.license_key !== 'string' || !payload.license_key) {
            throw new Error('bundle token and license_key required');
        }
        const expires = Date.parse(payload.valid_until);
        if (!Number.isFinite(expires) || expires <= Date.now()) throw new Error('bundle expired or has invalid valid_until');
        if (!deviceFingerprint || payload.device_fingerprint !== deviceFingerprint) throw new Error('device fingerprint mismatch');
        if (!this.manifest) throw new Error('revocation manifest required');
        const generated = Date.parse(this.manifest.generated_at);
        if (!Number.isFinite(generated) || generated > Date.now() || Date.now() - generated > this.maxManifestAgeMs) {
            throw new Error('revocation manifest is stale');
        }
        if (this.manifest.revoked_offline_tokens?.some(item => item.token === payload.token) ||
            this.manifest.revoked_licenses?.some(item => item.license_key === payload.license_key)) {
            throw new Error('bundle revoked in manifest');
        }
        return payload;
    }

    async syncManifest(_since?: string): Promise<Manifest> {
        // Fetch full snapshots so the signature still verifies when the cache is reloaded.
        const res = await this.fetcher(this.serverUrl + '/api/licenses/offline-revocations');
        if (!res.ok) throw new Error('failed to fetch manifest: ' + res.status);
        const json = await res.json();
        this.verifyManifest(json.manifest, json.signature, json.signing_key_id);
        this.manifest = json.manifest;
        if (this.cacheDir) {
            const target = path.join(this.cacheDir, 'revocation_manifest.json');
            const temp = target + '.tmp';
            fs.writeFileSync(temp, JSON.stringify({ manifest: json.manifest, signature: json.signature, signing_key_id: json.signing_key_id }), { mode: 0o600 });
            fs.renameSync(temp, target);
        }
        return json.manifest;
    }
}

export default OfflineClient;
