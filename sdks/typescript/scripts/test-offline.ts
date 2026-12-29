// Offline v2 smoke test against the Go-produced fixtures (docs/fixtures/v2).
// Full assertions live in test/sdk.test.ts and scripts/verifyFixtures.ts.
import fs from 'fs';
import os from 'os';
import path from 'path';
import OfflineClient from '../src/offline.js';

async function run() {
    const v2 = path.resolve(process.cwd(), '..', '..', 'docs', 'fixtures', 'v2');
    const meta = JSON.parse(fs.readFileSync(path.join(v2, 'fixture_meta.json'), 'utf8'));
    const manifestText = fs.readFileSync(path.join(v2, 'revocation_manifest_response.json'), 'utf8');
    const client = new OfflineClient({
        serverUrl: 'https://fixture.invalid',
        cacheDir: fs.mkdtempSync(path.join(os.tmpdir(), 'lic-offline-')),
        trustedSigningKeys: { [meta.signing_key_id]: meta.public_key_base64 },
        maxManifestAgeMs: 3650 * 24 * 3600 * 1000,
        fetcher: (async () => ({ ok: true, text: async () => manifestText, json: async () => JSON.parse(manifestText) })) as typeof fetch,
    });
    await client.syncManifest();
    const bundle = await client.verifySignedBundle(fs.readFileSync(path.join(v2, 'offline_bundle.json'), 'utf8'), meta.device_fingerprint);
    console.log('offline v2 fixture ok, uses_remaining =', bundle.uses_remaining);
}
run().catch((e) => { console.error(e); process.exit(1); });
