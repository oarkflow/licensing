import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { decryptStoredLicense, storedLicenseFromActivationResponse } from "../src/license.js";
import { OfflineClient } from "../src/offline.js";

// Verifies the Go-produced v2 fixtures in docs/fixtures/v2 (manifest,
// offline bundle, device envelope) against this SDK. Legacy v1 fixtures
// must be rejected, not decrypted.
const __dirname = path.dirname(fileURLToPath(import.meta.url));
let repoRoot = path.resolve(__dirname, "..", "..", "..");
if (!fs.existsSync(path.join(repoRoot, "docs", "fixtures", "v2"))) {
    repoRoot = path.resolve(process.cwd(), "..", ".."); // run from sdks/typescript
}
const v2 = path.join(repoRoot, "docs", "fixtures", "v2");
const read = (n: string) => fs.readFileSync(path.join(v2, n), "utf8");

async function main() {
    const meta = JSON.parse(read("fixture_meta.json"));
    const manifestText = read("revocation_manifest_response.json");
    const dir = fs.mkdtempSync(path.join(process.env.TMPDIR ?? "/tmp", "lic-fixture-"));
    const client = new OfflineClient({
        serverUrl: "https://fixture.invalid",
        cacheDir: dir,
        trustedSigningKeys: { [meta.signing_key_id]: meta.public_key_base64 },
        // Fixture issued_at is fixed; widen age so verification is time-independent.
        maxManifestAgeMs: 3650 * 24 * 3600 * 1000,
        fetcher: (async () => ({ ok: true, text: async () => manifestText, json: async () => JSON.parse(manifestText) })) as typeof fetch,
    });
    const manifest = await client.syncManifest();
    assert.equal(manifest.serial, 7);
    const bundle = await client.verifySignedBundle(read("offline_bundle.json"), meta.device_fingerprint);
    assert.equal(bundle.license_id, "lic-fixture-1");
    assert.equal(bundle.uses_remaining, 2);
    console.log("manifest+bundle fixture verification passed");

    const resp = JSON.parse(read("activation_response_v2.json"));
    const fp = resp._fixture_device_fingerprint as string;
    const stored = storedLicenseFromActivationResponse(resp, fp, [resp.public_key]);
    const deviceKeyPem = read("test_only_device_key.pem");
    const { license } = decryptStoredLicense(stored, fp, [resp.public_key], false, "prod-fixture", deviceKeyPem);
    assert.equal(license.id, "lic-fixture-1");
    assert.equal(license.max_devices, 1);
    // Without the device key, and for legacy files: fail closed.
    assert.throws(() => decryptStoredLicense(stored, fp, [resp.public_key]), /unsupported envelope/);
    const legacy = JSON.parse(fs.readFileSync(path.join(repoRoot, "docs", "fixtures", "v1", "stored_license.json"), "utf8"));
    assert.throws(() => decryptStoredLicense(legacy, legacy.device_fingerprint, [resp.public_key], true, undefined, deviceKeyPem), /legacy license format rejected/);
    console.log("device envelope fixture verification passed (legacy rejected)");
}
main().catch((e) => { console.error(e); process.exit(1); });
