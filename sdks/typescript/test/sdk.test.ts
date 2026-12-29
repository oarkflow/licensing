import { test } from "node:test";
import assert from "node:assert";
import { generateKeyPairSync, sign as rsaSign, constants, createHash, randomBytes } from "node:crypto";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { LicensingClient } from "../src/client.js";
import { storedLicenseFromActivationResponse, decryptStoredLicense, checkAndAdvanceClockWatermark } from "../src/license.js";
import { OfflineClient } from "../src/offline.js";

const serverKeys = generateKeyPairSync("rsa", { modulusLength: 2048 });
const trustedPem = serverKeys.publicKey.export({ type: "spki", format: "pem" }) as string;
const fp = "fp:v2:ed25519:" + "ab".repeat(32);

test("client fails closed without trusted keys", () => {
    assert.throws(() => new LicensingClient({ serverUrl: "https://x.example", trustedSigningPublicKeysPem: [] }), /required/);
});

test("legacy v1 activation payload rejected; forged key rejected", () => {
    const ct = randomBytes(64);
    const sig = rsaSign("sha256", Buffer.concat([ct, Buffer.from(fp)]), { key: serverKeys.privateKey, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: constants.RSA_PSS_SALTLEN_AUTO });
    const legacy = { success: true, message: "ok", encrypted_license: ct.toString("hex"), nonce: randomBytes(12).toString("hex"), signature: sig.toString("hex"), public_key: trustedPem, expires_at: new Date(Date.now() + 86400e3).toISOString() };
    assert.throws(() => storedLicenseFromActivationResponse(legacy, fp, [trustedPem]), /legacy|unsupported/);
    assert.throws(() => storedLicenseFromActivationResponse(legacy, fp, []), /required/);
});

test("clock watermark rollback fails closed", () => {
    const dir = mkdtempSync(path.join(tmpdir(), "lic-wm-"));
    checkAndAdvanceClockWatermark(dir, Date.now() + 86400e3);
    assert.throws(() => checkAndAdvanceClockWatermark(dir, Date.now()), /rollback/);
});

// Go-produced v2 fixtures (docs/fixtures/v2): manifest + bundle + envelope.
const v2dir = path.resolve(process.cwd(), "..", "..", "docs", "fixtures", "v2");
const readV2 = (n: string) => readFileSync(path.join(v2dir, n), "utf8");

test("Go v2 manifest+bundle fixtures verify; rollback + max_uses enforced", async () => {
    const meta = JSON.parse(readV2("fixture_meta.json"));
    const manifestText = readV2("revocation_manifest_response.json");
    const dir = mkdtempSync(path.join(tmpdir(), "lic-off-"));
    const client = new OfflineClient({
        serverUrl: "https://x.example", cacheDir: dir,
        trustedSigningKeys: { [meta.signing_key_id]: meta.public_key_base64 },
        maxManifestAgeMs: 3650 * 24 * 3600 * 1000,
        fetcher: (async () => ({ ok: true, text: async () => manifestText, json: async () => JSON.parse(manifestText) })) as any,
    });
    const manifest = await client.syncManifest();
    assert.equal(manifest.serial, 7);
    const bundle = readV2("offline_bundle.json");
    const first = await client.verifySignedBundle(bundle, meta.device_fingerprint);
    assert.equal(first.uses_remaining, 2);
    await client.verifySignedBundle(bundle, meta.device_fingerprint);
    await client.verifySignedBundle(bundle, meta.device_fingerprint);
    await assert.rejects(() => client.verifySignedBundle(bundle, meta.device_fingerprint), /max_uses/);
    // Tampered payload bytes must not verify.
    const tampered = bundle.replace("lic-fixture-1", "lic-fixture-9");
    await assert.rejects(() => client.verifySignedBundle(tampered, meta.device_fingerprint), /signature/);
});

test("Go v2 device envelope fixture decrypts only with device key", () => {
    const resp = JSON.parse(readV2("activation_response_v2.json"));
    const deviceFp = resp._fixture_device_fingerprint as string;
    const stored = storedLicenseFromActivationResponse(resp, deviceFp, [resp.public_key]);
    const { license } = decryptStoredLicense(stored, deviceFp, [resp.public_key], false, "prod-fixture", readV2("test_only_device_key.pem"));
    assert.equal(license.id, "lic-fixture-1");
    assert.equal(license.max_devices, 1);
    assert.throws(() => decryptStoredLicense(stored, deviceFp, [resp.public_key]), /unsupported envelope/);
    const other = generateKeyPairSync("ed25519", { privateKeyEncoding: { type: "pkcs8", format: "pem" }, publicKeyEncoding: { type: "spki", format: "pem" } });
    assert.throws(() => decryptStoredLicense(stored, deviceFp, [resp.public_key], false, undefined, other.privateKey), /decryption failed/);
    assert.ok(createHash("sha256").update("x").digest("hex").length === 64);
});
