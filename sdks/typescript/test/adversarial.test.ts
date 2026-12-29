import { test } from "node:test";
import assert from "node:assert";
import { generateKeyPairSync, randomBytes } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import path from "node:path";
import { LicensingClient } from "../src/client.js";
import { decryptStoredLicense, storedLicenseFromActivationResponse } from "../src/license.js";

// Adversarial SDK tests: a fake/MITM endpoint, forged signatures and
// tampered stored licenses must fail closed and persist nothing.
const v2dir = path.resolve(process.cwd(), "..", "..", "docs", "fixtures", "v2");
const readV2 = (n: string) => readFileSync(path.join(v2dir, n), "utf8");

test("MITM endpoint with attacker key cannot activate or persist a license", async () => {
    const attacker = generateKeyPairSync("rsa", { modulusLength: 2048 });
    const attackerPem = attacker.publicKey.export({ type: "spki", format: "pem" }) as string;
    const fixture = JSON.parse(readV2("activation_response_v2.json"));
    const server = createServer((req, res) => {
        res.setHeader("Content-Type", "application/json");
        if (req.url === "/api/device/challenge") {
            res.end(JSON.stringify({ challenge_id: "c1", nonce: randomBytes(32).toString("hex"), purpose: "activate" }));
            return;
        }
        // MITM replays a real envelope but swaps in its own signing key.
        res.end(JSON.stringify({ ...fixture, public_key: attackerPem }));
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    try {
        const addr = server.address() as { port: number };
        const dir = mkdtempSync(path.join(tmpdir(), "lic-mitm-"));
        const client = new LicensingClient({
            serverUrl: `http://127.0.0.1:${addr.port}`,
            allowInsecureHttp: true,
            configDir: dir,
            trustedSigningPublicKeysPem: [fixture.public_key],
        });
        await assert.rejects(
            () => client.activate({ email: "a@example.com", client_id: "c1", license_key: "XXXX-XXXX" }),
            /fingerprint|trusted|signature|signing key/,
        );
        assert.equal(existsSync(client.licenseFile()), false, "MITM response must not be persisted");
    } finally {
        server.close();
    }
});

test("tampered stored license signature and expiry fail closed", () => {
    const resp = JSON.parse(readV2("activation_response_v2.json"));
    const deviceFp = resp._fixture_device_fingerprint as string;
    const stored = storedLicenseFromActivationResponse(resp, deviceFp, [resp.public_key]);
    const deviceKey = readV2("test_only_device_key.pem");

    const tamperedSig = { ...stored, signature: Buffer.from(randomBytes(256)).toString("base64") };
    assert.throws(
        () => decryptStoredLicense(tamperedSig, deviceFp, [resp.public_key], false, undefined, deviceKey),
        /signature invalid/,
    );

    const tamperedExpiry = { ...stored, expires_at: "2999-01-01T00:00:00Z" };
    assert.throws(
        () => decryptStoredLicense(tamperedExpiry, deviceFp, [resp.public_key], false, undefined, deviceKey),
        /expiry does not match/,
    );

    const attacker = generateKeyPairSync("rsa", { modulusLength: 2048 });
    const attackerPem = attacker.publicKey.export({ type: "spki", format: "pem" }) as string;
    assert.throws(
        () => decryptStoredLicense(stored, deviceFp, [attackerPem], false, undefined, deviceKey),
        /trusted|signing key/,
    );
    assert.throws(
        () => decryptStoredLicense(stored, "fp:v2:ed25519:" + "cd".repeat(32), [resp.public_key], false, undefined, deviceKey),
        /fingerprint mismatch/,
    );
});
