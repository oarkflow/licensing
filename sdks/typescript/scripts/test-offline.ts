import http from 'http';
import { mkdtempSync, rmSync } from 'fs';
import os from 'os';
import path from 'path';
import { randomBytes } from 'crypto';
import nacl from 'tweetnacl';
import OfflineClient from '../src/offline';

async function run() {
    // generate a keypair
    const keypair = nacl.sign.keyPair();
    const pub = Buffer.from(keypair.publicKey).toString('base64');

    const manifest = {
        generated_at: new Date().toISOString(),
        revoked_licenses: [],
        revoked_offline_tokens: [{ license_key: 'LIC-AAA', revoked_at: new Date().toISOString(), token: 'tok-123' }],
        version: '1'
    };
    const manifestBytes = Buffer.from(JSON.stringify(manifest));
    const sig = Buffer.from(nacl.sign.detached(manifestBytes, keypair.secretKey)).toString('base64');

    // create a test server
    const server = http.createServer((req, res) => {
        if (req.url === '/api/keys/offline-signing-public') {
            res.setHeader('Content-Type', 'application/json');
            res.end(JSON.stringify({ key_id: 'k1', public_key: pub }));
            return;
        }
        if (req.url && req.url.startsWith('/api/licenses/offline-revocations')) {
            res.setHeader('Content-Type', 'application/json');
            res.end(JSON.stringify({ manifest, signature: sig, signing_key_id: 'k1' }));
            return;
        }
        res.statusCode = 404;
        res.end('not found');
    });

    server.listen(0, async () => {
        const port = (server.address() as any).port;
        const cacheDir = mkdtempSync(path.join(os.tmpdir(), 'licensing-offline-test-'));
        const client = new OfflineClient({ serverUrl: `http://127.0.0.1:${port}`, cacheDir, trustedSigningKeys: { k1: pub } });
        try {
            const m = await client.syncManifest();
            console.log('synced manifest ok:', m.version);

            const validPayload = { client_id: 'client&A', device_fingerprint: 'dev-1', issued_at: new Date().toISOString(), license_key: 'LIC/OK&A', max_uses: 5, signing_key_id: 'k1', token: 'tok-valid', valid_until: new Date(Date.now() + 3600000).toISOString() };
            const goJSON = (value: unknown) => JSON.stringify(value).replace(/&/g, '\\u0026').replace(/</g, '\\u003c').replace(/>/g, '\\u003e');
            const validBundle = { payload: validPayload, signature: Buffer.from(nacl.sign.detached(Buffer.from(goJSON(validPayload)), keypair.secretKey)).toString('base64') };
            await client.verifySignedBundle(JSON.stringify(validBundle), 'dev-1');
            const expiredPayload = { ...validPayload, valid_until: new Date(Date.now() - 60000).toISOString() };
            const expiredBundle = { payload: expiredPayload, signature: Buffer.from(nacl.sign.detached(Buffer.from(goJSON(expiredPayload)), keypair.secretKey)).toString('base64') };
            let expiredRejected = false;
            try {
                await client.verifySignedBundle(JSON.stringify(expiredBundle), 'dev-1');
            } catch {
                expiredRejected = true;
            }
            if (!expiredRejected) throw new Error('expired bundle was accepted');

            // create signed bundle for a revoked token and verify should fail
            const payload = { token: 'tok-123', license_key: 'LIC-AAA', device_fingerprint: 'dev-1', valid_until: new Date(Date.now() + 86400000).toISOString(), signing_key_id: 'k1' };
            const payloadBytes = Buffer.from(JSON.stringify(payload));
            const bundle = { payload, signature: Buffer.from(nacl.sign.detached(payloadBytes, keypair.secretKey)).toString('base64') };
            try {
                await client.verifySignedBundle(JSON.stringify(bundle), 'dev-1');
                console.error('expected verification to fail for revoked token');
                process.exitCode = 2;
            } catch (e) {
                if (!(e instanceof Error) || !e.message.includes('revoked')) throw e;
                console.log('verification correctly failed for revoked token:', e.message || e);
            }

            console.log('offline SDK smoke tests passed');
            process.exitCode ??= 0;
        } catch (e) {
            console.error('offline sdk failed', e);
            process.exitCode = 1;
        } finally {
            server.close();
            rmSync(cacheDir, { recursive: true, force: true });
        }
    });
}

run();
