import { mkdirSync } from "node:fs";
import path from "node:path";
import { buildDeviceProof, loadOrCreateDeviceIdentity, type DeviceIdentity } from "./device.js";
import {
    checkAndAdvanceClockWatermark,
    decryptStoredLicense,
    loadLicenseFile,
    saveStoredLicense,
    storedLicenseFromActivationResponse,
    type StoredLicenseFile,
} from "./license.js";
import type {
    ActivationRequest,
    ActivationResponse,
    CredentialsFile,
    DeviceChallenge,
    DeviceProofPurpose,
    LicensingClientOptions,
    TrialCheckResponse,
    TrialRequest,
} from "./types.js";

export class LicensingClient {
    private readonly options: Required<Pick<LicensingClientOptions, "serverUrl">> & LicensingClientOptions;

    constructor(options: LicensingClientOptions) {
        if (!options.serverUrl) {
            throw new Error("serverUrl is required");
        }
        if (!options.allowInsecureHttp && options.serverUrl.trim().startsWith("http://")) {
            throw new Error("insecure HTTP requires allowInsecureHttp=true");
        }
        if (!options.trustedSigningPublicKeysPem?.length) {
            throw new Error("trustedSigningPublicKeysPem is required: provision the server signing public key with the application");
        }
        this.options = options as Required<Pick<LicensingClientOptions, "serverUrl">> & LicensingClientOptions;
    }

    serverUrl(): string {
        return this.options.serverUrl.replace(/\/$/, "");
    }

    configDir(): string {
        return this.options.configDir ?? path.join(process.env.HOME ?? process.cwd(), ".licensing");
    }

    licenseFile(): string {
        return this.options.licenseFile ?? path.join(this.configDir(), ".license.dat");
    }

    deviceKeyFile(): string {
        return this.options.deviceKeyFile ?? path.join(this.configDir(), "device_ed25519.pem");
    }

    deviceIdentity(): DeviceIdentity {
        mkdirSync(this.configDir(), { recursive: true, mode: 0o700 });
        return loadOrCreateDeviceIdentity(this.deviceKeyFile());
    }

    async requestDeviceChallenge(purpose: DeviceProofPurpose): Promise<DeviceChallenge> {
        return this.request<DeviceChallenge>("/api/device/challenge", {
            method: "POST",
            body: JSON.stringify({ purpose }),
        });
    }

    async activate(creds: CredentialsFile, opts: { productId?: string; replacementToken?: string; licenseFile?: string } = {}): Promise<{ response: ActivationResponse; stored: StoredLicenseFile }> {
        const identity = this.deviceIdentity();
        const request: ActivationRequest = {
            email: creds.email,
            client_id: creds.client_id,
            license_key: creds.license_key,
            device_fingerprint: identity.fingerprint,
            product_id: opts.productId ?? this.options.productId,
            replacement_token: opts.replacementToken,
        };
        request.device_proof = buildDeviceProof(identity, await this.requestDeviceChallenge("activate"), "activate", request);
        const response = await this.request<ActivationResponse>("/api/activate", {
            method: "POST",
            body: JSON.stringify(request),
        }, request);
        if (!response.success) {
            throw new Error(response.message || "activation failed");
        }
        const stored = storedLicenseFromActivationResponse(response, identity.fingerprint, this.options.trustedSigningPublicKeysPem);
        // Decrypt + expiry/revocation/product check before persisting anything.
        decryptStoredLicense(stored, identity.fingerprint, this.options.trustedSigningPublicKeysPem, false, opts.productId ?? this.options.productId, identity.privateKeyPem);
        checkAndAdvanceClockWatermark(this.configDir());
        await saveStoredLicense(opts.licenseFile ?? this.licenseFile(), stored);
        return { response, stored };
    }

    async verify(credsOrStored?: CredentialsFile | StoredLicenseFile, opts: { productId?: string; licenseFile?: string } = {}): Promise<{ response: ActivationResponse; stored: StoredLicenseFile }> {
        const identity = this.deviceIdentity();
        let creds: CredentialsFile;
        if (credsOrStored && "email" in credsOrStored) {
            creds = credsOrStored;
        } else {
            // Local verification from the stored license: trusted-key signature,
            // expiry, revocation, product, clock watermark, offline grace.
            const stored = credsOrStored ?? await loadLicenseFile(opts.licenseFile ?? this.licenseFile());
            checkAndAdvanceClockWatermark(this.configDir());
            const { license } = decryptStoredLicense(stored, identity.fingerprint, this.options.trustedSigningPublicKeysPem, false, opts.productId ?? this.options.productId, identity.privateKeyPem);
            const lastCheck = Date.parse(license.last_check_at || "");
            const grace = this.options.maxOfflineGraceMs ?? 7 * 24 * 3600 * 1000;
            if (Number.isFinite(lastCheck) && Date.now() - lastCheck > grace && license.check_mode !== "none") {
                throw new Error("offline grace exceeded; server verification required");
            }
            return { response: { success: true, message: "verified locally" }, stored, license } as { response: ActivationResponse; stored: StoredLicenseFile };
        }
        const request: ActivationRequest = {
            email: creds.email,
            client_id: creds.client_id,
            license_key: creds.license_key,
            device_fingerprint: identity.fingerprint,
            product_id: opts.productId ?? this.options.productId,
        };
        request.device_proof = buildDeviceProof(identity, await this.requestDeviceChallenge("verify"), "verify", request);
        const response = await this.request<ActivationResponse>("/api/verify", {
            method: "POST",
            body: JSON.stringify(request),
        }, request);
        if (!response.success) {
            throw new Error(response.message || "verification failed");
        }
        const stored = storedLicenseFromActivationResponse(response, identity.fingerprint, this.options.trustedSigningPublicKeysPem);
        decryptStoredLicense(stored, identity.fingerprint, this.options.trustedSigningPublicKeysPem, false, opts.productId ?? this.options.productId, identity.privateKeyPem);
        checkAndAdvanceClockWatermark(this.configDir());
        await saveStoredLicense(opts.licenseFile ?? this.licenseFile(), stored);
        return { response, stored };
    }

    async startTrial(req: Omit<TrialRequest, "device_fingerprint" | "device_proof">): Promise<unknown> {
        const identity = this.deviceIdentity();
        const body: TrialRequest = {
            ...req,
            product_id: req.product_id ?? this.options.productId,
            device_fingerprint: identity.fingerprint,
        };
        const proofRequest: ActivationRequest = {
            email: body.email,
            client_id: "",
            license_key: "",
            device_fingerprint: identity.fingerprint,
            product_id: body.product_id,
        };
        body.device_proof = buildDeviceProof(identity, await this.requestDeviceChallenge("trial"), "trial", proofRequest);
        const response = await this.request<ActivationResponse>("/api/trial", { method: "POST", body: JSON.stringify(body) });
        if (!response.success || !response.encrypted_license) {
            throw new Error(response.message || "trial response missing signed license payload; refusing unverified trial");
        }
        const stored = storedLicenseFromActivationResponse(response, identity.fingerprint, this.options.trustedSigningPublicKeysPem);
        decryptStoredLicense(stored, identity.fingerprint, this.options.trustedSigningPublicKeysPem, false, this.options.productId, identity.privateKeyPem);
        checkAndAdvanceClockWatermark(this.configDir());
        await saveStoredLicense(this.licenseFile(), stored);
        return { response, stored };
    }

    async checkTrial(deviceFingerprint?: string): Promise<TrialCheckResponse> {
        const fingerprint = deviceFingerprint ?? this.deviceIdentity().fingerprint;
        return this.request<TrialCheckResponse>("/api/trial/check", { method: "POST", body: JSON.stringify({ device_fingerprint: fingerprint, product_id: this.options.productId }) });
    }

    private async request<T>(pathName: string, init: RequestInit, licenseHeaders?: Pick<ActivationRequest, "device_fingerprint" | "license_key">): Promise<T> {
        const controller = new AbortController();
        const timeout = setTimeout(() => controller.abort(), this.options.httpTimeoutMs ?? 15000);
        try {
            const headers: Record<string, string> = {
                "Content-Type": "application/json",
                "User-Agent": `${this.options.appName ?? "typescript-sdk"}/${this.options.appVersion ?? "0.2.0"}`,
            };
            if (this.options.appVersion) {
                headers["X-App-Version"] = this.options.appVersion;
            }
            if (licenseHeaders?.device_fingerprint) {
                headers["X-Device-Fingerprint"] = licenseHeaders.device_fingerprint;
            }
            if (licenseHeaders?.license_key) {
                headers["X-License-Key"] = licenseHeaders.license_key.toUpperCase().replace(/[- ]/g, "");
            }
            const res = await fetch(this.serverUrl() + pathName, { ...init, headers, signal: controller.signal, redirect: "error" }); // never follow redirects with license-key headers
            const text = await res.text();
            const json = text ? JSON.parse(text) : {};
            if (!res.ok) {
                throw new Error(json.error || json.message || `request failed with status ${res.status}`);
            }
            return json as T;
        } finally {
            clearTimeout(timeout);
        }
    }
}
