import type {
    AdminUser,
    APIKey,
    Activation,
    ApiResponse,
    BillingApprovalRequest,
    BillingInvoice,
    BillingRunResult,
    Client,
    CouponCode,
    CouponRedemption,
    CreateAdminUserRequest,
    CreateClientRequest,
    CreateFeatureRequest,
    CreateLicenseRequest,
    CreatePlanRequest,
    CreateProductRequest,
    CreateScopeRequest,
    CreateSubscriptionRequest,
    CreateSubscriptionResponse,
    DashboardStats,
    DeviceReplacementToken,
    EmailComposeRequest,
    EmailComposeResponse,
    EmailProvider,
    EmailProviderTestRequest,
    EmailProviderTestResponse,
    EmailTemplate,
    Feature,
    FeatureScope,
    FeatureScopeSelection,
    License,
    LicenseEntitlements,
    LoginRequest,
    SetupRequest,
    OfflineValidationToken,
    PaymentAttempt,
    PaymentGatewayConfig,
    PaymentMethod,
    Plan,
    PlanFeature,
    Product,
    ProductStats,
    SaveCouponRequest,
    SaveEmailProviderRequest,
    SaveEmailTemplateRequest,
    SigningKeyMeta,
    Subscription,
    SubscriptionNotificationResponse,
    UpgradeLicenseRequest,
    UpgradeLicenseResponse,
    User,
    AuthFeatures,
    MfaChallenge,
    MfaStatus,
    MfaEnrollment,
} from '@/types/api';

const DEFAULT_DEV_API = 'http://localhost:6601';

const resolveAPIBaseURL = (): string => {
    const configured = (import.meta.env.VITE_API_URL || '').trim().replace(/\/+$/, '');
    if (configured) {
        // Build-time value, but never silently send cookie credentials to a
        // plain-http non-localhost origin.
        try {
            const u = new URL(configured);
            const local = ['localhost', '127.0.0.1', '::1'].includes(u.hostname);
            if (u.protocol === 'https:' || (u.protocol === 'http:' && local)) return configured;
            console.error('VITE_API_URL must be https (or http on localhost); ignoring it');
        } catch {
            console.error('VITE_API_URL is not a valid URL; ignoring it');
        }
    }

    if (typeof window !== 'undefined') {
        if (import.meta.env.DEV) {
            // Keep localhost and 127.0.0.1 consistent across the page and
            // API. Session cookies use SameSite=Lax and are not sent by
            // fetch when these loopback hostnames are mixed.
            const pageHost = window.location.hostname;
            if (['localhost', '127.0.0.1', '::1'].includes(pageHost)) {
                const api = new URL(DEFAULT_DEV_API);
                api.hostname = pageHost;
                return api.origin;
            }
            return DEFAULT_DEV_API;
        }
        return window.location.origin;
    }

    return '';
};

const API_BASE_URL = resolveAPIBaseURL();

export type StepUpHandler = (challengeId: string) => Promise<boolean>;
let stepUpHandler: StepUpHandler | null = null;
/** Registered by the step-up dialog; resolves true after re-authentication. */
export function setStepUpHandler(handler: StepUpHandler | null) {
    stepUpHandler = handler;
}

class ApiService {
    private pendingRequests = new Map<string, Promise<ApiResponse<unknown>>>();

    private async request<T>(
        endpoint: string,
        options: RequestInit = {}
    , attempt = 0): Promise<ApiResponse<T>> {
        // Create a cache key for GET requests to deduplicate
        const method = options.method || 'GET';
        const cacheKey = method === 'GET' ? `${method}:${endpoint}` : null;

        // For GET requests, check if there's already a pending request
        if (cacheKey && this.pendingRequests.has(cacheKey)) {
            return this.pendingRequests.get(cacheKey) as Promise<ApiResponse<T>>;
        }

        const executeRequest = async (): Promise<ApiResponse<T>> => {
            const url = `${API_BASE_URL}${endpoint}`;
            const headers: Record<string, string> = {
                'Content-Type': 'application/json',
                ...((options.headers as Record<string, string>) || {}),
            };

            // CSRF: echo the server-set token cookie when present (double-submit).
            const csrf = document.cookie.split('; ').find(c => c.startsWith('csrf_token=') || c.startsWith('XSRF-TOKEN='));
            if (csrf && method !== 'GET') headers['X-CSRF-Token'] = decodeURIComponent(csrf.split('=')[1] || '');
            const controller = new AbortController();
            const timer = setTimeout(() => controller.abort(), 30000);
            try {
                const response = await fetch(url, {
                    ...options,
                    headers,
                    credentials: 'include',
                    redirect: 'error',
                    signal: controller.signal,
                });
                if (response.status === 401 && !endpoint.startsWith('/api/auth/')) {
                    const currentPath = window.location.pathname;
                    if (currentPath !== '/login' && currentPath !== '/setup') {
                        window.location.href = '/login?next=' + encodeURIComponent(currentPath + window.location.search);
                    }
                    return { success: false, error: 'Unauthorized' };
                }

                // Handle rate limiting gracefully
                if (response.status === 429 && attempt < 2) {
                    const retryAfter = Number(response.headers.get('Retry-After'));
                    const delay = Math.min(Number.isFinite(retryAfter) && retryAfter > 0 ? retryAfter * 1000 : 1000, 10000);
                    await new Promise(resolve => setTimeout(resolve, delay));
                    return this.request<T>(endpoint, options, attempt + 1);
                }

                const text = await response.text();
                if (!text) {
                    if (!response.ok) {
                        return { success: false, error: 'Request failed' };
                    }
                    return { success: true, data: undefined as T };
                }

                const data = JSON.parse(text);

                if (!response.ok) {
                    const errObj = (data && typeof data === 'object' && data.error && typeof data.error === 'object') ? data.error : null;
                    const code: string | undefined = data?.code || errObj?.code;
                    // Step-up: server demands fresh MFA/password for a sensitive
                    // action. Prompt once via the registered dialog, then retry.
                    if (response.status === 403 && attempt === 0 && stepUpHandler
                        && (code === 'step_up_required'
                            || response.headers.get('X-Step-Up-Required') === 'mfa'
                            || data?.error === 'step-up MFA verification required')
                        && !endpoint.startsWith('/api/auth/mfa/step-up')) {
                        const ok = await stepUpHandler(data?.challenge_token || errObj?.challenge_token || '');
                        if (ok) return this.request<T>(endpoint, options, attempt + 1);
                    }
                    // Special handling for setup required
                    if (data.error === "Require Setup before login" || data.error?.message === "Require Setup before login") {
                        window.location.href = '/setup';
                        return { success: false, error: 'Setup required' };
                    }

                    return {
                        success: false,
                        status: response.status,
                        code,
                        error: (typeof data.error === 'string' ? data.error : errObj?.message) || data.message || 'Request failed',
                    };
                }

                return { success: true, status: response.status, data };
            } catch (error) {
                console.error('API request failed:', error);
                return {
                    success: false,
                    error: error instanceof Error ? error.message : 'Network error',
                };
            } finally {
                clearTimeout(timer);
            }
        };

        const promise = executeRequest();

        // Store pending GET requests for deduplication
        if (cacheKey) {
            this.pendingRequests.set(cacheKey, promise as Promise<ApiResponse<unknown>>);
            promise.finally(() => {
                this.pendingRequests.delete(cacheKey);
            });
        }

        return promise;
    }

    // Auth
    /** Feature detection: 404 on older servers = MFA/SSO hidden in UI. */
    async getAuthFeatures(): Promise<AuthFeatures> {
        const r = await this.request<{ enabled?: boolean; issuer?: string; mfa_totp?: boolean }>('/api/auth/oidc/status');
        if (r.success && r.data) {
            return {
                mfa_totp: !!r.data.mfa_totp,
                oidc: !!r.data.enabled,
                oidc_provider_name: r.data.issuer ? new URL(r.data.issuer).hostname : undefined,
                step_up: !!r.data.mfa_totp,
            };
        }
        return { mfa_totp: false, oidc: false, step_up: false };
    }

    async completeMfaChallenge(challengeId: string, code: string): Promise<ApiResponse<User>> {
        return this.request<User>('/api/auth/mfa/verify', {
            method: 'POST',
            body: JSON.stringify({ challenge_token: challengeId, code }),
        });
    }

    async completeMfaCookieChallenge(code: string): Promise<ApiResponse<User>> {
        // OIDC landing: challenge is in the HttpOnly mfa_challenge cookie.
        return this.request<User>('/api/auth/mfa/verify', {
            method: 'POST',
            body: JSON.stringify({ code }),
        });
    }

    async stepUp(_challengeId: string, code: string): Promise<ApiResponse<User>> {
        return this.request<User>('/api/auth/mfa/step-up', {
            method: 'POST',
            body: JSON.stringify({ code }),
        });
    }

    async getMfaStatus(): Promise<ApiResponse<MfaStatus>> {
        return this.request<MfaStatus>('/api/auth/mfa/status');
    }

    async enrollMfa(password: string): Promise<ApiResponse<MfaEnrollment>> {
        return this.request<MfaEnrollment>('/api/auth/mfa/enroll', {
            method: 'POST',
            body: JSON.stringify({ password }),
        });
    }

    async confirmMfaEnrollment(_enrollmentId: string, code: string): Promise<ApiResponse<{ recovery_codes: string[] }>> {
        return this.request<{ recovery_codes: string[] }>('/api/auth/mfa/confirm', {
            method: 'POST',
            body: JSON.stringify({ code }),
        });
    }

    async disableMfa(password: string, code: string): Promise<ApiResponse<void>> {
        return this.request<void>('/api/auth/mfa/disable', {
            method: 'POST',
            body: JSON.stringify({ password, code }),
        });
    }

    async regenerateRecoveryCodes(password: string, code: string): Promise<ApiResponse<{ recovery_codes: string[] }>> {
        return this.request<{ recovery_codes: string[] }>('/api/auth/mfa/recovery-codes', {
            method: 'POST',
            body: JSON.stringify({ password, code }),
        });
    }

    oidcLoginURL(next = '/'): string {
        return `${API_BASE_URL}/api/auth/oidc/login?next=${encodeURIComponent(next)}`;
    }

    async login(credentials: LoginRequest): Promise<ApiResponse<User | MfaChallenge>> {
        return this.request<User | MfaChallenge>('/api/auth/login', {
            method: 'POST',
            body: JSON.stringify(credentials),
        });
    }

    async loginPasswordOnly(credentials: LoginRequest): Promise<ApiResponse<User>> {
        return this.request<User>('/api/auth/login', {
            method: 'POST',
            body: JSON.stringify(credentials),
        });
    }

    async logout(): Promise<ApiResponse<void>> {
        return this.request<void>('/api/auth/logout', { method: 'POST' });
    }

    async getSession(): Promise<ApiResponse<User>> {
        return this.request<User>('/api/auth/session');
    }

    async setup(credentials: SetupRequest): Promise<ApiResponse<User>> {
        return this.request<User>('/api/auth/setup', {
            method: 'POST',
            body: JSON.stringify(credentials),
        });
    }

    async checkSetupRequired(): Promise<ApiResponse<{ required: boolean }>> {
        return this.request<{ required: boolean }>('/api/auth/setup-required');
    }

    // Dashboard
    async getDashboardStats(): Promise<ApiResponse<DashboardStats>> {
        return this.request<DashboardStats>('/api/dashboard/stats');
    }

    // Licenses
    async listLicenses(filter?: string): Promise<ApiResponse<License[]>> {
        const query = filter ? `?filter=${encodeURIComponent(filter)}` : '';
        return this.request<License[]>(`/api/licenses${query}`);
    }

    async getLicense(id: string): Promise<ApiResponse<License>> {
        return this.request<License>(`/api/licenses/${encodeURIComponent(id)}`);
    }

    async createLicense(data: CreateLicenseRequest): Promise<ApiResponse<License>> {
        return this.request<License>('/api/licenses', {
            method: 'POST',
            body: JSON.stringify(data),
        });
    }

    async revokeLicense(id: string, reason: string): Promise<ApiResponse<License>> {
        return this.request<License>(`/api/licenses/${encodeURIComponent(id)}/revoke`, {
            method: 'POST',
            body: JSON.stringify({ reason }),
        });
    }

    async reinstateLicense(id: string): Promise<ApiResponse<License>> {
        return this.request<License>(`/api/licenses/${encodeURIComponent(id)}/reinstate`, {
            method: 'POST',
        });
    }

    async upgradeLicense(id: string, data: UpgradeLicenseRequest): Promise<ApiResponse<UpgradeLicenseResponse>> {
        return this.request<UpgradeLicenseResponse>(`/api/licenses/${encodeURIComponent(id)}/upgrade`, {
            method: 'POST',
            body: JSON.stringify(data),
        });
    }

    async upgradeSubscription(id: string, data: UpgradeLicenseRequest): Promise<ApiResponse<UpgradeLicenseResponse>> {
        return this.request<UpgradeLicenseResponse>(`/api/subscriptions/${encodeURIComponent(id)}/upgrade`, {
            method: 'POST',
            body: JSON.stringify(data),
        });
    }

    async listSubscriptions(params?: { client_id?: string }): Promise<ApiResponse<Subscription[]>> {
        const query = new URLSearchParams();
        if (params?.client_id) query.set('client_id', params.client_id);
        const suffix = query.toString() ? `?${query.toString()}` : '';
        return this.request<Subscription[]>(`/api/subscriptions${suffix}`);
    }

    async getSubscription(id: string): Promise<ApiResponse<{ subscription: Subscription; invoices: BillingInvoice[] }>> {
        return this.request<{ subscription: Subscription; invoices: BillingInvoice[] }>(`/api/subscriptions/${encodeURIComponent(id)}`);
    }

    async cancelSubscription(id: string, reason?: string, atPeriodEnd = false): Promise<ApiResponse<Subscription>> {
        return this.request<Subscription>(`/api/subscriptions/${encodeURIComponent(id)}/cancel`, {
            method: 'POST',
            body: JSON.stringify({ reason, at_period_end: atPeriodEnd }),
        });
    }

    async resumeSubscription(id: string): Promise<ApiResponse<Subscription>> {
        return this.request<Subscription>(`/api/subscriptions/${encodeURIComponent(id)}/resume`, {
            method: 'POST',
        });
    }

    async createBillingInvoice(subscriptionId: string): Promise<ApiResponse<BillingInvoice>> {
        return this.request<BillingInvoice>('/api/billing/invoices', {
            method: 'POST',
            body: JSON.stringify({ subscription_id: subscriptionId }),
        });
    }

    async createSubscription(data: CreateSubscriptionRequest): Promise<ApiResponse<CreateSubscriptionResponse>> {
        return this.request<CreateSubscriptionResponse>('/api/subscribe', {
            method: 'POST',
            body: JSON.stringify(data),
        });
    }

    async sendSubscriptionNotification(
        id: string,
        kind: 'renewal_reminder' | 'payment_retry' = 'renewal_reminder'
    ): Promise<ApiResponse<SubscriptionNotificationResponse>> {
        return this.request<SubscriptionNotificationResponse>(`/api/subscriptions/${encodeURIComponent(id)}/notify`, {
            method: 'POST',
            body: JSON.stringify({ kind }),
        });
    }

    async deleteDevice(
        licenseId: string,
        fingerprint: string
    ): Promise<ApiResponse<void>> {
        return this.request<void>(`/api/licenses/${encodeURIComponent(licenseId)}/delete-device`, {
            method: 'POST',
            body: JSON.stringify({ fingerprint }),
        });
    }

    async revokeDevice(
        licenseId: string,
        fingerprint: string,
        reason?: string
    ): Promise<ApiResponse<License>> {
        return this.request<License>(`/api/licenses/${encodeURIComponent(licenseId)}/devices/${encodeURIComponent(fingerprint)}/revoke`, {
            method: 'POST',
            body: JSON.stringify({ reason }),
        });
    }

    async reinstateDevice(
        licenseId: string,
        fingerprint: string
    ): Promise<ApiResponse<License>> {
        return this.request<License>(`/api/licenses/${encodeURIComponent(licenseId)}/devices/${encodeURIComponent(fingerprint)}/reinstate`, {
            method: 'POST',
        });
    }

    async issueDeviceReplacementToken(
        licenseId: string,
        fingerprint: string,
        ttlHours?: number
    ): Promise<ApiResponse<{ token: string; token_record: DeviceReplacementToken }>> {
        return this.request(`/api/licenses/${encodeURIComponent(licenseId)}/devices/${encodeURIComponent(fingerprint)}/replacement-token`, {
            method: 'POST',
            body: JSON.stringify({ ttl_hours: ttlHours }),
        });
    }

    async listDeviceReplacementTokens(licenseId: string): Promise<ApiResponse<DeviceReplacementToken[]>> {
        return this.request(`/api/licenses/${encodeURIComponent(licenseId)}/device-replacement-tokens`);
    }

    async updateLicenseEntitlements(
        licenseId: string,
        featureScopes: FeatureScopeSelection[]
    ): Promise<ApiResponse<License>> {
        return this.request<License>(`/api/licenses/${encodeURIComponent(licenseId)}/entitlements`, {
            method: 'PUT',
            body: JSON.stringify({ feature_scopes: featureScopes }),
        });
    }

    async getLicenseActivations(licenseId: string): Promise<ApiResponse<Activation[]>> {
        return this.request<Activation[]>(`/api/licenses/${encodeURIComponent(licenseId)}/activations`);
    }

    // Offline tokens
    async createOfflineToken(data: { license_key: string; device_fingerprint: string; max_uses?: number; validity_days?: number; }): Promise<ApiResponse<{ token: OfflineValidationToken | null; signed_bundle?: any }>> {
        return this.request('/api/licenses/offline-token', {
            method: 'POST',
            body: JSON.stringify(data),
        });
    }

    async listOfflineTokens(): Promise<ApiResponse<OfflineValidationToken[]>> {
        return this.request<OfflineValidationToken[]>('/api/licenses/offline-tokens');
    }

    async validateOfflineToken(payload: { offline_token: string; device_fingerprint?: string; }): Promise<ApiResponse<any>> {
        return this.request('/api/licenses/offline-validate', {
            method: 'POST',
            body: JSON.stringify(payload),
        });
    }

    // Public keys & signing keys
    async getActiveOfflineSigningPublicKey(): Promise<ApiResponse<{ key_id: string; public_key: string }>> {
        return this.request('/api/keys/offline-signing-public');
    }

    async getOfflineSigningPublicKeyByID(id: string): Promise<ApiResponse<{ key_id: string; public_key: string }>> {
        return this.request(`/api/keys/offline-signing-public/${encodeURIComponent(id)}`);
    }

    // Admin signing key management
    async listSigningKeys(): Promise<ApiResponse<SigningKeyMeta[]>> {
        return this.request<SigningKeyMeta[]>('/api/admin/signing-keys');
    }

    async createSigningKey(payload: { name?: string; activate?: boolean }): Promise<ApiResponse<SigningKeyMeta>> {
        return this.request('/api/admin/signing-keys', { method: 'POST', body: JSON.stringify(payload) });
    }

    async activateSigningKey(id: string): Promise<ApiResponse<any>> {
        return this.request(`/api/admin/signing-keys/${encodeURIComponent(id)}?action=activate`, { method: 'POST' });
    }

    // Clients
    async listClients(filter?: string): Promise<ApiResponse<Client[]>> {
        const query = filter ? `?filter=${encodeURIComponent(filter)}` : '';
        return this.request<Client[]>(`/api/clients${query}`);
    }

    async getClient(id: string): Promise<ApiResponse<Client>> {
        return this.request<Client>(`/api/clients/${encodeURIComponent(id)}`);
    }

    async createClient(data: CreateClientRequest): Promise<ApiResponse<Client>> {
        return this.request<Client>('/api/clients', {
            method: 'POST',
            body: JSON.stringify(data),
        });
    }

    async banClient(id: string, reason: string): Promise<ApiResponse<Client>> {
        return this.request<Client>(`/api/clients/${encodeURIComponent(id)}/ban`, {
            method: 'POST',
            body: JSON.stringify({ reason }),
        });
    }

    async unbanClient(id: string): Promise<ApiResponse<Client>> {
        return this.request<Client>(`/api/clients/${encodeURIComponent(id)}/unban`, {
            method: 'POST',
        });
    }

    async getClientLicenses(clientId: string): Promise<ApiResponse<License[]>> {
        return this.request<License[]>(`/api/clients/${encodeURIComponent(clientId)}/licenses`);
    }

    async listClientAPIKeys(clientId: string): Promise<ApiResponse<APIKey[]>> {
        return this.request<APIKey[]>(`/api/clients/${encodeURIComponent(clientId)}/keys`);
    }

    async createClientAPIKey(clientId: string): Promise<ApiResponse<{ token: string; metadata: APIKey }>> {
        return this.request(`/api/clients/${encodeURIComponent(clientId)}/keys`, { method: 'POST' }) as Promise<ApiResponse<{ token: string; metadata: APIKey }>>;
    }

    // Products
    async listProducts(): Promise<ApiResponse<Product[]>> {
        return this.request<Product[]>('/api/products');
    }

    async getProduct(id: string): Promise<ApiResponse<Product>> {
        return this.request<Product>(`/api/products/${encodeURIComponent(id)}`);
    }

    async createProduct(data: CreateProductRequest): Promise<ApiResponse<Product>> {
        return this.request<Product>('/api/products', {
            method: 'POST',
            body: JSON.stringify(data),
        });
    }

    async updateProduct(
        id: string,
        data: Partial<CreateProductRequest>
    ): Promise<ApiResponse<Product>> {
        return this.request<Product>(`/api/products/${encodeURIComponent(id)}`, {
            method: 'PUT',
            body: JSON.stringify(data),
        });
    }

    async deleteProduct(id: string): Promise<ApiResponse<void>> {
        return this.request<void>(`/api/products/${encodeURIComponent(id)}`, {
            method: 'DELETE',
        });
    }

    async getProductStats(id: string): Promise<ApiResponse<ProductStats>> {
        return this.request<ProductStats>(`/api/products/${encodeURIComponent(id)}/stats`);
    }

    // Plans
    async listPlans(productId: string): Promise<ApiResponse<Plan[]>> {
        return this.request<Plan[]>(`/api/products/${encodeURIComponent(productId)}/plans`);
    }

    async getPlan(productId: string, planId: string): Promise<ApiResponse<Plan>> {
        return this.request<Plan>(`/api/products/${encodeURIComponent(productId)}/plans/${encodeURIComponent(planId)}`);
    }

    async createPlan(productId: string, data: Omit<CreatePlanRequest, 'product_id'>): Promise<ApiResponse<Plan>> {
        return this.request<Plan>(`/api/products/${encodeURIComponent(productId)}/plans`, {
            method: 'POST',
            body: JSON.stringify(data),
        });
    }

    async updatePlan(
        productId: string,
        planId: string,
        data: Partial<CreatePlanRequest>
    ): Promise<ApiResponse<Plan>> {
        return this.request<Plan>(`/api/products/${encodeURIComponent(productId)}/plans/${encodeURIComponent(planId)}`, {
            method: 'PUT',
            body: JSON.stringify(data),
        });
    }

    async deletePlan(productId: string, planId: string): Promise<ApiResponse<void>> {
        return this.request<void>(`/api/products/${encodeURIComponent(productId)}/plans/${encodeURIComponent(planId)}`, {
            method: 'DELETE',
        });
    }

    async getPlanFeatures(productId: string, planId: string): Promise<ApiResponse<PlanFeature[]>> {
        return this.request<PlanFeature[]>(`/api/products/${encodeURIComponent(productId)}/plans/${encodeURIComponent(planId)}/features`);
    }

    async getPlanEntitlements(
        productId: string,
        planId: string
    ): Promise<ApiResponse<LicenseEntitlements>> {
        const query = `?product_id=${encodeURIComponent(productId)}&plan_id=${encodeURIComponent(planId)}`;
        return this.request<LicenseEntitlements>(`/api/entitlements${query}`);
    }

    async addFeatureToPlan(
        productId: string,
        planId: string,
        featureId: string,
        options?: { enabled?: boolean; scope_overrides?: Record<string, { permission: string; limit?: number }> }
    ): Promise<ApiResponse<PlanFeature>> {
        return this.request<PlanFeature>(`/api/products/${encodeURIComponent(productId)}/plans/${encodeURIComponent(planId)}/features`, {
            method: 'POST',
            body: JSON.stringify({ feature_id: featureId, enabled: options?.enabled ?? true, scope_overrides: options?.scope_overrides }),
        });
    }

    async updatePlanFeature(
        productId: string,
        planId: string,
        featureId: string,
        data: { enabled?: boolean; scope_overrides?: Record<string, { permission: string; limit?: number }> }
    ): Promise<ApiResponse<PlanFeature>> {
        return this.request<PlanFeature>(`/api/products/${encodeURIComponent(productId)}/plans/${encodeURIComponent(planId)}/features/${encodeURIComponent(featureId)}`, {
            method: 'PUT',
            body: JSON.stringify(data),
        });
    }

    async removeFeatureFromPlan(
        productId: string,
        planId: string,
        featureId: string
    ): Promise<ApiResponse<void>> {
        return this.request<void>(
            `/api/products/${encodeURIComponent(productId)}/plans/${encodeURIComponent(planId)}/features/${encodeURIComponent(featureId)}`,
            { method: 'DELETE' }
        );
    }

    // Features
    async listFeatures(productId: string): Promise<ApiResponse<Feature[]>> {
        return this.request<Feature[]>(`/api/products/${encodeURIComponent(productId)}/features`);
    }

    async getFeature(productId: string, featureId: string): Promise<ApiResponse<Feature>> {
        return this.request<Feature>(`/api/products/${encodeURIComponent(productId)}/features/${encodeURIComponent(featureId)}`);
    }

    async createFeature(
        productId: string,
        data: Omit<CreateFeatureRequest, 'product_id'>
    ): Promise<ApiResponse<Feature>> {
        return this.request<Feature>(`/api/products/${encodeURIComponent(productId)}/features`, {
            method: 'POST',
            body: JSON.stringify(data),
        });
    }

    async updateFeature(
        productId: string,
        featureId: string,
        data: Partial<CreateFeatureRequest>
    ): Promise<ApiResponse<Feature>> {
        return this.request<Feature>(`/api/products/${encodeURIComponent(productId)}/features/${encodeURIComponent(featureId)}`, {
            method: 'PUT',
            body: JSON.stringify(data),
        });
    }

    async deleteFeature(productId: string, featureId: string): Promise<ApiResponse<void>> {
        return this.request<void>(`/api/products/${encodeURIComponent(productId)}/features/${encodeURIComponent(featureId)}`, {
            method: 'DELETE',
        });
    }

    // Scopes
    async listScopes(productId: string, featureId: string): Promise<ApiResponse<FeatureScope[]>> {
        return this.request<FeatureScope[]>(
            `/api/products/${encodeURIComponent(productId)}/features/${encodeURIComponent(featureId)}/scopes`
        );
    }

    async createScope(
        productId: string,
        featureId: string,
        data: Omit<CreateScopeRequest, 'feature_id'>
    ): Promise<ApiResponse<FeatureScope>> {
        return this.request<FeatureScope>(
            `/api/products/${encodeURIComponent(productId)}/features/${encodeURIComponent(featureId)}/scopes`,
            {
                method: 'POST',
                body: JSON.stringify(data),
            }
        );
    }

    async updateScope(
        productId: string,
        featureId: string,
        scopeId: string,
        data: Partial<CreateScopeRequest>
    ): Promise<ApiResponse<FeatureScope>> {
        return this.request<FeatureScope>(
            `/api/products/${encodeURIComponent(productId)}/features/${encodeURIComponent(featureId)}/scopes/${encodeURIComponent(scopeId)}`,
            {
                method: 'PUT',
                body: JSON.stringify(data),
            }
        );
    }

    async deleteScope(
        productId: string,
        featureId: string,
        scopeId: string
    ): Promise<ApiResponse<void>> {
        return this.request<void>(
            `/api/products/${encodeURIComponent(productId)}/features/${encodeURIComponent(featureId)}/scopes/${encodeURIComponent(scopeId)}`,
            { method: 'DELETE' }
        );
    }

    // Admin Users
    async listAdminUsers(): Promise<ApiResponse<AdminUser[]>> {
        return this.request<AdminUser[]>('/api/admin/users');
    }

    async getAdminUser(id: string): Promise<ApiResponse<AdminUser>> {
        return this.request<AdminUser>(`/api/admin/users/${encodeURIComponent(id)}`);
    }

    async createAdminUser(data: CreateAdminUserRequest): Promise<ApiResponse<AdminUser>> {
        return this.request<AdminUser>('/api/admin/users', {
            method: 'POST',
            body: JSON.stringify(data),
        });
    }

    async updateAdminUser(
        id: string,
        data: { username: string }
    ): Promise<ApiResponse<AdminUser>> {
        return this.request<AdminUser>(`/api/admin/users/${encodeURIComponent(id)}`, {
            method: 'PUT',
            body: JSON.stringify(data),
        });
    }

    async deleteAdminUser(id: string): Promise<ApiResponse<void>> {
        return this.request<void>(`/api/admin/users/${encodeURIComponent(id)}`, {
            method: 'DELETE',
        });
    }

    async changeAdminPassword(
        id: string,
        currentPassword: string,
        newPassword: string
    ): Promise<ApiResponse<void>> {
        return this.request<void>(`/api/admin/users/${encodeURIComponent(id)}/password`, {
            method: 'POST',
            body: JSON.stringify({ currentPassword, newPassword }),
        });
    }

    // API Keys
    async listAPIKeys(userId: string): Promise<ApiResponse<APIKey[]>> {
        return this.request<APIKey[]>(`/api/admin/api-keys?user_id=${encodeURIComponent(userId)}`);
    }

    async createAPIKey(
        userId: string,
        options?: {
            scopes?: string[];
            allowed_ips?: string[];
            allowed_origins?: string[];
            expires_at?: string;
            ttl_hours?: number;
        }
    ): Promise<ApiResponse<{ token: string; metadata: APIKey }>> {
        return this.request<{ token: string; metadata: APIKey }>('/api/admin/api-keys', {
            method: 'POST',
            body: JSON.stringify({ user_id: userId, ...(options || {}) }),
        });
    }

    async deleteAPIKey(id: string): Promise<ApiResponse<void>> {
        return this.request<void>(`/api/admin/api-keys/${encodeURIComponent(id)}`, {
            method: 'DELETE',
        });
    }

    async listCoupons(): Promise<ApiResponse<CouponCode[]>> {
        return this.request<CouponCode[]>('/api/coupons');
    }

    async getCoupon(id: string): Promise<ApiResponse<CouponCode>> {
        return this.request<CouponCode>(`/api/coupons/${encodeURIComponent(id)}`);
    }

    async createCoupon(data: SaveCouponRequest): Promise<ApiResponse<CouponCode>> {
        return this.request<CouponCode>('/api/coupons', {
            method: 'POST',
            body: JSON.stringify(data),
        });
    }

    async updateCoupon(id: string, data: SaveCouponRequest): Promise<ApiResponse<CouponCode>> {
        return this.request<CouponCode>(`/api/coupons/${encodeURIComponent(id)}`, {
            method: 'PUT',
            body: JSON.stringify(data),
        });
    }

    async listLicenseCoupons(licenseId: string): Promise<ApiResponse<CouponRedemption[]>> {
        return this.request<CouponRedemption[]>(`/api/licenses/${encodeURIComponent(licenseId)}/coupons`);
    }

    async redeemLicenseCoupon(licenseId: string, code: string, redeemedBy?: string): Promise<ApiResponse<{ license: License; redemption: CouponRedemption }>> {
        return this.request<{ license: License; redemption: CouponRedemption }>(`/api/licenses/${encodeURIComponent(licenseId)}/coupons`, {
            method: 'POST',
            body: JSON.stringify({ code, redeemed_by: redeemedBy }),
        });
    }

    async deleteClientAPIKey(id: string): Promise<ApiResponse<void>> {
        return this.request<void>(`/api/client/keys/${encodeURIComponent(id)}`, {
            method: 'DELETE',
        });
    }

    // Profile
    async updateProfile(data: { username: string }): Promise<ApiResponse<AdminUser>> {
        return this.request<AdminUser>('/api/profile', {
            method: 'PUT',
            body: JSON.stringify(data),
        });
    }

    async changePassword(
        currentPassword: string,
        newPassword: string
    ): Promise<ApiResponse<void>> {
        return this.request<void>('/api/profile/password', {
            method: 'POST',
            body: JSON.stringify({ currentPassword, newPassword }),
        });
    }

    // Messaging - Providers
    async listEmailProviders(options?: { includeDisabled?: boolean }): Promise<ApiResponse<EmailProvider[]>> {
        const includeDisabled = options?.includeDisabled ? '1' : '0';
        const query = `?include_disabled=${includeDisabled}`;
        return this.request<EmailProvider[]>(`/api/email/providers${query}`);
    }

    async getEmailProvider(id: string): Promise<ApiResponse<EmailProvider>> {
        return this.request<EmailProvider>(`/api/email/providers/${encodeURIComponent(id)}`);
    }

    async createEmailProvider(data: SaveEmailProviderRequest): Promise<ApiResponse<EmailProvider>> {
        return this.request<EmailProvider>('/api/email/providers', {
            method: 'POST',
            body: JSON.stringify(data),
        });
    }

    async updateEmailProvider(id: string, data: SaveEmailProviderRequest): Promise<ApiResponse<EmailProvider>> {
        return this.request<EmailProvider>(`/api/email/providers/${encodeURIComponent(id)}`, {
            method: 'PUT',
            body: JSON.stringify(data),
        });
    }

    async deleteEmailProvider(id: string): Promise<ApiResponse<void>> {
        return this.request<void>(`/api/email/providers/${encodeURIComponent(id)}`, {
            method: 'DELETE',
        });
    }

    async testEmailProvider(payload: EmailProviderTestRequest): Promise<ApiResponse<EmailProviderTestResponse>> {
        return this.request<EmailProviderTestResponse>('/api/email/providers/test', {
            method: 'POST',
            body: JSON.stringify(payload),
        });
    }

    async setDefaultEmailProvider(id: string): Promise<ApiResponse<EmailProvider>> {
        return this.request<EmailProvider>(`/api/email/providers/${encodeURIComponent(id)}/default`, {
            method: 'POST',
        });
    }

    async toggleEmailProvider(id: string, enabled: boolean): Promise<ApiResponse<EmailProvider>> {
        return this.request<EmailProvider>(`/api/email/providers/${encodeURIComponent(id)}/toggle`, {
            method: 'POST',
            body: JSON.stringify({ enabled }),
        });
    }

    // Messaging - Templates
    async listEmailTemplates(): Promise<ApiResponse<EmailTemplate[]>> {
        return this.request<EmailTemplate[]>('/api/email/templates');
    }

    async getEmailTemplate(id: string): Promise<ApiResponse<EmailTemplate>> {
        return this.request<EmailTemplate>(`/api/email/templates/${encodeURIComponent(id)}`);
    }

    async createEmailTemplate(data: SaveEmailTemplateRequest): Promise<ApiResponse<EmailTemplate>> {
        return this.request<EmailTemplate>('/api/email/templates', {
            method: 'POST',
            body: JSON.stringify(data),
        });
    }

    async updateEmailTemplate(id: string, data: SaveEmailTemplateRequest): Promise<ApiResponse<EmailTemplate>> {
        return this.request<EmailTemplate>(`/api/email/templates/${encodeURIComponent(id)}`, {
            method: 'PUT',
            body: JSON.stringify(data),
        });
    }

    async deleteEmailTemplate(id: string): Promise<ApiResponse<void>> {
        return this.request<void>(`/api/email/templates/${encodeURIComponent(id)}`, {
            method: 'DELETE',
        });
    }

    // Messaging - Compose
    async previewEmailCompose(data: EmailComposeRequest): Promise<ApiResponse<EmailComposeResponse>> {
        return this.request<EmailComposeResponse>('/api/email/compose/preview', {
            method: 'POST',
            body: JSON.stringify(data),
        });
    }

    async sendEmailCompose(data: EmailComposeRequest): Promise<ApiResponse<EmailComposeResponse>> {
        return this.request<EmailComposeResponse>('/api/email/compose/send', {
            method: 'POST',
            body: JSON.stringify(data),
        });
    }

    // Billing
    async listBillingGateways(): Promise<ApiResponse<PaymentGatewayConfig[]>> {
        return this.request<PaymentGatewayConfig[]>('/api/billing/gateways');
    }

    async createBillingGateway(data: Partial<PaymentGatewayConfig>): Promise<ApiResponse<PaymentGatewayConfig>> {
        return this.request<PaymentGatewayConfig>('/api/billing/gateways', {
            method: 'POST',
            body: JSON.stringify(data),
        });
    }

    async listBillingInvoices(params: { subscription_id?: string; client_id?: string }): Promise<ApiResponse<BillingInvoice[]>> {
        const query = new URLSearchParams();
        if (params.subscription_id) query.set('subscription_id', params.subscription_id);
        if (params.client_id) query.set('client_id', params.client_id);
        return this.request<BillingInvoice[]>(`/api/billing/invoices?${query.toString()}`);
    }

    async getBillingInvoice(id: string): Promise<ApiResponse<{ invoice: BillingInvoice; attempts: PaymentAttempt[] }>> {
        return this.request<{ invoice: BillingInvoice; attempts: PaymentAttempt[] }>(`/api/billing/invoices/${encodeURIComponent(id)}`);
    }

    async listPaymentMethods(clientId: string): Promise<ApiResponse<PaymentMethod[]>> {
        return this.request<PaymentMethod[]>(`/api/billing/payment-methods?client_id=${encodeURIComponent(clientId)}`);
    }

    async updatePaymentMethod(id: string, action: 'enable' | 'disable' | 'default'): Promise<ApiResponse<PaymentMethod>> {
        return this.request<PaymentMethod>(`/api/billing/payment-methods/${encodeURIComponent(id)}/${encodeURIComponent(action)}`, {
            method: 'POST',
        });
    }

    // Manual settlement: the approver is recorded server-side from the
    // authenticated actor (billing:approval + step-up MFA); the body
    // can only carry a note/reference, never an approver or intent id.
    async markBillingInvoicePaid(id: string, note?: string, reference?: string): Promise<ApiResponse<BillingInvoice>> {
        return this.request<BillingInvoice>(`/api/billing/invoices/${encodeURIComponent(id)}/manual-mark-paid`, {
            method: 'POST',
            body: JSON.stringify({ note, reference }),
        });
    }

    async listBillingApprovals(status?: string): Promise<ApiResponse<BillingApprovalRequest[]>> {
        const query = status ? `?status=${encodeURIComponent(status)}` : '';
        return this.request<BillingApprovalRequest[]>(`/api/billing/approvals${query}`);
    }

    async decideBillingApproval(id: string, action: 'approve' | 'reject', reason?: string): Promise<ApiResponse<BillingApprovalRequest>> {
        return this.request<BillingApprovalRequest>(`/api/billing/approvals/${encodeURIComponent(id)}/${encodeURIComponent(action)}`, {
            method: 'POST',
            body: JSON.stringify({ reason }),
        });
    }

    async runBillingJob(action: 'generate_invoices' | 'process_due' | 'queue_reminders'): Promise<ApiResponse<BillingRunResult>> {
        return this.request<BillingRunResult>('/api/billing/jobs', {
            method: 'POST',
            body: JSON.stringify({ action }),
        });
    }
}

export const api = new ApiService();
export default api;
