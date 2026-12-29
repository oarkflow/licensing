// API Types for Licensing Server

export type UserRole = 'superadmin' | 'admin' | 'billing' | 'support' | 'readonly';

export interface User {
    id: string;
    username: string;
    /** Server-assigned role; absent/unknown = least privilege in the UI.
     * The server remains the enforcement point for every API call. */
    role?: UserRole | string;
    /** v0.3.0 auth status; absent on older servers. */
    mfa_enrollment_required?: boolean;
    mfa_verified?: boolean;
    auth_methods?: string[];
    mfa?: MfaStatus;
}

export interface AuthFeatures {
    mfa_totp: boolean;
    oidc: boolean;
    oidc_provider_name?: string;
    step_up: boolean;
}

export interface MfaChallenge {
    mfa_required: true;
    challenge_token: string;
    expires_in?: number;
}

export interface MfaStatus {
    enabled: boolean;
    pending: boolean;
    required: boolean;
    recovery_codes_unused: number;
    master_key_backed: boolean;
}

export interface MfaEnrollment {
    secret: string;
    otpauth_uri: string;
    message?: string;
}

export interface Session {
    id: string;
    userId: string;
    username: string;
    createdAt: string;
    expiresAt: string;
}

export interface License {
    id: string;
    license_key: string;
    email: string;
    client_id: string;
    product_id?: string;
    plan_id?: string;
    plan_slug: string;
    check_mode?: string;
    check_interval_seconds?: number;
    issued_at: string;
    expires_at: string;
    is_revoked: boolean;
    revoked_at?: string;
    revoke_reason?: string;
    is_activated: boolean;
    last_activated_at?: string;
    current_activations: number;
    max_devices: number;
    device_count: number;
    devices: Record<string, LicenseDevice>;
    authorized_users?: Record<string, LicenseIdentity>;
    entitlements?: LicenseEntitlements;
    is_trial: boolean;
    trial_started_at?: string;
    trial_device_fingerprint?: string;
    // Populated by API for display
    client?: Client;
    product?: Product;
    plan?: Plan;
}

export interface CouponFeaturePatch {
    feature_id?: string;
    feature_slug?: string;
    enabled?: boolean;
    metadata?: Record<string, string>;
    scopes?: CouponScopePatch[];
}

export interface CouponScopePatch {
    scope_id?: string;
    scope_slug?: string;
    permission?: ScopePermissionValue;
    limit?: number;
    metadata?: Record<string, string>;
}

export interface CouponCode {
    id: string;
    code: string;
    name: string;
    description?: string;
    product_id?: string;
    allowed_client_ids?: string[];
    max_redemptions?: number;
    max_redemptions_per_client?: number;
    is_active: boolean;
    starts_at?: string;
    expires_at?: string;
    metadata?: Record<string, string>;
    features?: CouponFeaturePatch[];
    created_at: string;
    updated_at: string;
}

export interface CouponRedemption {
    id: string;
    coupon_id: string;
    coupon_code: string;
    license_id: string;
    client_id: string;
    redeemed_by?: string;
    redeemed_at: string;
    metadata?: Record<string, string>;
}

export interface LicenseDevice {
    fingerprint: string;
    activated_at: string;
    last_seen_at: string;
    status?: 'trusted' | 'revoked' | 'replacement_pending' | 'replaced' | 'suspicious';
    label?: string;
    hardware_fingerprint?: string;
    hardware_confidence?: string;
    last_ip?: string;
    last_user_agent?: string;
    app_version?: string;
    proof_version?: number;
    device_key_id?: string;
    public_key_algorithm?: string;
    key_provider?: string;
    attestation_type?: string;
    attestation_status?: string;
    last_proof_at?: string;
    revoked_at?: string;
    revoked_reason?: string;
    replaced_by_fingerprint?: string;
    replacement_token_id?: string;
}

export interface DeviceReplacementToken {
    id: string;
    license_id: string;
    old_fingerprint: string;
    replacement_fingerprint?: string;
    created_at: string;
    expires_at: string;
    used_at?: string;
    created_by?: string;
    revoked_at?: string;
}

export interface LicenseIdentity {
    email: string;
    client_id?: string;
    provider_client_id?: string;
    granted_at: string;
}

export interface LicenseEntitlements {
    product_id?: string;
    product_slug?: string;
    plan_id?: string;
    plan_slug?: string;
    features?: Record<string, FeatureGrant>;
}

export interface FeatureGrant {
    feature_id?: string;
    feature_slug: string;
    type?: 'boolean' | 'metered' | 'scoped';
    category?: string;
    enabled: boolean;
    metadata?: Record<string, string>;
    flags?: Record<string, boolean>;
    settings?: Record<string, string>;
    limits?: Record<string, number>;
    usage?: Record<string, {
        limit?: number;
        window_seconds?: number;
        current?: number;
        reset_at?: string;
        strategy?: string;
        metadata?: Record<string, string>;
    }>;
    scopes?: Record<string, ScopeGrant>;
}

export interface ScopeGrant {
    scope_id?: string;
    scope_slug: string;
    permission: ScopePermissionValue;
    limit?: number;
    metadata?: Record<string, string>;
    flags?: Record<string, boolean>;
    settings?: Record<string, string>;
    limits?: Record<string, number>;
    usage?: Record<string, {
        limit?: number;
        window_seconds?: number;
        current?: number;
        reset_at?: string;
        strategy?: string;
        metadata?: Record<string, string>;
    }>;
}

export type ScopePermissionValue = 'allow' | 'deny' | 'limit';

export interface ScopePermission {
    permission: ScopePermissionValue;
    limit?: number;
}

export interface Client {
    id: string;
    username?: string;
    email: string;
    status: 'active' | 'banned';
    created_at: string;
    updated_at: string;
    banned_at?: string;
    ban_reason?: string;
}

export interface Product {
    id: string;
    name: string;
    slug: string;
    description?: string;
    logo_url?: string;
    created_at: string;
    updated_at: string;
}

export interface Plan {
    id: string;
    product_id: string;
    name: string;
    slug: string;
    description?: string;
    price: number;
    min_devices: number;
    max_devices: number;
    duration_days: number;
    price_per_device: number;
    currency: string;
    billing_cycle: 'monthly' | 'yearly' | 'weekly' | 'lifetime' | 'one-time';
    is_trial: boolean;
    trial_days: number;
    is_active: boolean;
    created_at: string;
    updated_at: string;
}

export interface Subscription {
    id: string;
    client_id: string;
    product_id: string;
    plan_id: string;
    license_id?: string;
    status: string;
    start_date: string;
    end_date: string;
    billing_cycle: string;
    next_billing_date?: string;
    cancelled_at?: string;
    cancel_reason?: string;
    auto_renew: boolean;
    collection_method: string;
    gateway_id?: string;
    payment_method_id?: string;
    gateway_customer_id?: string;
    gateway_subscription_id?: string;
    quantity: number;
    grace_period_days: number;
    failure_count: number;
    last_reminder_at?: string;
    next_reminder_at?: string;
    approval_status?: string;
    created_at: string;
    updated_at: string;
}

export interface CreateSubscriptionRequest {
    email: string;
    product_id: string;
    plan_id: string;
    start_date?: string;
    duration_days?: number;
    max_devices?: number;
    quantity?: number;
    gateway_id?: string;
    payment_method_id?: string;
    collection_method?: string;
    auto_renew?: boolean;
    grace_period_days?: number;
    send_email?: boolean;
    is_trial?: boolean;
    metadata?: Record<string, string>;
}

export interface CreateSubscriptionResponse {
    success: boolean;
    message: string;
    subscription: Subscription;
    license?: Pick<License, 'id' | 'license_key' | 'plan_slug' | 'expires_at' | 'max_devices'>;
    client?: Pick<Client, 'id' | 'email'>;
    product?: Pick<Product, 'id' | 'name' | 'slug'>;
    plan?: Pick<Plan, 'id' | 'name' | 'slug' | 'billing_cycle'>;
    emails?: Record<string, { queued?: boolean; sent?: boolean; message_id?: string; error?: string }>;
    email_sent?: boolean;
}

export interface SubscriptionNotificationResponse {
    id: string;
    to: string;
    subject: string;
    status: string;
    metadata?: Record<string, string>;
    created_at: string;
}

export interface PaymentGatewayConfig {
    id: string;
    name: string;
    provider: string;
    environment: string;
    enabled: boolean;
    is_default: boolean;
    supports_recurring: boolean;
    requires_approval: boolean;
    // Non-secret config only (api_base_url, api_version, mock_capture,
    // publishable_key, URLs). Secrets are write-only: the API never
    // returns api_key/webhook_secret, only has_webhook_secret.
    config?: Record<string, string>;
    has_webhook_secret?: boolean;
    metadata?: Record<string, string>;
    created_at: string;
    updated_at: string;
}

export interface BillingInvoice {
    id: string;
    subscription_id: string;
    client_id: string;
    product_id: string;
    plan_id: string;
    status: string;
    currency: string;
    subtotal_amount: number;
    discount_amount: number;
    tax_amount: number;
    total_amount: number;
    period_start: string;
    period_end: string;
    due_at: string;
    paid_at?: string;
    voided_at?: string;
    gateway_id?: string;
    gateway_invoice_id?: string;
    hosted_invoice_url?: string;
    attempt_count: number;
    next_payment_attempt_at?: string;
    metadata?: Record<string, string>;
    created_at: string;
    updated_at: string;
}

export interface PaymentMethod {
    id: string;
    client_id: string;
    gateway_id: string;
    type: string;
    status: string;
    display_name?: string;
    gateway_customer_id?: string;
    gateway_payment_method_id?: string;
    is_default: boolean;
    requires_approval: boolean;
    approved_at?: string;
    expires_at?: string;
    metadata?: Record<string, string>;
    created_at: string;
    updated_at: string;
}

export interface PaymentAttempt {
    id: string;
    invoice_id: string;
    subscription_id: string;
    gateway_id: string;
    payment_method_id?: string;
    status: string;
    amount: number;
    currency: string;
    gateway_payment_intent_id?: string;
    error_code?: string;
    error_message?: string;
    attempted_at: string;
    next_retry_at?: string;
    metadata?: Record<string, string>;
    created_at: string;
    updated_at: string;
}

export interface BillingApprovalRequest {
    id: string;
    subject_type: string;
    subject_id: string;
    client_id?: string;
    status: string;
    reason?: string;
    requested_by?: string;
    decided_by?: string;
    requested_at: string;
    decided_at?: string;
    expires_at?: string;
    metadata?: Record<string, string>;
    created_at: string;
    updated_at: string;
}

export interface BillingRunResult {
    invoices_created: number;
    invoices_paid: number;
    invoices_pending: number;
    invoices_failed: number;
    reminders_queued: number;
    subscriptions?: string[];
    errors?: string[];
}

export interface UpgradeLicenseRequest {
    product_id: string;
    plan_id: string;
    max_devices?: number;
    duration_days?: number;
    trial?: boolean;
    metadata?: Record<string, string>;
}

export interface UpgradeLicenseResponse {
    success: boolean;
    old_license: License;
    license: License;
    subscription?: Subscription;
    plan: Plan;
    product: Product;
}

export interface Feature {
    id: string;
    product_id: string;
    name: string;
    slug: string;
    description?: string;
    type?: 'boolean' | 'metered' | 'scoped';
    category?: string;
    metadata?: Record<string, string>;
    created_at: string;
    updated_at: string;
}

export interface PlanFeature {
    id: string;
    plan_id: string;
    feature_id: string;
    enabled: boolean;
    limit?: number;
    scope_overrides?: Record<string, ScopePermission>;
    created_at: string;
    updated_at: string;
    feature?: Feature;
    scopes?: FeatureScope[];
}

export interface FeatureScope {
    id: string;
    feature_id: string;
    name: string;
    slug: string;
    permission: string;
    limit?: number;
    metadata?: Record<string, string>;
    created_at: string;
    updated_at: string;
}

export interface AdminUser {
    id: string;
    username: string;
    created_at: string;
    updated_at: string;
}

export interface APIKey {
    id: string;
    user_id: string;
    client_id?: string;
    prefix: string;
    scopes?: string[];
    allowed_ips?: string[];
    allowed_origins?: string[];
    expires_at?: string;
    created_at: string;
    last_used_at?: string;
}

export interface Activation {
    id: string;
    license_id: string;
    client_id: string;
    device_fingerprint: string;
    ip_address: string;
    user_agent: string;
    success: boolean;
    message: string;
    timestamp: string;
}

// Dashboard data
export interface DashboardStats {
    total_licenses: number;
    active_licenses: number;
    revoked_licenses: number;
    expired_licenses: number;
    total_clients: number;
    active_clients: number;
    banned_clients: number;
    total_products: number;
    total_admins: number;
    recent_licenses: License[];
}

// API Response types
export interface ApiResponse<T> {
    success: boolean;
    data?: T;
    error?: string;
    message?: string;
    status?: number;
    code?: string;
}

export interface LoginRequest {
    email?: string;
    username?: string;
    password: string;
}

export interface SetupRequest {
    username: string;
    password: string;
    confirm_password?: string;
    setup_token: string;
}

export interface LoginResponse {
    success: boolean;
    user?: User;
    error?: string;
}

export interface CreateLicenseRequest {
    client_id: string;
    product_id?: string;
    plan_id?: string;
    plan_slug: string;
    duration_days?: number;
    max_devices?: number;
    check_mode?: string;
    check_interval_seconds?: number;
    is_trial?: boolean;
    feature_scopes?: FeatureScopeSelection[];
}

export interface FeatureScopeSelection {
    feature_id?: string;
    feature_slug: string;
    enabled: boolean;
    scopes?: ScopeSelection[];
}

export interface ScopeSelection {
    scope_id?: string;
    scope_slug: string;
    permission: ScopePermissionValue;
    limit?: number;
    metadata?: Record<string, string>;
}

export interface CreateClientRequest {
    email: string;
    username?: string;
    password?: string;
}

export interface CreateProductRequest {
    name: string;
    slug: string;
    description?: string;
    logo_url?: string;
}

export interface CreatePlanRequest {
    product_id: string;
    name: string;
    slug?: string;
    description?: string;
    price?: number;
    min_devices?: number;
    price_per_device?: number;
    currency?: string;
    billing_cycle?: string;
    is_trial?: boolean;
    trial_days?: number;
    is_active?: boolean;
}

export interface CreateFeatureRequest {
    product_id: string;
    name: string;
    slug: string;
    description?: string;
    type?: 'boolean' | 'metered' | 'scoped';
    category?: string;
    metadata?: Record<string, string>;
}

export interface CreateScopeRequest {
    feature_id: string;
    name: string;
    slug: string;
    permission?: string;
    limit?: number;
    metadata?: Record<string, string>;
}

export interface SaveCouponRequest {
    code: string;
    name: string;
    description?: string;
    product_id?: string;
    allowed_client_ids?: string[];
    max_redemptions?: number;
    max_redemptions_per_client?: number;
    is_active?: boolean;
    starts_at?: string;
    expires_at?: string;
    metadata?: Record<string, string>;
    features?: CouponFeaturePatch[];
}

export interface CreateAdminUserRequest {
    username: string;
    password: string;
}

export interface ProductStats {
    plans: number;
    features: number;
}

// Messaging
export type EmailProviderType = 'smtp' | 'sendgrid' | 'ses' | 'custom';

export type EmailMessageStatus = 'queued' | 'sending' | 'retrying' | 'sent' | 'failed' | 'bounced';

export interface EmailProvider {
    id: string;
    name: string;
    slug: string;
    type: EmailProviderType;
    priority: number;
    max_retries: number;
    retry_base_ms: number;
    retry_max_ms: number;
    retry_jitter_pct: number;
    is_default: boolean;
    enabled: boolean;
    success_count: number;
    failure_count: number;
    config: Record<string, unknown>;
    metadata?: Record<string, string>;
    created_at: string;
    updated_at: string;
}

export interface SaveEmailProviderRequest {
    name: string;
    slug: string;
    type: EmailProviderType;
    priority?: number;
    max_retries?: number;
    retry_base_ms?: number;
    retry_max_ms?: number;
    retry_jitter_pct?: number;
    is_default?: boolean;
    enabled?: boolean;
    config: Record<string, unknown>;
    metadata?: Record<string, string>;
}

export interface EmailProviderTestRequest {
    provider: SaveEmailProviderRequest;
    test_email: string;
}

export interface EmailProviderTestResponse {
    success: boolean;
    message?: string;
}

export interface EmailTemplate {
    id: string;
    name: string;
    slug: string;
    category: string;
    subject: string;
    html_body: string;
    text_body: string;
    description?: string;
    metadata?: Record<string, unknown>;
    default_provider_id?: string;
    max_retries_override?: number;
    created_at: string;
    updated_at: string;
}

export interface SaveEmailTemplateRequest {
    name: string;
    slug: string;
    category: string;
    subject: string;
    html_body: string;
    text_body: string;
    description?: string;
    metadata?: Record<string, unknown>;
    default_provider_id?: string;
    max_retries_override?: number;
}

export interface EmailTemplateRoute {
    id: string;
    template_id?: string;
    category?: string;
    provider_id: string;
    priority: number;
    retry_limit_override?: number;
    enabled: boolean;
    created_at: string;
    updated_at: string;
}

export interface EmailMessage {
    id: string;
    template_id: string;
    provider_id?: string;
    to: string;
    cc?: string[];
    bcc?: string[];
    subject: string;
    rendered_html?: string;
    rendered_text?: string;
    variables?: Record<string, unknown>;
    metadata?: Record<string, string>;
    status: EmailMessageStatus;
    retry_count: number;
    max_retries: number;
    failover_count: number;
    last_error?: string;
    next_attempt_at: string;
    last_attempt_at: string;
    created_at: string;
    updated_at: string;
}

export interface EmailComposePreview {
    recipient: string;
    subject: string;
    html?: string;
    text?: string;
}

export interface EmailAttachment {
    filename: string;
    content_type: string;
    data_base64: string;
    size?: number;
}

export interface EmailComposeRequest {
    template_id: string;
    client_ids?: string[];
    additional_emails?: string[];
    variables?: Record<string, unknown>;
    attachments?: EmailAttachment[];
    preview?: boolean;
}

export interface EmailComposeResponse {
    preview?: EmailComposePreview;
    queued_count?: number;
    message_ids?: string[];
    attachments_count?: number;
}

export type LicenseCheckMode = 'none' | 'each-run' | 'monthly' | 'yearly' | 'custom';

// Offline tokens & signing keys
export interface OfflineValidationToken {
    token: string;
    license_key: string;
    client_id: string;
    device_fingerprint: string;
    signing_key_id?: string;
    valid_until: string;
    usage_count: number;
    max_uses: number;
    is_revoked: boolean;
    created_at: string;
    revoked_at?: string;
    revoked_by?: string;
    revoked_reason?: string;
}

export interface SignedBundleResponse {
    payload: Record<string, unknown>;
    signature: string;
}

export interface SigningKeyMeta {
    id: string;
    name?: string;
    public_key: string; // base64
    is_active: boolean;
    created_at: string;
}
