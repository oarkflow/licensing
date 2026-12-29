package licensing

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	email "github.com/oarkflow/licensing/pkg/email"
)

// Complete file-backend snapshot (0.2.0). The previous snapshot silently
// dropped products/plans/features/scopes/plan-features, device trials, and
// offline tokens/logs, and lost json:"-" fields (client password hashes,
// device transport keys, replacement-token hashes). Wrapper types below
// persist those fields explicitly. Signing-key private keys ARE persisted
// (the snapshot file is 0600, same trust level as the SQLite DB which stores
// them in signing_keys.private_key); without them a restart silently loses
// signing capability.
//
// On-disk format v2: {"version":2,"sha256":"<hex of payload>","payload":{...}}
// Legacy v1 files (bare snapshot JSON) still load.

type snapshotClient struct {
	Client
	PasswordHash []byte `json:"password_hash,omitempty"`
}

type snapshotDevice struct {
	LicenseDevice
	TransportKey []byte `json:"transport_key,omitempty"`
}

type snapshotLicense struct {
	License
	Devices map[string]*snapshotDevice `json:"devices"`
}

type snapshotReplacementToken struct {
	DeviceReplacementToken
	TokenHash string `json:"token_hash"`
}

func toSnapshotClient(c *Client) *snapshotClient {
	if c == nil {
		return nil
	}
	clone := cloneClient(c)
	return &snapshotClient{Client: *clone, PasswordHash: append([]byte(nil), clone.PasswordHash...)}
}

func (sc *snapshotClient) toClient() *Client {
	if sc == nil {
		return nil
	}
	c := sc.Client
	c.PasswordHash = append([]byte(nil), sc.PasswordHash...)
	return cloneClient(&c)
}

func toSnapshotLicense(l *License) *snapshotLicense {
	if l == nil {
		return nil
	}
	clone := cloneLicense(l)
	out := &snapshotLicense{License: *clone}
	if clone.Devices != nil {
		out.Devices = make(map[string]*snapshotDevice, len(clone.Devices))
		for fp, dev := range clone.Devices {
			if dev == nil {
				continue
			}
			out.Devices[fp] = &snapshotDevice{LicenseDevice: *dev, TransportKey: append([]byte(nil), dev.TransportKey...)}
		}
	}
	out.License.Devices = nil // avoid duplicate via embedded field
	return out
}

func (sl *snapshotLicense) toLicense() *License {
	if sl == nil {
		return nil
	}
	l := sl.License
	if sl.Devices != nil {
		l.Devices = make(map[string]*LicenseDevice, len(sl.Devices))
		for fp, dev := range sl.Devices {
			if dev == nil {
				continue
			}
			d := dev.LicenseDevice
			d.TransportKey = append([]byte(nil), dev.TransportKey...)
			l.Devices[fp] = &d
		}
	}
	return cloneLicense(&l)
}

func toSnapshotReplacementToken(t *DeviceReplacementToken) *snapshotReplacementToken {
	if t == nil {
		return nil
	}
	clone := cloneDeviceReplacementToken(t)
	return &snapshotReplacementToken{DeviceReplacementToken: *clone, TokenHash: clone.TokenHash}
}

func (st *snapshotReplacementToken) toToken() *DeviceReplacementToken {
	if st == nil {
		return nil
	}
	t := st.DeviceReplacementToken
	t.TokenHash = st.TokenHash
	return cloneDeviceReplacementToken(&t)
}

func (s *InMemoryStorage) snapshot() *storageSnapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	snap := &storageSnapshot{
		Clients:                 make(map[string]*snapshotClient, len(s.clients)),
		Licenses:                make(map[string]*snapshotLicense, len(s.licenses)),
		Activations:             make(map[string][]*ActivationRecord, len(s.activations)),
		AdminUsers:              make(map[string]*AdminUser, len(s.adminUsers)),
		APIKeys:                 make(map[string]*APIKeyRecord, len(s.apiKeys)),
		Products:                make(map[string]*Product, len(s.products)),
		Plans:                   make(map[string]*Plan, len(s.plans)),
		Features:                make(map[string]*Feature, len(s.features)),
		FeatureScopes:           make(map[string]*FeatureScope, len(s.featureScopes)),
		PlanFeatures:            make(map[string]*PlanFeature, len(s.planFeatures)),
		DeviceTrials:            make(map[string]*DeviceTrial, len(s.deviceTrials)),
		OfflineTokens:           make(map[string]*OfflineValidationToken, len(s.offlineValidationTokens)),
		OfflineLogs:             make(map[string][]*OfflineValidationLog, len(s.offlineValidationLogs)),
		Subscriptions:           make(map[string]*Subscription, len(s.subscriptions)),
		EmailProviders:          make(map[string]*email.EmailProvider, len(s.emailProviders)),
		EmailTemplates:          make(map[string]*email.EmailTemplate, len(s.emailTemplates)),
		EmailRoutes:             make(map[string]*email.EmailTemplateRoute, len(s.emailRoutes)),
		EmailMessages:           make(map[string]*email.EmailMessage, len(s.emailMessages)),
		EmailEvents:             make(map[string][]*email.EmailEvent, len(s.emailEvents)),
		DeviceReplacementTokens: make(map[string]*snapshotReplacementToken, len(s.deviceReplacementTokens)),
		PaymentGateways:         make(map[string]*PaymentGatewayConfig, len(s.paymentGateways)),
		PaymentMethods:          make(map[string]*PaymentMethod, len(s.paymentMethods)),
		BillingInvoices:         make(map[string]*BillingInvoice, len(s.billingInvoices)),
		PaymentAttempts:         make(map[string]*PaymentAttempt, len(s.paymentAttempts)),
		BillingApprovals:        make(map[string]*BillingApprovalRequest, len(s.billingApprovals)),
		BillingWebhooks:         make(map[string]*BillingWebhookEvent, len(s.billingWebhooks)),
		Coupons:                 make(map[string]*CouponCode, len(s.coupons)),
		CouponRedemptions:       make(map[string]*CouponRedemption, len(s.couponRedemptions)),
		SigningKeys:             make(map[string]*SigningKey, len(s.signingKeys)),
		ActiveSigningKeyID:      s.activeSigningKeyID,
		EmailVerificationTokens: make(map[string]*EmailVerificationToken, len(s.emailVerificationTokens)),
		IdempotencyRecords:      make(map[string]*IdempotencyRecord, len(s.idempotencyRecords)),
		ManifestSerial:          s.manifestSerial,
		SharedSessions:          make(map[string]*SharedSession, len(s.sharedSessions)),
		DeviceChallenges:        make(map[string]*DeviceChallengeRecord, len(s.deviceChallenges)),
		LoginGuardEntries:       make(map[string]*LoginGuardEntry, len(s.loginGuardEntries)),
		RateBuckets:             make(map[string]*RateBucket, len(s.rateBuckets)),
	}
	for id, v := range s.clients {
		snap.Clients[id] = toSnapshotClient(v)
	}
	for id, v := range s.licenses {
		snap.Licenses[id] = toSnapshotLicense(v)
	}
	for id, records := range s.activations {
		clones := make([]*ActivationRecord, 0, len(records))
		for _, r := range records {
			clones = append(clones, cloneActivationRecord(r))
		}
		snap.Activations[id] = clones
	}
	for id, v := range s.adminUsers {
		snap.AdminUsers[id] = cloneAdminUser(v)
	}
	for id, v := range s.apiKeys {
		snap.APIKeys[id] = cloneAPIKeyRecord(v)
	}
	for id, v := range s.products {
		snap.Products[id] = cloneProduct(v)
	}
	for id, v := range s.plans {
		snap.Plans[id] = clonePlan(v)
	}
	for id, v := range s.features {
		snap.Features[id] = cloneFeature(v)
	}
	for id, v := range s.featureScopes {
		snap.FeatureScopes[id] = cloneFeatureScope(v)
	}
	for id, v := range s.planFeatures {
		snap.PlanFeatures[id] = clonePlanFeature(v)
	}
	for id, v := range s.deviceTrials {
		snap.DeviceTrials[id] = cloneDeviceTrial(v)
	}
	for id, v := range s.offlineValidationTokens {
		snap.OfflineTokens[id] = cloneOfflineValidationToken(v)
	}
	for id, logs := range s.offlineValidationLogs {
		clones := make([]*OfflineValidationLog, 0, len(logs))
		for _, l := range logs {
			clones = append(clones, cloneOfflineValidationLog(l))
		}
		snap.OfflineLogs[id] = clones
	}
	for id, v := range s.subscriptions {
		snap.Subscriptions[id] = cloneSubscription(v)
	}
	for id, v := range s.emailProviders {
		snap.EmailProviders[id] = v.Clone()
	}
	for id, v := range s.emailTemplates {
		snap.EmailTemplates[id] = v.Clone()
	}
	for id, v := range s.emailRoutes {
		snap.EmailRoutes[id] = v.Clone()
	}
	for id, v := range s.emailMessages {
		snap.EmailMessages[id] = v.Clone()
	}
	for id, events := range s.emailEvents {
		clones := make([]*email.EmailEvent, 0, len(events))
		for _, e := range events {
			clones = append(clones, e.Clone())
		}
		snap.EmailEvents[id] = clones
	}
	for id, v := range s.deviceReplacementTokens {
		snap.DeviceReplacementTokens[id] = toSnapshotReplacementToken(v)
	}
	for id, v := range s.paymentGateways {
		snap.PaymentGateways[id] = clonePaymentGatewayConfig(v)
	}
	for id, v := range s.paymentMethods {
		snap.PaymentMethods[id] = clonePaymentMethod(v)
	}
	for id, v := range s.billingInvoices {
		snap.BillingInvoices[id] = cloneBillingInvoice(v)
	}
	for id, v := range s.paymentAttempts {
		snap.PaymentAttempts[id] = clonePaymentAttempt(v)
	}
	for id, v := range s.billingApprovals {
		snap.BillingApprovals[id] = cloneBillingApprovalRequest(v)
	}
	for id, v := range s.billingWebhooks {
		snap.BillingWebhooks[id] = cloneBillingWebhookEvent(v)
	}
	for id, v := range s.coupons {
		snap.Coupons[id] = cloneCouponCode(v)
	}
	for id, v := range s.couponRedemptions {
		snap.CouponRedemptions[id] = cloneCouponRedemption(v)
	}
	for id, v := range s.signingKeys {
		clone := *v
		clone.PublicKey = append([]byte(nil), v.PublicKey...)
		clone.PrivateKey = append([]byte(nil), v.PrivateKey...)
		snap.SigningKeys[id] = &clone
	}
	for id, v := range s.emailVerificationTokens {
		snap.EmailVerificationTokens[id] = cloneEmailVerificationToken(v)
	}
	for id, v := range s.idempotencyRecords {
		snap.IdempotencyRecords[id] = cloneIdempotencyRecord(v)
	}
	for id, v := range s.sharedSessions {
		snap.SharedSessions[id] = cloneSharedSession(v)
	}
	for id, v := range s.deviceChallenges {
		snap.DeviceChallenges[id] = cloneDeviceChallenge(v)
	}
	for id, v := range s.loginGuardEntries {
		clone := *v
		snap.LoginGuardEntries[id] = &clone
	}
	for id, v := range s.rateBuckets {
		clone := *v
		snap.RateBuckets[id] = &clone
	}
	return snap
}

func (s *InMemoryStorage) loadSnapshot(snap *storageSnapshot) {
	if snap == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.clients = make(map[string]*Client, len(snap.Clients))
	s.clientsByEmail = make(map[string]string, len(snap.Clients))
	s.clientsByUsername = make(map[string]string, len(snap.Clients))
	for id, sc := range snap.Clients {
		c := sc.toClient()
		s.clients[id] = c
		s.clientsByEmail[normalizeEmail(c.Email)] = id
		if c.Username != "" {
			s.clientsByUsername[strings.ToLower(strings.TrimSpace(c.Username))] = id
		}
	}
	s.licenses = make(map[string]*License, len(snap.Licenses))
	s.licensesByKey = make(map[string]string, len(snap.Licenses))
	for id, sl := range snap.Licenses {
		l := sl.toLicense()
		s.licenses[id] = l
		if normalizeLicenseKey(l.LicenseKey) != "" {
			s.licensesByKey[normalizeLicenseKey(l.LicenseKey)] = id
		}
	}
	s.activations = make(map[string][]*ActivationRecord, len(snap.Activations))
	for id, records := range snap.Activations {
		clones := make([]*ActivationRecord, 0, len(records))
		for _, r := range records {
			clones = append(clones, cloneActivationRecord(r))
		}
		s.activations[id] = clones
	}
	s.adminUsers = make(map[string]*AdminUser, len(snap.AdminUsers))
	s.adminByName = make(map[string]string, len(snap.AdminUsers))
	for id, v := range snap.AdminUsers {
		clone := cloneAdminUser(v)
		s.adminUsers[id] = clone
		s.adminByName[strings.ToLower(strings.TrimSpace(clone.Username))] = id
	}
	s.apiKeys = make(map[string]*APIKeyRecord, len(snap.APIKeys))
	s.apiKeysByHash = make(map[string]string, len(snap.APIKeys))
	s.apiKeysByUser = make(map[string]map[string]struct{})
	s.apiKeysByClient = make(map[string]map[string]struct{})
	for id, v := range snap.APIKeys {
		clone := cloneAPIKeyRecord(v)
		s.apiKeys[id] = clone
		s.apiKeysByHash[clone.Hash] = id
		if s.apiKeysByUser[clone.UserID] == nil {
			s.apiKeysByUser[clone.UserID] = make(map[string]struct{})
		}
		s.apiKeysByUser[clone.UserID][id] = struct{}{}
		if clone.ClientID != "" {
			if s.apiKeysByClient[clone.ClientID] == nil {
				s.apiKeysByClient[clone.ClientID] = make(map[string]struct{})
			}
			s.apiKeysByClient[clone.ClientID][id] = struct{}{}
		}
	}
	s.products = make(map[string]*Product, len(snap.Products))
	s.productsBySlug = make(map[string]string, len(snap.Products))
	for id, v := range snap.Products {
		clone := cloneProduct(v)
		s.products[id] = clone
		if clone.DeletedAt.IsZero() {
			s.productsBySlug[strings.ToLower(clone.Slug)] = id
		}
	}
	s.plans = make(map[string]*Plan, len(snap.Plans))
	s.plansBySlug = make(map[string]string, len(snap.Plans))
	for id, v := range snap.Plans {
		clone := clonePlan(v)
		s.plans[id] = clone
		s.plansBySlug[planSlugKey(clone.ProductID, clone.Slug)] = id
	}
	s.features = make(map[string]*Feature, len(snap.Features))
	s.featuresBySlug = make(map[string]string, len(snap.Features))
	for id, v := range snap.Features {
		clone := cloneFeature(v)
		s.features[id] = clone
		s.featuresBySlug[featureSlugKey(clone.ProductID, clone.Slug)] = id
	}
	s.featureScopes = make(map[string]*FeatureScope, len(snap.FeatureScopes))
	for id, v := range snap.FeatureScopes {
		s.featureScopes[id] = cloneFeatureScope(v)
	}
	s.planFeatures = make(map[string]*PlanFeature, len(snap.PlanFeatures))
	for id, v := range snap.PlanFeatures {
		clone := clonePlanFeature(v)
		s.planFeatures[id] = clone
	}
	s.deviceTrials = make(map[string]*DeviceTrial, len(snap.DeviceTrials))
	for id, v := range snap.DeviceTrials {
		s.deviceTrials[id] = cloneDeviceTrial(v)
	}
	s.offlineValidationTokens = make(map[string]*OfflineValidationToken, len(snap.OfflineTokens))
	for id, v := range snap.OfflineTokens {
		s.offlineValidationTokens[id] = cloneOfflineValidationToken(v)
	}
	s.offlineValidationLogs = make(map[string][]*OfflineValidationLog, len(snap.OfflineLogs))
	for id, logs := range snap.OfflineLogs {
		clones := make([]*OfflineValidationLog, 0, len(logs))
		for _, l := range logs {
			clones = append(clones, cloneOfflineValidationLog(l))
		}
		s.offlineValidationLogs[id] = clones
	}
	s.subscriptions = make(map[string]*Subscription, len(snap.Subscriptions))
	s.subsByClient = make(map[string]map[string]struct{})
	for id, v := range snap.Subscriptions {
		clone := cloneSubscription(v)
		s.subscriptions[id] = clone
		if s.subsByClient[clone.ClientID] == nil {
			s.subsByClient[clone.ClientID] = make(map[string]struct{})
		}
		s.subsByClient[clone.ClientID][id] = struct{}{}
	}
	s.emailProviders = make(map[string]*email.EmailProvider, len(snap.EmailProviders))
	s.emailProvidersBySlug = make(map[string]string, len(snap.EmailProviders))
	for id, v := range snap.EmailProviders {
		clone := v.Clone()
		s.emailProviders[id] = clone
		s.emailProvidersBySlug[strings.ToLower(strings.TrimSpace(clone.Slug))] = id
	}
	s.emailTemplates = make(map[string]*email.EmailTemplate, len(snap.EmailTemplates))
	s.emailTemplatesBySlug = make(map[string]string, len(snap.EmailTemplates))
	for id, v := range snap.EmailTemplates {
		clone := v.Clone()
		s.emailTemplates[id] = clone
		s.emailTemplatesBySlug[strings.ToLower(strings.TrimSpace(clone.Slug))] = id
	}
	s.emailRoutes = make(map[string]*email.EmailTemplateRoute, len(snap.EmailRoutes))
	for id, v := range snap.EmailRoutes {
		s.emailRoutes[id] = v.Clone()
	}
	s.emailMessages = make(map[string]*email.EmailMessage, len(snap.EmailMessages))
	for id, v := range snap.EmailMessages {
		s.emailMessages[id] = v.Clone()
	}
	s.emailEvents = make(map[string][]*email.EmailEvent, len(snap.EmailEvents))
	for id, events := range snap.EmailEvents {
		clones := make([]*email.EmailEvent, 0, len(events))
		for _, e := range events {
			clones = append(clones, e.Clone())
		}
		s.emailEvents[id] = clones
	}
	s.deviceReplacementTokens = make(map[string]*DeviceReplacementToken, len(snap.DeviceReplacementTokens))
	s.deviceReplacementTokensByHash = make(map[string]string, len(snap.DeviceReplacementTokens))
	for id, st := range snap.DeviceReplacementTokens {
		clone := st.toToken()
		s.deviceReplacementTokens[id] = clone
		if clone.TokenHash != "" {
			s.deviceReplacementTokensByHash[clone.TokenHash] = id
		}
	}
	s.paymentGateways = make(map[string]*PaymentGatewayConfig, len(snap.PaymentGateways))
	for id, v := range snap.PaymentGateways {
		s.paymentGateways[id] = clonePaymentGatewayConfig(v)
	}
	s.paymentMethods = make(map[string]*PaymentMethod, len(snap.PaymentMethods))
	s.paymentMethodsByClient = make(map[string][]string)
	for id, v := range snap.PaymentMethods {
		clone := clonePaymentMethod(v)
		s.paymentMethods[id] = clone
		s.paymentMethodsByClient[clone.ClientID] = append(s.paymentMethodsByClient[clone.ClientID], id)
	}
	s.billingInvoices = make(map[string]*BillingInvoice, len(snap.BillingInvoices))
	s.billingInvoicesBySubscription = make(map[string][]string)
	s.billingInvoicesByClient = make(map[string][]string)
	for id, v := range snap.BillingInvoices {
		clone := cloneBillingInvoice(v)
		s.billingInvoices[id] = clone
		s.billingInvoicesBySubscription[clone.SubscriptionID] = append(s.billingInvoicesBySubscription[clone.SubscriptionID], id)
		s.billingInvoicesByClient[clone.ClientID] = append(s.billingInvoicesByClient[clone.ClientID], id)
	}
	s.paymentAttempts = make(map[string]*PaymentAttempt, len(snap.PaymentAttempts))
	s.paymentAttemptsByInvoice = make(map[string][]string)
	for id, v := range snap.PaymentAttempts {
		clone := clonePaymentAttempt(v)
		s.paymentAttempts[id] = clone
		s.paymentAttemptsByInvoice[clone.InvoiceID] = append(s.paymentAttemptsByInvoice[clone.InvoiceID], id)
	}
	s.billingApprovals = make(map[string]*BillingApprovalRequest, len(snap.BillingApprovals))
	for id, v := range snap.BillingApprovals {
		s.billingApprovals[id] = cloneBillingApprovalRequest(v)
	}
	s.billingWebhooks = make(map[string]*BillingWebhookEvent, len(snap.BillingWebhooks))
	s.billingWebhooksByProvider = make(map[string]string, len(snap.BillingWebhooks))
	for id, v := range snap.BillingWebhooks {
		clone := cloneBillingWebhookEvent(v)
		s.billingWebhooks[id] = clone
		s.billingWebhooksByProvider[billingWebhookProviderKey(clone.GatewayID, clone.EventID)] = id
	}
	s.coupons = make(map[string]*CouponCode, len(snap.Coupons))
	s.couponsByCode = make(map[string]string, len(snap.Coupons))
	for id, v := range snap.Coupons {
		clone := cloneCouponCode(v)
		s.coupons[id] = clone
		s.couponsByCode[normalizeCouponCode(clone.Code)] = id
	}
	s.couponRedemptions = make(map[string]*CouponRedemption, len(snap.CouponRedemptions))
	s.couponRedemptionsByCoupon = make(map[string][]string)
	s.couponRedemptionsByLicense = make(map[string][]string)
	s.couponRedemptionsByClient = make(map[string][]string)
	for id, v := range snap.CouponRedemptions {
		clone := cloneCouponRedemption(v)
		s.couponRedemptions[id] = clone
		s.couponRedemptionsByCoupon[clone.CouponID] = append(s.couponRedemptionsByCoupon[clone.CouponID], id)
		s.couponRedemptionsByLicense[clone.LicenseID] = append(s.couponRedemptionsByLicense[clone.LicenseID], id)
		s.couponRedemptionsByClient[clone.ClientID] = append(s.couponRedemptionsByClient[clone.ClientID], id)
	}
	s.signingKeys = make(map[string]*SigningKey, len(snap.SigningKeys))
	for id, v := range snap.SigningKeys {
		clone := *v
		clone.PublicKey = append([]byte(nil), v.PublicKey...)
		clone.PrivateKey = append([]byte(nil), v.PrivateKey...)
		s.signingKeys[id] = &clone
	}
	s.activeSigningKeyID = snap.ActiveSigningKeyID
	s.emailVerificationTokens = make(map[string]*EmailVerificationToken, len(snap.EmailVerificationTokens))
	for id, v := range snap.EmailVerificationTokens {
		s.emailVerificationTokens[id] = cloneEmailVerificationToken(v)
	}
	s.idempotencyRecords = make(map[string]*IdempotencyRecord, len(snap.IdempotencyRecords))
	for id, v := range snap.IdempotencyRecords {
		s.idempotencyRecords[id] = cloneIdempotencyRecord(v)
	}
	s.manifestSerial = snap.ManifestSerial
	s.sharedSessions = make(map[string]*SharedSession, len(snap.SharedSessions))
	for id, v := range snap.SharedSessions {
		s.sharedSessions[id] = cloneSharedSession(v)
	}
	s.deviceChallenges = make(map[string]*DeviceChallengeRecord, len(snap.DeviceChallenges))
	for id, v := range snap.DeviceChallenges {
		s.deviceChallenges[id] = cloneDeviceChallenge(v)
	}
	s.loginGuardEntries = make(map[string]*LoginGuardEntry, len(snap.LoginGuardEntries))
	for id, v := range snap.LoginGuardEntries {
		clone := *v
		s.loginGuardEntries[id] = &clone
	}
	s.rateBuckets = make(map[string]*RateBucket, len(snap.RateBuckets))
	for id, v := range snap.RateBuckets {
		clone := *v
		s.rateBuckets[id] = &clone
	}
	// Legacy snapshots have no admin role: the earliest-created account
	// is the bootstrap superadmin, every other account is admin (the
	// same resolution pkg/auth used before roles were persisted).
	backfillAdminRoles(s.adminUsers)
	if s.schedulerLeases == nil {
		s.schedulerLeases = make(map[string]schedulerLease)
	}
	if s.invoiceClaims == nil {
		s.invoiceClaims = make(map[string]invoiceClaim)
	}
}

// ---- durable atomic file write ----

type snapshotEnvelope struct {
	Version int             `json:"version"`
	SHA256  string          `json:"sha256"`
	Payload json.RawMessage `json:"payload"`
}

func marshalSnapshot(snap *storageSnapshot) ([]byte, error) {
	payload, err := json.Marshal(snap)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(payload)
	return json.Marshal(snapshotEnvelope{Version: 2, SHA256: hex.EncodeToString(sum[:]), Payload: payload})
}

func unmarshalSnapshot(data []byte) (*storageSnapshot, error) {
	var env snapshotEnvelope
	if err := json.Unmarshal(data, &env); err == nil && env.Version == 2 && len(env.Payload) > 0 {
		sum := sha256.Sum256(env.Payload)
		if hex.EncodeToString(sum[:]) != env.SHA256 {
			return nil, fmt.Errorf("snapshot checksum mismatch: file is corrupt")
		}
		var snap storageSnapshot
		if err := json.Unmarshal(env.Payload, &snap); err != nil {
			return nil, err
		}
		return &snap, nil
	}
	// Legacy v1: bare snapshot.
	var snap storageSnapshot
	if err := json.Unmarshal(data, &snap); err != nil {
		return nil, err
	}
	return &snap, nil
}

// writeFileAtomic writes data via a unique temp file + fsync + rename +
// directory fsync, keeping the previous contents at path+".bak".
func writeFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-"+filepath.Base(path)+"-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if _, err := os.Stat(path); err == nil {
		// Preserve previous good snapshot for corrupt-main recovery.
		if prev, err := os.ReadFile(path); err == nil {
			_ = os.WriteFile(path+".bak", prev, 0o600)
		}
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	return syncDir(dir)
}

func syncDir(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

// backfillAdminRoles assigns persisted roles to accounts that have
// none (legacy rows/snapshots). If no superadmin exists, the
// earliest-created account becomes superadmin; other role-less
// accounts become admin. Explicit roles are never changed.
func backfillAdminRoles(users map[string]*AdminUser) {
	hasSuperadmin := false
	var earliest *AdminUser // earliest role-less account
	for _, user := range users {
		if user == nil {
			continue
		}
		user.Role = normalizeAdminRole(user.Role)
		if user.Role == AdminRoleSuperadmin {
			hasSuperadmin = true
		}
		if user.Role == "" && (earliest == nil || user.CreatedAt.Before(earliest.CreatedAt) ||
			(user.CreatedAt.Equal(earliest.CreatedAt) && user.ID < earliest.ID)) {
			earliest = user
		}
	}
	for _, user := range users {
		if user != nil && user.Role == "" {
			user.Role = AdminRoleAdmin
		}
	}
	if !hasSuperadmin && earliest != nil {
		earliest.Role = AdminRoleSuperadmin
	}
}
