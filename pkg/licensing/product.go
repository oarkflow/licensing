package licensing

import (
	"time"
)

// ==================== Product Management ====================

// Product represents a software product that can be licensed.
type Product struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Slug        string    `json:"slug"`
	Description string    `json:"description,omitempty"`
	LogoURL     string    `json:"logo_url,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
	Version     int64     `json:"version,omitempty"`
	// DeletedAt is set by soft-delete; products with subscriptions, invoices
	// or licenses cannot be deleted at all (financial history is retained).
	DeletedAt time.Time `json:"deleted_at,omitempty"`
}

// Subscription represents a customer's subscription to a product plan.
type Subscription struct {
	ID                    string    `json:"id"`
	ClientID              string    `json:"client_id"`
	ProductID             string    `json:"product_id"`
	PlanID                string    `json:"plan_id"`
	LicenseID             string    `json:"license_id,omitempty"` // Links to generated license
	Status                string    `json:"status"`               // active, cancelled, expired, pending, past_due, paused
	StartDate             time.Time `json:"start_date"`
	EndDate               time.Time `json:"end_date"`
	BillingCycle          string    `json:"billing_cycle"` // monthly, yearly, lifetime
	NextBillingDate       time.Time `json:"next_billing_date,omitempty"`
	CancelledAt           time.Time `json:"cancelled_at,omitempty"`
	CancelReason          string    `json:"cancel_reason,omitempty"`
	AutoRenew             bool      `json:"auto_renew"`
	CollectionMethod      string    `json:"collection_method"` // automatic, send_invoice, manual
	GatewayID             string    `json:"gateway_id,omitempty"`
	PaymentMethodID       string    `json:"payment_method_id,omitempty"`
	GatewayCustomerID     string    `json:"gateway_customer_id,omitempty"`
	GatewaySubscriptionID string    `json:"gateway_subscription_id,omitempty"`
	Quantity              int       `json:"quantity"`
	GracePeriodDays       int       `json:"grace_period_days"`
	FailureCount          int       `json:"failure_count"`
	LastReminderAt        time.Time `json:"last_reminder_at,omitempty"`
	NextReminderAt        time.Time `json:"next_reminder_at,omitempty"`
	ApprovalStatus        string    `json:"approval_status,omitempty"`
	CreatedAt             time.Time `json:"created_at"`
	UpdatedAt             time.Time `json:"updated_at"`
	Version               int64     `json:"version,omitempty"`
}

// Subscription status constants
const (
	SubscriptionStatusActive    = "active"
	SubscriptionStatusCancelled = "cancelled"
	SubscriptionStatusExpired   = "expired"
	SubscriptionStatusPending   = "pending"
	SubscriptionStatusPastDue   = "past_due"
	SubscriptionStatusPaused    = "paused"
)

const (
	CollectionMethodAutomatic   = "automatic"
	CollectionMethodSendInvoice = "send_invoice"
	CollectionMethodManual      = "manual"
)

// Plan represents a pricing/feature tier for a product.
type Plan struct {
	ID             string            `json:"id"`
	ProductID      string            `json:"product_id"`
	Name           string            `json:"name"`
	Slug           string            `json:"slug"`
	Description    string            `json:"description,omitempty"`
	Price          int64             `json:"price"`            // Price per device in cents (for per-device pricing)
	MinDevices     int               `json:"min_devices"`      // Minimum number of devices required
	MaxDevices     int               `json:"max_devices"`      // Seat limit per license (0 = default 1 seat, NOT unlimited; see EffectiveMaxDevices)
	DurationDays   int               `json:"duration_days"`    // License duration in days (0 = unlimited/lifetime)
	PricePerDevice int64             `json:"price_per_device"` // Price per device per billing cycle in cents
	Currency       string            `json:"currency"`         // ISO 4217 currency code (e.g., USD)
	BillingCycle   string            `json:"billing_cycle"`    // monthly, yearly, lifetime, one-time
	TrialDays      int               `json:"trial_days,omitempty"`
	IsTrial        bool              `json:"is_trial"` // If true, this is the trial plan for the product (only one per product)
	IsActive       bool              `json:"is_active"`
	DisplayOrder   int               `json:"display_order,omitempty"`
	Metadata       map[string]string `json:"metadata,omitempty"`
	CreatedAt      time.Time         `json:"created_at"`
	UpdatedAt      time.Time         `json:"updated_at"`
}

// EffectiveMaxDevices returns the plan's seat limit under 0.2.0
// semantics: MaxDevices <= 0 means the default of 1 seat, never
// unlimited. Licenses issued from the plan carry this normalized value.
func (p *Plan) EffectiveMaxDevices() int {
	if p == nil {
		return 1
	}
	return effectiveMaxDevices(p.MaxDevices)
}

// TrialDuration returns the trial duration as time.Duration.
func (p *Plan) TrialDuration() time.Duration {
	if p.TrialDays <= 0 {
		return 0
	}
	return time.Duration(p.TrialDays) * 24 * time.Hour
}

// Feature represents a capability or functionality that can be gated by plans.
type Feature struct {
	ID          string            `json:"id"`
	ProductID   string            `json:"product_id"`
	Name        string            `json:"name"`
	Slug        string            `json:"slug"`
	Description string            `json:"description,omitempty"`
	Type        FeatureType       `json:"type,omitempty"`
	Category    string            `json:"category,omitempty"` // e.g., "gui", "cli", "api"
	Metadata    map[string]string `json:"metadata,omitempty"`
	CreatedAt   time.Time         `json:"created_at"`
	UpdatedAt   time.Time         `json:"updated_at"`
}

// FeatureType defines the behavior of a feature grant.
type FeatureType string

const (
	FeatureTypeBoolean FeatureType = "boolean"
	FeatureTypeMetered FeatureType = "metered"
	FeatureTypeScoped  FeatureType = "scoped"
)

// FeatureScope defines specific operations/permissions within a feature.
type FeatureScope struct {
	ID         string            `json:"id"`
	FeatureID  string            `json:"feature_id"`
	Name       string            `json:"name"` // e.g., "list", "create", "delete"
	Slug       string            `json:"slug"`
	Permission ScopePermission   `json:"permission"`         // allow, deny, limit
	Limit      int               `json:"limit,omitempty"`    // Used when permission is "limit"
	Metadata   map[string]string `json:"metadata,omitempty"` // Additional config like flags
	CreatedAt  time.Time         `json:"created_at"`
	UpdatedAt  time.Time         `json:"updated_at"`
}

// ScopePermission defines the access level for a scope.
type ScopePermission string

const (
	ScopePermissionAllow ScopePermission = "allow"
	ScopePermissionDeny  ScopePermission = "deny"
	ScopePermissionLimit ScopePermission = "limit"
)

// PlanFeature represents the many-to-many relationship between plans and features,
// with optional scope overrides.
type PlanFeature struct {
	ID        string `json:"id"`
	PlanID    string `json:"plan_id"`
	FeatureID string `json:"feature_id"`
	Enabled   bool   `json:"enabled"`
	// ScopeOverrides allows plan-specific permission overrides for feature scopes
	ScopeOverrides map[string]ScopeOverride `json:"scope_overrides,omitempty"`
	CreatedAt      time.Time                `json:"created_at"`
	UpdatedAt      time.Time                `json:"updated_at"`
}

// ScopeOverride allows a plan to override the default scope permission.
type ScopeOverride struct {
	Permission ScopePermission   `json:"permission"`
	Limit      int               `json:"limit,omitempty"`
	Metadata   map[string]string `json:"metadata,omitempty"`
}

// ==================== License Feature Entitlements ====================

// LicenseEntitlements represents the complete set of features and scopes
// granted to a license holder.
type LicenseEntitlements struct {
	ProductID   string                  `json:"product_id"`
	ProductSlug string                  `json:"product_slug"`
	PlanID      string                  `json:"plan_id"`
	PlanSlug    string                  `json:"plan_slug"`
	Features    map[string]FeatureGrant `json:"features"`
}

// FeatureGrant represents a specific feature granted to a license.
type FeatureGrant struct {
	FeatureID   string                `json:"feature_id"`
	FeatureSlug string                `json:"feature_slug"`
	Type        FeatureType           `json:"type,omitempty"`
	Category    string                `json:"category,omitempty"`
	Enabled     bool                  `json:"enabled"`
	Metadata    map[string]string     `json:"metadata,omitempty"`
	Flags       map[string]bool       `json:"flags,omitempty"`
	Settings    map[string]string     `json:"settings,omitempty"`
	Limits      map[string]int        `json:"limits,omitempty"`
	Usage       map[string]UsageGrant `json:"usage,omitempty"`
	Scopes      map[string]ScopeGrant `json:"scopes,omitempty"`
}

// ScopeGrant represents a specific scope permission granted to a license.
type ScopeGrant struct {
	ScopeID    string                `json:"scope_id"`
	ScopeSlug  string                `json:"scope_slug"`
	Permission ScopePermission       `json:"permission"`
	Limit      int                   `json:"limit,omitempty"`
	Metadata   map[string]string     `json:"metadata,omitempty"`
	Flags      map[string]bool       `json:"flags,omitempty"`
	Settings   map[string]string     `json:"settings,omitempty"`
	Limits     map[string]int        `json:"limits,omitempty"`
	Usage      map[string]UsageGrant `json:"usage,omitempty"`
	// Restrictions express usage-limiting constraints intended for clients to enforce.
	Restrictions []ScopeRestriction `json:"restrictions,omitempty"`
}

// UsageGrant describes a metered or quota-based allowance emitted as part of an entitlement.
type UsageGrant struct {
	Limit         int               `json:"limit,omitempty"`
	WindowSeconds int               `json:"window_seconds,omitempty"`
	Current       int               `json:"current,omitempty"`
	ResetAt       time.Time         `json:"reset_at,omitempty"`
	Strategy      string            `json:"strategy,omitempty"`
	Metadata      map[string]string `json:"metadata,omitempty"`
}

// UsageRestrictionType enumerates supported restriction kinds.
type UsageRestrictionType string

const (
	UsageRestrictionStorage UsageRestrictionType = "storage"
	UsageRestrictionUser    UsageRestrictionType = "user"
	UsageRestrictionDevice  UsageRestrictionType = "device"
)

// ScopeRestriction describes a usage restriction that a client can enforce.
type ScopeRestriction struct {
	Type          UsageRestrictionType `json:"type"`
	Limit         int                  `json:"limit,omitempty"`
	WindowSeconds int                  `json:"window_seconds,omitempty"`
	Metadata      map[string]string    `json:"metadata,omitempty"`
}

// ==================== Helper Functions ====================

func cloneProduct(p *Product) *Product {
	if p == nil {
		return nil
	}
	clone := *p
	return &clone
}

func clonePlan(p *Plan) *Plan {
	if p == nil {
		return nil
	}
	clone := *p
	if p.Metadata != nil {
		clone.Metadata = make(map[string]string, len(p.Metadata))
		for k, v := range p.Metadata {
			clone.Metadata[k] = v
		}
	}
	return &clone
}

func cloneSubscription(s *Subscription) *Subscription {
	if s == nil {
		return nil
	}
	clone := *s
	return &clone
}

func cloneFeature(f *Feature) *Feature {
	if f == nil {
		return nil
	}
	clone := *f
	if f.Metadata != nil {
		clone.Metadata = make(map[string]string, len(f.Metadata))
		for k, v := range f.Metadata {
			clone.Metadata[k] = v
		}
	}
	return &clone
}

func cloneFeatureScope(s *FeatureScope) *FeatureScope {
	if s == nil {
		return nil
	}
	clone := *s
	if s.Metadata != nil {
		clone.Metadata = make(map[string]string, len(s.Metadata))
		for k, v := range s.Metadata {
			clone.Metadata[k] = v
		}
	}
	return &clone
}

func clonePlanFeature(pf *PlanFeature) *PlanFeature {
	if pf == nil {
		return nil
	}
	clone := *pf
	if pf.ScopeOverrides != nil {
		clone.ScopeOverrides = make(map[string]ScopeOverride, len(pf.ScopeOverrides))
		for k, v := range pf.ScopeOverrides {
			override := v
			if v.Metadata != nil {
				override.Metadata = make(map[string]string, len(v.Metadata))
				for mk, mv := range v.Metadata {
					override.Metadata[mk] = mv
				}
			}
			clone.ScopeOverrides[k] = override
		}
	}
	return &clone
}

func cloneCouponCode(c *CouponCode) *CouponCode {
	if c == nil {
		return nil
	}
	clone := *c
	if c.AllowedClientIDs != nil {
		clone.AllowedClientIDs = append([]string(nil), c.AllowedClientIDs...)
	}
	clone.Metadata = cloneStringMap(c.Metadata)
	if c.Features != nil {
		clone.Features = make([]CouponFeaturePatch, 0, len(c.Features))
		for _, feature := range c.Features {
			copyFeature := feature
			copyFeature.Metadata = cloneStringMap(feature.Metadata)
			if feature.Scopes != nil {
				copyFeature.Scopes = make([]CouponScopePatch, 0, len(feature.Scopes))
				for _, scope := range feature.Scopes {
					copyScope := scope
					copyScope.Metadata = cloneStringMap(scope.Metadata)
					if scope.Limit != nil {
						value := *scope.Limit
						copyScope.Limit = &value
					}
					copyFeature.Scopes = append(copyFeature.Scopes, copyScope)
				}
			}
			if feature.Enabled != nil {
				value := *feature.Enabled
				copyFeature.Enabled = &value
			}
			clone.Features = append(clone.Features, copyFeature)
		}
	}
	return &clone
}

func cloneCouponRedemption(r *CouponRedemption) *CouponRedemption {
	if r == nil {
		return nil
	}
	clone := *r
	clone.Metadata = cloneStringMap(r.Metadata)
	return &clone
}
