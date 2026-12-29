package licensing

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/oarkflow/squealx"
)

// productRowScanner is a common interface for sql.Row and sql.Rows
type productRowScanner interface {
	Scan(dest ...any) error
}

// dbExecutor interface for database operations needed by ensureProductSchema
type dbExecutor interface {
	Exec(string, ...interface{}) (sql.Result, error)
	Query(string, ...any) (interface {
		Next() bool
		Scan(...any) error
		Close() error
	}, error)
}

// ensureProductSchema creates the product-related tables in SQLite
func ensureProductSchema(db *squealx.DB) error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS products (
			id TEXT PRIMARY KEY,
			name TEXT NOT NULL,
			slug TEXT NOT NULL,
			slug_lower TEXT NOT NULL UNIQUE,
			description TEXT,
			logo_url TEXT,
			allow_trial INTEGER NOT NULL DEFAULT 0,
			trial_interval INTEGER NOT NULL DEFAULT 7,
			trial_interval_type TEXT NOT NULL DEFAULT 'days',
			created_at TIMESTAMP NOT NULL,
			updated_at TIMESTAMP NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS plans (
			id TEXT PRIMARY KEY,
			product_id TEXT NOT NULL,
			name TEXT NOT NULL,
			slug TEXT NOT NULL,
			slug_key TEXT NOT NULL UNIQUE,
			description TEXT,
			price INTEGER NOT NULL DEFAULT 0,
			min_devices INTEGER NOT NULL DEFAULT 1,
			price_per_device INTEGER NOT NULL DEFAULT 0,
			currency TEXT NOT NULL DEFAULT 'USD',
			billing_cycle TEXT NOT NULL DEFAULT 'monthly',
			trial_days INTEGER NOT NULL DEFAULT 0,
			is_trial INTEGER NOT NULL DEFAULT 0,
			is_active INTEGER NOT NULL DEFAULT 1,
			display_order INTEGER NOT NULL DEFAULT 0,
			metadata TEXT,
			created_at TIMESTAMP NOT NULL,
			updated_at TIMESTAMP NOT NULL,
			FOREIGN KEY(product_id) REFERENCES products(id) ON DELETE CASCADE
		);`,
		`CREATE TABLE IF NOT EXISTS features (
			id TEXT PRIMARY KEY,
			product_id TEXT NOT NULL,
			name TEXT NOT NULL,
			slug TEXT NOT NULL,
			slug_key TEXT NOT NULL UNIQUE,
			description TEXT,
			type TEXT NOT NULL DEFAULT 'boolean',
			category TEXT,
			metadata TEXT,
			created_at TIMESTAMP NOT NULL,
			updated_at TIMESTAMP NOT NULL,
			FOREIGN KEY(product_id) REFERENCES products(id) ON DELETE CASCADE
		);`,
		`CREATE TABLE IF NOT EXISTS feature_scopes (
			id TEXT PRIMARY KEY,
			feature_id TEXT NOT NULL,
			name TEXT NOT NULL,
			slug TEXT NOT NULL,
			permission TEXT NOT NULL DEFAULT 'allow',
			scope_limit INTEGER NOT NULL DEFAULT 0,
			metadata TEXT,
			created_at TIMESTAMP NOT NULL,
			updated_at TIMESTAMP NOT NULL,
			FOREIGN KEY(feature_id) REFERENCES features(id) ON DELETE CASCADE
		);`,
		`CREATE TABLE IF NOT EXISTS plan_features (
			id TEXT PRIMARY KEY,
			plan_id TEXT NOT NULL,
			feature_id TEXT NOT NULL,
			enabled INTEGER NOT NULL DEFAULT 1,
			scope_overrides TEXT,
			created_at TIMESTAMP NOT NULL,
			updated_at TIMESTAMP NOT NULL,
			UNIQUE(plan_id, feature_id),
			FOREIGN KEY(plan_id) REFERENCES plans(id) ON DELETE CASCADE,
			FOREIGN KEY(feature_id) REFERENCES features(id) ON DELETE CASCADE
		);`,
		`CREATE TABLE IF NOT EXISTS subscriptions (
			id TEXT PRIMARY KEY,
			client_id TEXT NOT NULL,
			product_id TEXT NOT NULL,
			plan_id TEXT NOT NULL,
			license_id TEXT,
			status TEXT NOT NULL DEFAULT 'pending',
			start_date TIMESTAMP NOT NULL,
			end_date TIMESTAMP NOT NULL,
			billing_cycle TEXT NOT NULL DEFAULT 'monthly',
			next_billing_date TIMESTAMP,
			cancelled_at TIMESTAMP,
			cancel_reason TEXT,
			auto_renew INTEGER NOT NULL DEFAULT 1,
			collection_method TEXT NOT NULL DEFAULT 'automatic',
			gateway_id TEXT,
			payment_method_id TEXT,
			gateway_customer_id TEXT,
			gateway_subscription_id TEXT,
			quantity INTEGER NOT NULL DEFAULT 1,
			grace_period_days INTEGER NOT NULL DEFAULT 7,
			failure_count INTEGER NOT NULL DEFAULT 0,
			last_reminder_at TIMESTAMP,
			next_reminder_at TIMESTAMP,
			approval_status TEXT,
			created_at TIMESTAMP NOT NULL,
			updated_at TIMESTAMP NOT NULL,
			FOREIGN KEY(client_id) REFERENCES clients(id) ON DELETE RESTRICT,
			FOREIGN KEY(product_id) REFERENCES products(id) ON DELETE RESTRICT,
			FOREIGN KEY(plan_id) REFERENCES plans(id) ON DELETE RESTRICT,
			FOREIGN KEY(license_id) REFERENCES licenses(id) ON DELETE SET NULL
		);`,
		`CREATE TABLE IF NOT EXISTS payment_gateways (
			id TEXT PRIMARY KEY,
			name TEXT NOT NULL,
			provider TEXT NOT NULL,
			environment TEXT NOT NULL,
			enabled INTEGER NOT NULL DEFAULT 1,
			is_default INTEGER NOT NULL DEFAULT 0,
			supports_recurring INTEGER NOT NULL DEFAULT 1,
			requires_approval INTEGER NOT NULL DEFAULT 0,
			config TEXT,
			metadata TEXT,
			created_at TIMESTAMP NOT NULL,
			updated_at TIMESTAMP NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS payment_methods (
			id TEXT PRIMARY KEY,
			client_id TEXT NOT NULL,
			gateway_id TEXT NOT NULL,
			type TEXT NOT NULL,
			status TEXT NOT NULL,
			display_name TEXT,
			gateway_customer_id TEXT,
			gateway_payment_method_id TEXT,
			is_default INTEGER NOT NULL DEFAULT 0,
			requires_approval INTEGER NOT NULL DEFAULT 0,
			approved_at TIMESTAMP,
			expires_at TIMESTAMP,
			metadata TEXT,
			created_at TIMESTAMP NOT NULL,
			updated_at TIMESTAMP NOT NULL,
			FOREIGN KEY(client_id) REFERENCES clients(id) ON DELETE CASCADE,
			FOREIGN KEY(gateway_id) REFERENCES payment_gateways(id) ON DELETE CASCADE
		);`,
		`CREATE TABLE IF NOT EXISTS billing_invoices (
			id TEXT PRIMARY KEY,
			subscription_id TEXT NOT NULL,
			client_id TEXT NOT NULL,
			product_id TEXT NOT NULL,
			plan_id TEXT NOT NULL,
			status TEXT NOT NULL,
			currency TEXT NOT NULL,
			subtotal_amount INTEGER NOT NULL DEFAULT 0,
			discount_amount INTEGER NOT NULL DEFAULT 0,
			tax_amount INTEGER NOT NULL DEFAULT 0,
			total_amount INTEGER NOT NULL DEFAULT 0,
			period_start TIMESTAMP NOT NULL,
			period_end TIMESTAMP NOT NULL,
			due_at TIMESTAMP NOT NULL,
			paid_at TIMESTAMP,
			voided_at TIMESTAMP,
			gateway_id TEXT,
			gateway_invoice_id TEXT,
			hosted_invoice_url TEXT,
			attempt_count INTEGER NOT NULL DEFAULT 0,
			next_payment_attempt_at TIMESTAMP,
			metadata TEXT,
			created_at TIMESTAMP NOT NULL,
			updated_at TIMESTAMP NOT NULL,
			FOREIGN KEY(subscription_id) REFERENCES subscriptions(id) ON DELETE RESTRICT,
			FOREIGN KEY(client_id) REFERENCES clients(id) ON DELETE RESTRICT,
			FOREIGN KEY(product_id) REFERENCES products(id) ON DELETE RESTRICT,
			FOREIGN KEY(plan_id) REFERENCES plans(id) ON DELETE RESTRICT,
			FOREIGN KEY(gateway_id) REFERENCES payment_gateways(id) ON DELETE SET NULL
		);`,
		`CREATE TABLE IF NOT EXISTS payment_attempts (
			id TEXT PRIMARY KEY,
			invoice_id TEXT NOT NULL,
			subscription_id TEXT NOT NULL,
			gateway_id TEXT NOT NULL,
			payment_method_id TEXT,
			status TEXT NOT NULL,
			amount INTEGER NOT NULL DEFAULT 0,
			currency TEXT NOT NULL,
			gateway_payment_intent_id TEXT,
			error_code TEXT,
			error_message TEXT,
			attempted_at TIMESTAMP NOT NULL,
			next_retry_at TIMESTAMP,
			metadata TEXT,
			created_at TIMESTAMP NOT NULL,
			updated_at TIMESTAMP NOT NULL,
			FOREIGN KEY(invoice_id) REFERENCES billing_invoices(id) ON DELETE RESTRICT,
			FOREIGN KEY(subscription_id) REFERENCES subscriptions(id) ON DELETE RESTRICT,
			FOREIGN KEY(gateway_id) REFERENCES payment_gateways(id) ON DELETE RESTRICT,
			FOREIGN KEY(payment_method_id) REFERENCES payment_methods(id) ON DELETE SET NULL
		);`,
		`CREATE TABLE IF NOT EXISTS billing_approval_requests (
			id TEXT PRIMARY KEY,
			subject_type TEXT NOT NULL,
			subject_id TEXT NOT NULL,
			client_id TEXT,
			status TEXT NOT NULL,
			reason TEXT,
			requested_by TEXT,
			decided_by TEXT,
			requested_at TIMESTAMP NOT NULL,
			decided_at TIMESTAMP,
			expires_at TIMESTAMP,
			metadata TEXT,
			created_at TIMESTAMP NOT NULL,
			updated_at TIMESTAMP NOT NULL,
			FOREIGN KEY(client_id) REFERENCES clients(id) ON DELETE CASCADE
		);`,
		`CREATE TABLE IF NOT EXISTS billing_webhook_events (
			id TEXT PRIMARY KEY,
			gateway_id TEXT NOT NULL,
			provider TEXT NOT NULL,
			event_id TEXT NOT NULL,
			event_type TEXT NOT NULL,
			status TEXT NOT NULL,
			payload TEXT,
			signature TEXT,
			processed_at TIMESTAMP,
			error_message TEXT,
			correlation_id TEXT,
			metadata TEXT,
			received_at TIMESTAMP NOT NULL,
			created_at TIMESTAMP NOT NULL,
			updated_at TIMESTAMP NOT NULL,
			UNIQUE(gateway_id, event_id),
			FOREIGN KEY(gateway_id) REFERENCES payment_gateways(id) ON DELETE CASCADE
		);`,
		`CREATE TABLE IF NOT EXISTS coupons (
			id TEXT PRIMARY KEY,
			code TEXT NOT NULL UNIQUE,
			code_upper TEXT NOT NULL UNIQUE,
			name TEXT NOT NULL,
			description TEXT,
			product_id TEXT,
			allowed_client_ids TEXT,
			max_redemptions INTEGER NOT NULL DEFAULT 0,
			max_redemptions_per_client INTEGER NOT NULL DEFAULT 0,
			is_active INTEGER NOT NULL DEFAULT 1,
			starts_at TIMESTAMP,
			expires_at TIMESTAMP,
			metadata TEXT,
			features TEXT,
			created_at TIMESTAMP NOT NULL,
			updated_at TIMESTAMP NOT NULL,
			FOREIGN KEY(product_id) REFERENCES products(id) ON DELETE SET NULL
		);`,
		`CREATE TABLE IF NOT EXISTS coupon_redemptions (
			id TEXT PRIMARY KEY,
			coupon_id TEXT NOT NULL,
			coupon_code TEXT NOT NULL,
			license_id TEXT NOT NULL,
			client_id TEXT NOT NULL,
			redeemed_by TEXT,
			redeemed_at TIMESTAMP NOT NULL,
			metadata TEXT,
			FOREIGN KEY(coupon_id) REFERENCES coupons(id) ON DELETE RESTRICT,
			FOREIGN KEY(license_id) REFERENCES licenses(id) ON DELETE RESTRICT,
			FOREIGN KEY(client_id) REFERENCES clients(id) ON DELETE RESTRICT
		);`,
		`CREATE INDEX IF NOT EXISTS idx_plans_product_id ON plans(product_id);`,
		`CREATE INDEX IF NOT EXISTS idx_features_product_id ON features(product_id);`,
		`CREATE INDEX IF NOT EXISTS idx_feature_scopes_feature_id ON feature_scopes(feature_id);`,
		`CREATE INDEX IF NOT EXISTS idx_plan_features_plan_id ON plan_features(plan_id);`,
		`CREATE INDEX IF NOT EXISTS idx_plan_features_feature_id ON plan_features(feature_id);`,
		`CREATE INDEX IF NOT EXISTS idx_subscriptions_client_id ON subscriptions(client_id);`,
		`CREATE INDEX IF NOT EXISTS idx_subscriptions_product_id ON subscriptions(product_id);`,
		`CREATE INDEX IF NOT EXISTS idx_subscriptions_plan_id ON subscriptions(plan_id);`,
		`CREATE INDEX IF NOT EXISTS idx_payment_methods_client_id ON payment_methods(client_id);`,
		`CREATE INDEX IF NOT EXISTS idx_billing_invoices_subscription_id ON billing_invoices(subscription_id);`,
		`CREATE INDEX IF NOT EXISTS idx_billing_invoices_client_id ON billing_invoices(client_id);`,
		`CREATE INDEX IF NOT EXISTS idx_billing_invoices_due_at ON billing_invoices(due_at);`,
		`CREATE INDEX IF NOT EXISTS idx_payment_attempts_invoice_id ON payment_attempts(invoice_id);`,
		`CREATE INDEX IF NOT EXISTS idx_payment_attempts_subscription_id ON payment_attempts(subscription_id);`,
		`CREATE INDEX IF NOT EXISTS idx_billing_approval_subject ON billing_approval_requests(subject_type, subject_id);`,
		`CREATE INDEX IF NOT EXISTS idx_billing_webhook_events_status ON billing_webhook_events(status);`,
		`CREATE INDEX IF NOT EXISTS idx_coupon_redemptions_coupon_id ON coupon_redemptions(coupon_id);`,
		`CREATE INDEX IF NOT EXISTS idx_coupon_redemptions_license_id ON coupon_redemptions(license_id);`,
		`CREATE INDEX IF NOT EXISTS idx_coupon_redemptions_client_id ON coupon_redemptions(client_id);`,
	}
	for _, stmt := range stmts {
		if _, err := db.Exec(stmt); err != nil {
			return fmt.Errorf("product schema migration failed: %w", err)
		}
	}

	// Migration: add is_trial column to plans if it doesn't exist
	rows, err := db.Query("PRAGMA table_info(plans);")
	if err != nil {
		return fmt.Errorf("failed to check plans table info: %w", err)
	}
	hasIsTrialColumn := false
	hasMinDevicesColumn := false
	hasMaxDevicesColumn := false
	hasDurationDaysColumn := false
	hasPricePerDeviceColumn := false
	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull, pk int
		var dfltValue interface{}
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dfltValue, &pk); err != nil {
			rows.Close()
			return fmt.Errorf("failed to scan table info: %w", err)
		}
		if name == "is_trial" {
			hasIsTrialColumn = true
		}
		if name == "min_devices" {
			hasMinDevicesColumn = true
		}
		if name == "max_devices" {
			hasMaxDevicesColumn = true
		}
		if name == "duration_days" {
			hasDurationDaysColumn = true
		}
		if name == "price_per_device" {
			hasPricePerDeviceColumn = true
		}
	}
	rows.Close()

	if !hasIsTrialColumn {
		if _, err := db.Exec(`ALTER TABLE plans ADD COLUMN is_trial INTEGER NOT NULL DEFAULT 0;`); err != nil {
			return fmt.Errorf("failed to add is_trial column: %w", err)
		}
	}

	// Migration: add min_devices column to plans if it doesn't exist
	if !hasMinDevicesColumn {
		if _, err := db.Exec(`ALTER TABLE plans ADD COLUMN min_devices INTEGER NOT NULL DEFAULT 1;`); err != nil {
			return fmt.Errorf("failed to add min_devices column: %w", err)
		}
	}

	// Migration: add max_devices column to plans if it doesn't exist
	if !hasMaxDevicesColumn {
		if _, err := db.Exec(`ALTER TABLE plans ADD COLUMN max_devices INTEGER NOT NULL DEFAULT 0;`); err != nil {
			return fmt.Errorf("failed to add max_devices column: %w", err)
		}
	}

	// Migration: add duration_days column to plans if it doesn't exist
	if !hasDurationDaysColumn {
		if _, err := db.Exec(`ALTER TABLE plans ADD COLUMN duration_days INTEGER NOT NULL DEFAULT 0;`); err != nil {
			return fmt.Errorf("failed to add duration_days column: %w", err)
		}
	}

	// Migration: add price_per_device column to plans if it doesn't exist
	if !hasPricePerDeviceColumn {
		if _, err := db.Exec(`ALTER TABLE plans ADD COLUMN price_per_device INTEGER NOT NULL DEFAULT 0;`); err != nil {
			return fmt.Errorf("failed to add price_per_device column: %w", err)
		}
	}

	if err := ensureColumns(db, "subscriptions", map[string]string{
		"auto_renew":              "ALTER TABLE subscriptions ADD COLUMN auto_renew INTEGER NOT NULL DEFAULT 1;",
		"collection_method":       "ALTER TABLE subscriptions ADD COLUMN collection_method TEXT NOT NULL DEFAULT 'automatic';",
		"gateway_id":              "ALTER TABLE subscriptions ADD COLUMN gateway_id TEXT;",
		"payment_method_id":       "ALTER TABLE subscriptions ADD COLUMN payment_method_id TEXT;",
		"gateway_customer_id":     "ALTER TABLE subscriptions ADD COLUMN gateway_customer_id TEXT;",
		"gateway_subscription_id": "ALTER TABLE subscriptions ADD COLUMN gateway_subscription_id TEXT;",
		"quantity":                "ALTER TABLE subscriptions ADD COLUMN quantity INTEGER NOT NULL DEFAULT 1;",
		"grace_period_days":       "ALTER TABLE subscriptions ADD COLUMN grace_period_days INTEGER NOT NULL DEFAULT 7;",
		"failure_count":           "ALTER TABLE subscriptions ADD COLUMN failure_count INTEGER NOT NULL DEFAULT 0;",
		"last_reminder_at":        "ALTER TABLE subscriptions ADD COLUMN last_reminder_at TIMESTAMP;",
		"next_reminder_at":        "ALTER TABLE subscriptions ADD COLUMN next_reminder_at TIMESTAMP;",
		"approval_status":         "ALTER TABLE subscriptions ADD COLUMN approval_status TEXT;",
	}); err != nil {
		return err
	}

	rows, err = db.Query("PRAGMA table_info(features);")
	if err != nil {
		return fmt.Errorf("failed to check features table info: %w", err)
	}
	hasFeatureTypeColumn := false
	hasFeatureMetadataColumn := false
	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull, pk int
		var dfltValue interface{}
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dfltValue, &pk); err != nil {
			rows.Close()
			return fmt.Errorf("failed to scan features table info: %w", err)
		}
		if name == "type" {
			hasFeatureTypeColumn = true
		}
		if name == "metadata" {
			hasFeatureMetadataColumn = true
		}
	}
	rows.Close()

	if !hasFeatureTypeColumn {
		if _, err := db.Exec(`ALTER TABLE features ADD COLUMN type TEXT NOT NULL DEFAULT 'boolean';`); err != nil {
			return fmt.Errorf("failed to add features.type column: %w", err)
		}
	}
	if !hasFeatureMetadataColumn {
		if _, err := db.Exec(`ALTER TABLE features ADD COLUMN metadata TEXT;`); err != nil {
			return fmt.Errorf("failed to add features.metadata column: %w", err)
		}
	}

	return nil
}

func ensureColumns(db *squealx.DB, table string, alters map[string]string) error {
	rows, err := db.Query("PRAGMA table_info(" + table + ");")
	if err != nil {
		return fmt.Errorf("failed to check %s table info: %w", table, err)
	}
	existing := make(map[string]bool)
	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull, pk int
		var dfltValue interface{}
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dfltValue, &pk); err != nil {
			rows.Close()
			return fmt.Errorf("failed to scan %s table info: %w", table, err)
		}
		existing[name] = true
	}
	rows.Close()
	for name, stmt := range alters {
		if existing[name] {
			continue
		}
		if _, err := db.Exec(stmt); err != nil {
			return fmt.Errorf("failed to add %s.%s column: %w", table, name, err)
		}
	}
	return nil
}

// ==================== Product Storage Methods ====================

func (s *SQLiteStorage) SaveProduct(ctx context.Context, product *Product) error {
	defer s.invalidateEntitlements()
	if product == nil {
		return fmt.Errorf("product is nil")
	}
	now := time.Now()
	if product.CreatedAt.IsZero() {
		product.CreatedAt = now
	}
	product.UpdatedAt = now
	slugLower := strings.ToLower(product.Slug)

	product.Version = 1
	query := `INSERT INTO products (id, name, slug, slug_lower, description, logo_url, created_at, updated_at, version)
			  VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1)`
	_, err := s.q(ctx).ExecContext(ctx, query,
		product.ID, product.Name, product.Slug, slugLower,
		product.Description, product.LogoURL,
		product.CreatedAt, product.UpdatedAt)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE constraint failed") {
			return errProductExists
		}
		return err
	}
	return nil
}

func (s *SQLiteStorage) UpdateProduct(ctx context.Context, product *Product) error {
	if product == nil {
		return fmt.Errorf("product is nil")
	}
	product.UpdatedAt = time.Now()
	slugLower := strings.ToLower(product.Slug)

	query := `UPDATE products SET name=?, slug=?, slug_lower=?, description=?, logo_url=?, updated_at=?, version=version+1 WHERE id=? AND deleted_at IS NULL AND (? = 0 OR version = ?)`
	result, err := s.q(ctx).ExecContext(ctx, query,
		product.Name, product.Slug, slugLower,
		product.Description, product.LogoURL,
		product.UpdatedAt, product.ID, product.Version, product.Version)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE constraint failed") {
			return errProductExists
		}
		return err
	}
	rowsAffected, _ := result.RowsAffected()
	if rowsAffected == 0 {
		if product.Version > 0 {
			if _, gerr := s.GetProduct(ctx, product.ID); gerr == nil {
				return ErrVersionConflict
			}
		}
		return errProductMissing
	}
	product.Version++
	s.invalidateEntitlements()
	return nil
}

func (s *SQLiteStorage) GetProduct(ctx context.Context, productID string) (*Product, error) {
	query := `SELECT id, name, slug, description, logo_url, created_at, updated_at, version FROM products WHERE id=? AND deleted_at IS NULL`
	row := s.q(ctx).QueryRowContext(ctx, query, productID)
	product := &Product{}
	var description, logoURL sql.NullString
	var createdAt, updatedAt sqliteTimeValue
	err := row.Scan(&product.ID, &product.Name, &product.Slug, &description, &logoURL, &createdAt, &updatedAt, &product.Version)
	if err == sql.ErrNoRows {
		return nil, errProductMissing
	}
	if err != nil {
		return nil, err
	}
	product.Description = description.String
	product.LogoURL = logoURL.String
	product.CreatedAt = createdAt.Time
	product.UpdatedAt = updatedAt.Time
	return product, nil
}

func (s *SQLiteStorage) GetProductBySlug(ctx context.Context, slug string) (*Product, error) {
	query := `SELECT id, name, slug, description, logo_url, created_at, updated_at, version FROM products WHERE slug_lower=? AND deleted_at IS NULL`
	row := s.q(ctx).QueryRowContext(ctx, query, strings.ToLower(slug))
	product := &Product{}
	var description, logoURL sql.NullString
	var createdAt, updatedAt sqliteTimeValue
	err := row.Scan(&product.ID, &product.Name, &product.Slug, &description, &logoURL, &createdAt, &updatedAt, &product.Version)
	if err == sql.ErrNoRows {
		return nil, errProductMissing
	}
	if err != nil {
		return nil, err
	}
	product.Description = description.String
	product.LogoURL = logoURL.String
	product.CreatedAt = createdAt.Time
	product.UpdatedAt = updatedAt.Time
	return product, nil
}

func (s *SQLiteStorage) ListProducts(ctx context.Context) ([]*Product, error) {
	query := `SELECT id, name, slug, description, logo_url, created_at, updated_at, version FROM products WHERE deleted_at IS NULL ORDER BY name`
	rows, err := s.q(ctx).QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	products := make([]*Product, 0)
	for rows.Next() {
		product := &Product{}
		var description, logoURL sql.NullString
		var createdAt, updatedAt sqliteTimeValue
		if err := rows.Scan(&product.ID, &product.Name, &product.Slug, &description, &logoURL, &createdAt, &updatedAt, &product.Version); err != nil {
			return nil, err
		}
		product.Description = description.String
		product.LogoURL = logoURL.String
		product.CreatedAt = createdAt.Time
		product.UpdatedAt = updatedAt.Time
		products = append(products, product)
	}
	return products, rows.Err()
}

// DeleteProduct soft-deletes a product only when nothing references it.
// Products with subscriptions, invoices, or licenses are refused with
// ErrProductInUse: financial/license history is never cascade-destroyed.
func (s *SQLiteStorage) DeleteProduct(ctx context.Context, productID string) error {
	return s.withTx(ctx, func(tx squealx.SQLTx) error {
		var subs, invoices, licenses int
		for _, q := range []struct {
			sql string
			dst *int
		}{
			{`SELECT COUNT(*) FROM subscriptions WHERE product_id = ?`, &subs},
			{`SELECT COUNT(*) FROM billing_invoices WHERE product_id = ?`, &invoices},
			{`SELECT COUNT(*) FROM licenses WHERE product_id = ?`, &licenses},
		} {
			if err := tx.QueryRowContext(ctx, q.sql, productID).Scan(q.dst); err != nil {
				return err
			}
		}
		if subs+invoices+licenses > 0 {
			return fmt.Errorf("%w: %d subscription(s), %d invoice(s), %d license(s) reference product %s", ErrProductInUse, subs, invoices, licenses, productID)
		}
		now := time.Now().UTC()
		result, err := tx.ExecContext(ctx, `UPDATE products SET deleted_at = ?, slug_lower = slug_lower || '#deleted#' || id, version = version + 1, updated_at = ? WHERE id = ? AND deleted_at IS NULL`, now, now, productID)
		if err != nil {
			return err
		}
		rows, _ := result.RowsAffected()
		if rows == 0 {
			return errProductMissing
		}
		s.invalidateEntitlements()
		return nil
	})
}

// ==================== Plan Storage Methods ====================

func (s *SQLiteStorage) SavePlan(ctx context.Context, plan *Plan) error {
	defer s.invalidateEntitlements()
	if plan == nil {
		return fmt.Errorf("plan is nil")
	}
	now := time.Now()
	if plan.CreatedAt.IsZero() {
		plan.CreatedAt = now
	}
	plan.UpdatedAt = now
	slugKey := plan.ProductID + ":" + strings.ToLower(plan.Slug)

	metadataJSON, err := json.Marshal(plan.Metadata)
	if err != nil {
		return err
	}

	// If this is a trial plan, enforce price of 0
	if plan.IsTrial {
		plan.Price = 0
	}

	// Default min_devices to 1 if not specified
	if plan.MinDevices < 1 {
		plan.MinDevices = 1
	}

	query := `INSERT INTO plans (id, product_id, name, slug, slug_key, description, price, min_devices, max_devices, duration_days, price_per_device, currency, billing_cycle, trial_days, is_trial, is_active, display_order, metadata, created_at, updated_at)
			  VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
	_, err = s.q(ctx).ExecContext(ctx, query,
		plan.ID, plan.ProductID, plan.Name, plan.Slug, slugKey,
		plan.Description, plan.Price, plan.MinDevices, plan.MaxDevices, plan.DurationDays, plan.PricePerDevice, plan.Currency, plan.BillingCycle,
		plan.TrialDays, plan.IsTrial, plan.IsActive, plan.DisplayOrder, string(metadataJSON),
		plan.CreatedAt, plan.UpdatedAt)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE constraint failed") {
			return errPlanExists
		}
		return err
	}
	return nil
}

func (s *SQLiteStorage) UpdatePlan(ctx context.Context, plan *Plan) error {
	defer s.invalidateEntitlements()
	if plan == nil {
		return fmt.Errorf("plan is nil")
	}
	plan.UpdatedAt = time.Now()
	slugKey := plan.ProductID + ":" + strings.ToLower(plan.Slug)

	metadataJSON, err := json.Marshal(plan.Metadata)
	if err != nil {
		return err
	}

	// If this is a trial plan, enforce price of 0
	if plan.IsTrial {
		plan.Price = 0
	}

	// Default min_devices to 1 if not specified
	if plan.MinDevices < 1 {
		plan.MinDevices = 1
	}

	query := `UPDATE plans SET product_id=?, name=?, slug=?, slug_key=?, description=?, price=?, min_devices=?, max_devices=?, duration_days=?, price_per_device=?, currency=?, billing_cycle=?, trial_days=?, is_trial=?, is_active=?, display_order=?, metadata=?, updated_at=? WHERE id=?`
	result, err := s.q(ctx).ExecContext(ctx, query,
		plan.ProductID, plan.Name, plan.Slug, slugKey,
		plan.Description, plan.Price, plan.MinDevices, plan.MaxDevices, plan.DurationDays, plan.PricePerDevice, plan.Currency, plan.BillingCycle,
		plan.TrialDays, plan.IsTrial, plan.IsActive, plan.DisplayOrder, string(metadataJSON),
		plan.UpdatedAt, plan.ID)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE constraint failed") {
			return errPlanExists
		}
		return err
	}
	rowsAffected, _ := result.RowsAffected()
	if rowsAffected == 0 {
		return errPlanMissing
	}
	return nil
}

func (s *SQLiteStorage) GetPlan(ctx context.Context, planID string) (*Plan, error) {
	query := `SELECT id, product_id, name, slug, description, price, min_devices, max_devices, duration_days, price_per_device, currency, billing_cycle, trial_days, is_trial, is_active, display_order, metadata, created_at, updated_at FROM plans WHERE id=?`
	row := s.q(ctx).QueryRowContext(ctx, query, planID)
	return s.scanPlan(row)
}

func (s *SQLiteStorage) GetPlanBySlug(ctx context.Context, productID, slug string) (*Plan, error) {
	slugKey := productID + ":" + strings.ToLower(slug)
	query := `SELECT id, product_id, name, slug, description, price, min_devices, max_devices, duration_days, price_per_device, currency, billing_cycle, trial_days, is_trial, is_active, display_order, metadata, created_at, updated_at FROM plans WHERE slug_key=?`
	row := s.q(ctx).QueryRowContext(ctx, query, slugKey)
	return s.scanPlan(row)
}

func (s *SQLiteStorage) FindPlanBySlug(ctx context.Context, slug string) (*Plan, error) {
	query := `SELECT id, product_id, name, slug, description, price, min_devices, max_devices, duration_days, price_per_device, currency, billing_cycle, trial_days, is_trial, is_active, display_order, metadata, created_at, updated_at FROM plans WHERE LOWER(slug)=LOWER(?) LIMIT 1`
	row := s.q(ctx).QueryRowContext(ctx, query, slug)
	return s.scanPlan(row)
}

func (s *SQLiteStorage) ListPlansByProduct(ctx context.Context, productID string) ([]*Plan, error) {
	query := `SELECT id, product_id, name, slug, description, price, min_devices, max_devices, duration_days, price_per_device, currency, billing_cycle, trial_days, is_trial, is_active, display_order, metadata, created_at, updated_at FROM plans WHERE product_id=? ORDER BY display_order, name`
	rows, err := s.q(ctx).QueryContext(ctx, query, productID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	plans := make([]*Plan, 0)
	for rows.Next() {
		plan, err := s.scanPlanRow(rows)
		if err != nil {
			return nil, err
		}
		plans = append(plans, plan)
	}
	return plans, rows.Err()
}

func (s *SQLiteStorage) GetTrialPlanForProduct(ctx context.Context, productID string) (*Plan, error) {
	query := `SELECT id, product_id, name, slug, description, price, min_devices, max_devices, duration_days, price_per_device, currency, billing_cycle, trial_days, is_trial, is_active, display_order, metadata, created_at, updated_at FROM plans WHERE product_id=? AND is_trial=1 LIMIT 1`
	row := s.q(ctx).QueryRowContext(ctx, query, productID)
	return s.scanPlan(row)
}

func (s *SQLiteStorage) DeletePlan(ctx context.Context, planID string) error {
	var refs int
	if err := s.q(ctx).QueryRowContext(ctx, `SELECT (SELECT COUNT(*) FROM subscriptions WHERE plan_id = ?) + (SELECT COUNT(*) FROM billing_invoices WHERE plan_id = ?) + (SELECT COUNT(*) FROM licenses WHERE plan_id = ?)`, planID, planID, planID).Scan(&refs); err != nil {
		return err
	}
	if refs > 0 {
		return fmt.Errorf("%w: %d subscription/invoice/license row(s) reference plan %s", ErrProductInUse, refs, planID)
	}
	defer s.invalidateEntitlements()
	query := `DELETE FROM plans WHERE id=?`
	result, err := s.q(ctx).ExecContext(ctx, query, planID)
	if err != nil {
		return err
	}
	rowsAffected, _ := result.RowsAffected()
	if rowsAffected == 0 {
		return errPlanMissing
	}
	return nil
}

func (s *SQLiteStorage) scanPlan(scanner productRowScanner) (*Plan, error) {
	plan := &Plan{}
	var description sql.NullString
	var metadataJSON sql.NullString
	var createdAt, updatedAt sqliteTimeValue
	err := scanner.Scan(&plan.ID, &plan.ProductID, &plan.Name, &plan.Slug, &description,
		&plan.Price, &plan.MinDevices, &plan.MaxDevices, &plan.DurationDays, &plan.PricePerDevice, &plan.Currency, &plan.BillingCycle, &plan.TrialDays, &plan.IsTrial,
		&plan.IsActive, &plan.DisplayOrder, &metadataJSON,
		&createdAt, &updatedAt)
	if err == sql.ErrNoRows {
		return nil, errPlanMissing
	}
	if err != nil {
		return nil, err
	}
	plan.Description = description.String
	plan.CreatedAt = createdAt.Time
	plan.UpdatedAt = updatedAt.Time
	if metadataJSON.Valid && metadataJSON.String != "" {
		json.Unmarshal([]byte(metadataJSON.String), &plan.Metadata)
	}
	// Default min_devices to 1 if not set
	if plan.MinDevices < 1 {
		plan.MinDevices = 1
	}
	return plan, nil
}

func (s *SQLiteStorage) scanPlanRow(scanner productRowScanner) (*Plan, error) {
	plan := &Plan{}
	var description sql.NullString
	var metadataJSON sql.NullString
	var createdAt, updatedAt sqliteTimeValue
	err := scanner.Scan(&plan.ID, &plan.ProductID, &plan.Name, &plan.Slug, &description,
		&plan.Price, &plan.MinDevices, &plan.MaxDevices, &plan.DurationDays, &plan.PricePerDevice, &plan.Currency, &plan.BillingCycle, &plan.TrialDays, &plan.IsTrial,
		&plan.IsActive, &plan.DisplayOrder, &metadataJSON,
		&createdAt, &updatedAt)
	if err != nil {
		return nil, err
	}
	plan.Description = description.String
	plan.CreatedAt = createdAt.Time
	plan.UpdatedAt = updatedAt.Time
	if metadataJSON.Valid && metadataJSON.String != "" {
		json.Unmarshal([]byte(metadataJSON.String), &plan.Metadata)
	}
	// Default min_devices to 1 if not set
	if plan.MinDevices < 1 {
		plan.MinDevices = 1
	}
	return plan, nil
}

// ==================== Feature Storage Methods ====================

func (s *SQLiteStorage) SaveFeature(ctx context.Context, feature *Feature) error {
	defer s.invalidateEntitlements()
	if feature == nil {
		return fmt.Errorf("feature is nil")
	}
	now := time.Now()
	if feature.CreatedAt.IsZero() {
		feature.CreatedAt = now
	}
	feature.UpdatedAt = now
	feature.Type = normalizeFeatureType(feature.Type)
	slugKey := feature.ProductID + ":" + strings.ToLower(feature.Slug)
	metadataJSON, err := json.Marshal(feature.Metadata)
	if err != nil {
		return err
	}

	query := `INSERT INTO features (id, product_id, name, slug, slug_key, description, type, category, metadata, created_at, updated_at)
			  VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
	_, err = s.q(ctx).ExecContext(ctx, query,
		feature.ID, feature.ProductID, feature.Name, feature.Slug, slugKey,
		feature.Description, feature.Type, feature.Category, string(metadataJSON),
		feature.CreatedAt, feature.UpdatedAt)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE constraint failed") {
			return errFeatureExists
		}
		return err
	}
	return nil
}

func (s *SQLiteStorage) UpdateFeature(ctx context.Context, feature *Feature) error {
	defer s.invalidateEntitlements()
	if feature == nil {
		return fmt.Errorf("feature is nil")
	}
	feature.UpdatedAt = time.Now()
	feature.Type = normalizeFeatureType(feature.Type)
	slugKey := feature.ProductID + ":" + strings.ToLower(feature.Slug)
	metadataJSON, err := json.Marshal(feature.Metadata)
	if err != nil {
		return err
	}

	query := `UPDATE features SET product_id=?, name=?, slug=?, slug_key=?, description=?, type=?, category=?, metadata=?, updated_at=? WHERE id=?`
	result, err := s.q(ctx).ExecContext(ctx, query,
		feature.ProductID, feature.Name, feature.Slug, slugKey,
		feature.Description, feature.Type, feature.Category, string(metadataJSON),
		feature.UpdatedAt, feature.ID)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE constraint failed") {
			return errFeatureExists
		}
		return err
	}
	rowsAffected, _ := result.RowsAffected()
	if rowsAffected == 0 {
		return errFeatureMissing
	}
	return nil
}

func (s *SQLiteStorage) GetFeature(ctx context.Context, featureID string) (*Feature, error) {
	query := `SELECT id, product_id, name, slug, description, type, category, metadata, created_at, updated_at FROM features WHERE id=?`
	row := s.q(ctx).QueryRowContext(ctx, query, featureID)
	feature := &Feature{}
	var description, featureType, category, metadataJSON sql.NullString
	var createdAt, updatedAt sqliteTimeValue
	err := row.Scan(&feature.ID, &feature.ProductID, &feature.Name, &feature.Slug, &description, &featureType, &category, &metadataJSON, &createdAt, &updatedAt)
	if err == sql.ErrNoRows {
		return nil, errFeatureMissing
	}
	if err != nil {
		return nil, err
	}
	feature.Description = description.String
	feature.Type = normalizeFeatureType(FeatureType(featureType.String))
	feature.Category = category.String
	if metadataJSON.Valid && metadataJSON.String != "" {
		_ = json.Unmarshal([]byte(metadataJSON.String), &feature.Metadata)
	}
	feature.CreatedAt = createdAt.Time
	feature.UpdatedAt = updatedAt.Time
	return feature, nil
}

func (s *SQLiteStorage) GetFeatureBySlug(ctx context.Context, productID, slug string) (*Feature, error) {
	slugKey := productID + ":" + strings.ToLower(slug)
	query := `SELECT id, product_id, name, slug, description, type, category, metadata, created_at, updated_at FROM features WHERE slug_key=?`
	row := s.q(ctx).QueryRowContext(ctx, query, slugKey)
	feature := &Feature{}
	var description, featureType, category, metadataJSON sql.NullString
	var createdAt, updatedAt sqliteTimeValue
	err := row.Scan(&feature.ID, &feature.ProductID, &feature.Name, &feature.Slug, &description, &featureType, &category, &metadataJSON, &createdAt, &updatedAt)
	if err == sql.ErrNoRows {
		return nil, errFeatureMissing
	}
	if err != nil {
		return nil, err
	}
	feature.Description = description.String
	feature.Type = normalizeFeatureType(FeatureType(featureType.String))
	feature.Category = category.String
	if metadataJSON.Valid && metadataJSON.String != "" {
		_ = json.Unmarshal([]byte(metadataJSON.String), &feature.Metadata)
	}
	feature.CreatedAt = createdAt.Time
	feature.UpdatedAt = updatedAt.Time
	return feature, nil
}

func (s *SQLiteStorage) ListFeaturesByProduct(ctx context.Context, productID string) ([]*Feature, error) {
	query := `SELECT id, product_id, name, slug, description, type, category, metadata, created_at, updated_at FROM features WHERE product_id=? ORDER BY category, name`
	rows, err := s.q(ctx).QueryContext(ctx, query, productID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	features := make([]*Feature, 0)
	for rows.Next() {
		feature := &Feature{}
		var description, featureType, category, metadataJSON sql.NullString
		var createdAt, updatedAt sqliteTimeValue
		if err := rows.Scan(&feature.ID, &feature.ProductID, &feature.Name, &feature.Slug, &description, &featureType, &category, &metadataJSON, &createdAt, &updatedAt); err != nil {
			return nil, err
		}
		feature.Description = description.String
		feature.Type = normalizeFeatureType(FeatureType(featureType.String))
		feature.Category = category.String
		if metadataJSON.Valid && metadataJSON.String != "" {
			_ = json.Unmarshal([]byte(metadataJSON.String), &feature.Metadata)
		}
		feature.CreatedAt = createdAt.Time
		feature.UpdatedAt = updatedAt.Time
		features = append(features, feature)
	}
	return features, rows.Err()
}

func (s *SQLiteStorage) DeleteFeature(ctx context.Context, featureID string) error {
	defer s.invalidateEntitlements()
	query := `DELETE FROM features WHERE id=?`
	result, err := s.q(ctx).ExecContext(ctx, query, featureID)
	if err != nil {
		return err
	}
	rowsAffected, _ := result.RowsAffected()
	if rowsAffected == 0 {
		return errFeatureMissing
	}
	return nil
}

// ==================== Feature Scope Storage Methods ====================

func (s *SQLiteStorage) SaveFeatureScope(ctx context.Context, scope *FeatureScope) error {
	defer s.invalidateEntitlements()
	if scope == nil {
		return fmt.Errorf("feature scope is nil")
	}
	now := time.Now()
	if scope.CreatedAt.IsZero() {
		scope.CreatedAt = now
	}
	scope.UpdatedAt = now

	metadataJSON, err := json.Marshal(scope.Metadata)
	if err != nil {
		return err
	}

	query := `INSERT INTO feature_scopes (id, feature_id, name, slug, permission, scope_limit, metadata, created_at, updated_at)
			  VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
	_, err = s.q(ctx).ExecContext(ctx, query,
		scope.ID, scope.FeatureID, scope.Name, scope.Slug,
		string(scope.Permission), scope.Limit, string(metadataJSON),
		scope.CreatedAt, scope.UpdatedAt)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE constraint failed") {
			return errFeatureScopeExists
		}
		return err
	}
	return nil
}

func (s *SQLiteStorage) UpdateFeatureScope(ctx context.Context, scope *FeatureScope) error {
	defer s.invalidateEntitlements()
	if scope == nil {
		return fmt.Errorf("feature scope is nil")
	}
	scope.UpdatedAt = time.Now()

	metadataJSON, err := json.Marshal(scope.Metadata)
	if err != nil {
		return err
	}

	query := `UPDATE feature_scopes SET feature_id=?, name=?, slug=?, permission=?, scope_limit=?, metadata=?, updated_at=? WHERE id=?`
	result, err := s.q(ctx).ExecContext(ctx, query,
		scope.FeatureID, scope.Name, scope.Slug,
		string(scope.Permission), scope.Limit, string(metadataJSON),
		scope.UpdatedAt, scope.ID)
	if err != nil {
		return err
	}
	rowsAffected, _ := result.RowsAffected()
	if rowsAffected == 0 {
		return errFeatureScopeMissing
	}
	return nil
}

func (s *SQLiteStorage) GetFeatureScope(ctx context.Context, scopeID string) (*FeatureScope, error) {
	query := `SELECT id, feature_id, name, slug, permission, scope_limit, metadata, created_at, updated_at FROM feature_scopes WHERE id=?`
	row := s.q(ctx).QueryRowContext(ctx, query, scopeID)
	return s.scanFeatureScope(row)
}

func (s *SQLiteStorage) ListFeatureScopes(ctx context.Context, featureID string) ([]*FeatureScope, error) {
	query := `SELECT id, feature_id, name, slug, permission, scope_limit, metadata, created_at, updated_at FROM feature_scopes WHERE feature_id=? ORDER BY name`
	rows, err := s.q(ctx).QueryContext(ctx, query, featureID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	scopes := make([]*FeatureScope, 0)
	for rows.Next() {
		scope, err := s.scanFeatureScopeRow(rows)
		if err != nil {
			return nil, err
		}
		scopes = append(scopes, scope)
	}
	return scopes, rows.Err()
}

func (s *SQLiteStorage) DeleteFeatureScope(ctx context.Context, scopeID string) error {
	defer s.invalidateEntitlements()
	query := `DELETE FROM feature_scopes WHERE id=?`
	result, err := s.q(ctx).ExecContext(ctx, query, scopeID)
	if err != nil {
		return err
	}
	rowsAffected, _ := result.RowsAffected()
	if rowsAffected == 0 {
		return errFeatureScopeMissing
	}
	return nil
}

func (s *SQLiteStorage) scanFeatureScope(scanner productRowScanner) (*FeatureScope, error) {
	scope := &FeatureScope{}
	var permission string
	var metadataJSON sql.NullString
	var createdAt, updatedAt sqliteTimeValue
	err := scanner.Scan(&scope.ID, &scope.FeatureID, &scope.Name, &scope.Slug,
		&permission, &scope.Limit, &metadataJSON,
		&createdAt, &updatedAt)
	if err == sql.ErrNoRows {
		return nil, errFeatureScopeMissing
	}
	if err != nil {
		return nil, err
	}
	scope.Permission = ScopePermission(permission)
	scope.CreatedAt = createdAt.Time
	scope.UpdatedAt = updatedAt.Time
	if metadataJSON.Valid && metadataJSON.String != "" {
		json.Unmarshal([]byte(metadataJSON.String), &scope.Metadata)
	}
	return scope, nil
}

func (s *SQLiteStorage) scanFeatureScopeRow(scanner productRowScanner) (*FeatureScope, error) {
	scope := &FeatureScope{}
	var permission string
	var metadataJSON sql.NullString
	var createdAt, updatedAt sqliteTimeValue
	err := scanner.Scan(&scope.ID, &scope.FeatureID, &scope.Name, &scope.Slug,
		&permission, &scope.Limit, &metadataJSON,
		&createdAt, &updatedAt)
	if err != nil {
		return nil, err
	}
	scope.Permission = ScopePermission(permission)
	scope.CreatedAt = createdAt.Time
	scope.UpdatedAt = updatedAt.Time
	if metadataJSON.Valid && metadataJSON.String != "" {
		json.Unmarshal([]byte(metadataJSON.String), &scope.Metadata)
	}
	return scope, nil
}

// ==================== Plan Feature Storage Methods ====================

func (s *SQLiteStorage) SavePlanFeature(ctx context.Context, pf *PlanFeature) error {
	defer s.invalidateEntitlements()
	if pf == nil {
		return fmt.Errorf("plan feature is nil")
	}
	now := time.Now()
	if pf.CreatedAt.IsZero() {
		pf.CreatedAt = now
	}
	pf.UpdatedAt = now

	overridesJSON, err := json.Marshal(pf.ScopeOverrides)
	if err != nil {
		return err
	}

	query := `INSERT INTO plan_features (id, plan_id, feature_id, enabled, scope_overrides, created_at, updated_at)
			  VALUES (?, ?, ?, ?, ?, ?, ?)`
	_, err = s.q(ctx).ExecContext(ctx, query,
		pf.ID, pf.PlanID, pf.FeatureID, pf.Enabled, string(overridesJSON),
		pf.CreatedAt, pf.UpdatedAt)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE constraint failed") {
			return errPlanFeatureExists
		}
		return err
	}
	return nil
}

func (s *SQLiteStorage) UpdatePlanFeature(ctx context.Context, pf *PlanFeature) error {
	defer s.invalidateEntitlements()
	if pf == nil {
		return fmt.Errorf("plan feature is nil")
	}
	pf.UpdatedAt = time.Now()

	overridesJSON, err := json.Marshal(pf.ScopeOverrides)
	if err != nil {
		return err
	}

	query := `UPDATE plan_features SET enabled=?, scope_overrides=?, updated_at=? WHERE plan_id=? AND feature_id=?`
	result, err := s.q(ctx).ExecContext(ctx, query,
		pf.Enabled, string(overridesJSON), pf.UpdatedAt,
		pf.PlanID, pf.FeatureID)
	if err != nil {
		return err
	}
	rowsAffected, _ := result.RowsAffected()
	if rowsAffected == 0 {
		return errPlanFeatureMissing
	}
	return nil
}

func (s *SQLiteStorage) GetPlanFeature(ctx context.Context, planID, featureID string) (*PlanFeature, error) {
	query := `SELECT id, plan_id, feature_id, enabled, scope_overrides, created_at, updated_at FROM plan_features WHERE plan_id=? AND feature_id=?`
	row := s.q(ctx).QueryRowContext(ctx, query, planID, featureID)
	return s.scanPlanFeature(row)
}

func (s *SQLiteStorage) ListPlanFeatures(ctx context.Context, planID string) ([]*PlanFeature, error) {
	query := `SELECT id, plan_id, feature_id, enabled, scope_overrides, created_at, updated_at FROM plan_features WHERE plan_id=?`
	rows, err := s.q(ctx).QueryContext(ctx, query, planID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	pfs := make([]*PlanFeature, 0)
	for rows.Next() {
		pf, err := s.scanPlanFeatureRow(rows)
		if err != nil {
			return nil, err
		}
		pfs = append(pfs, pf)
	}
	return pfs, rows.Err()
}

func (s *SQLiteStorage) DeletePlanFeature(ctx context.Context, planID, featureID string) error {
	defer s.invalidateEntitlements()
	query := `DELETE FROM plan_features WHERE plan_id=? AND feature_id=?`
	result, err := s.q(ctx).ExecContext(ctx, query, planID, featureID)
	if err != nil {
		return err
	}
	rowsAffected, _ := result.RowsAffected()
	if rowsAffected == 0 {
		return errPlanFeatureMissing
	}
	return nil
}

func (s *SQLiteStorage) scanPlanFeature(scanner productRowScanner) (*PlanFeature, error) {
	pf := &PlanFeature{}
	var overridesJSON sql.NullString
	var createdAt, updatedAt sqliteTimeValue
	err := scanner.Scan(&pf.ID, &pf.PlanID, &pf.FeatureID, &pf.Enabled, &overridesJSON,
		&createdAt, &updatedAt)
	if err == sql.ErrNoRows {
		return nil, errPlanFeatureMissing
	}
	if err != nil {
		return nil, err
	}
	pf.CreatedAt = createdAt.Time
	pf.UpdatedAt = updatedAt.Time
	if overridesJSON.Valid && overridesJSON.String != "" {
		json.Unmarshal([]byte(overridesJSON.String), &pf.ScopeOverrides)
	}
	return pf, nil
}

func (s *SQLiteStorage) scanPlanFeatureRow(scanner productRowScanner) (*PlanFeature, error) {
	pf := &PlanFeature{}
	var overridesJSON sql.NullString
	var createdAt, updatedAt sqliteTimeValue
	err := scanner.Scan(&pf.ID, &pf.PlanID, &pf.FeatureID, &pf.Enabled, &overridesJSON,
		&createdAt, &updatedAt)
	if err != nil {
		return nil, err
	}
	pf.CreatedAt = createdAt.Time
	pf.UpdatedAt = updatedAt.Time
	if overridesJSON.Valid && overridesJSON.String != "" {
		json.Unmarshal([]byte(overridesJSON.String), &pf.ScopeOverrides)
	}
	return pf, nil
}

// ==================== Entitlement Computation ====================

func (s *SQLiteStorage) ComputeLicenseEntitlements(ctx context.Context, productID, planID string) (*LicenseEntitlements, error) {
	if cached := s.cachedEntitlements(productID, planID); cached != nil {
		return cached, nil
	}
	// Get product
	product, err := s.GetProduct(ctx, productID)
	if err != nil {
		return nil, err
	}

	// Get plan
	plan, err := s.GetPlan(ctx, planID)
	if err != nil {
		return nil, err
	}

	if plan.ProductID != productID {
		return nil, fmt.Errorf("plan does not belong to the specified product")
	}

	entitlements := &LicenseEntitlements{
		ProductID:   product.ID,
		ProductSlug: product.Slug,
		PlanID:      plan.ID,
		PlanSlug:    plan.Slug,
		Features:    make(map[string]FeatureGrant),
	}

	// Get all plan features
	planFeatures, err := s.ListPlanFeatures(ctx, planID)
	if err != nil {
		return nil, err
	}

	for _, pf := range planFeatures {
		feature, err := s.GetFeature(ctx, pf.FeatureID)
		if err != nil {
			continue
		}

		if !pf.Enabled {
			continue
		}

		featureGrant := buildFeatureGrant(feature)

		// Get all scopes for this feature
		scopes, err := s.ListFeatureScopes(ctx, feature.ID)
		if err != nil {
			continue
		}

		for _, scope := range scopes {
			var override *ScopeOverride
			if value, hasOverride := pf.ScopeOverrides[scope.ID]; hasOverride {
				override = &value
			} else if value, hasOverride := pf.ScopeOverrides[scope.Slug]; hasOverride {
				override = &value
			}
			scopeGrant := buildScopeGrant(scope, override)

			featureGrant.Scopes[scope.Slug] = scopeGrant
		}

		entitlements.Features[feature.Slug] = featureGrant
	}

	s.storeEntitlements(productID, planID, entitlements)
	return entitlements, nil
}

// ==================== Subscription Storage Methods ====================

var errSubscriptionMissing = fmt.Errorf("subscription not found")
var errSubscriptionExists = fmt.Errorf("subscription already exists")

func (s *SQLiteStorage) SaveSubscription(ctx context.Context, sub *Subscription) error {
	if sub == nil {
		return fmt.Errorf("subscription is nil")
	}
	now := time.Now()
	if sub.CreatedAt.IsZero() {
		sub.CreatedAt = now
	}
	sub.UpdatedAt = now
	normalizeSubscriptionBillingDefaults(sub)
	sub.Version = 1

	query := `INSERT INTO subscriptions (id, client_id, product_id, plan_id, license_id, status, start_date, end_date, billing_cycle, next_billing_date, cancelled_at, cancel_reason, auto_renew, collection_method, gateway_id, payment_method_id, gateway_customer_id, gateway_subscription_id, quantity, grace_period_days, failure_count, last_reminder_at, next_reminder_at, approval_status, created_at, updated_at, version)
			  VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)`
	_, err := s.q(ctx).ExecContext(ctx, query,
		sub.ID, sub.ClientID, sub.ProductID, sub.PlanID, nullString(sub.LicenseID),
		sub.Status, sub.StartDate, sub.EndDate, sub.BillingCycle,
		nullTime(sub.NextBillingDate), nullTime(sub.CancelledAt), nullString(sub.CancelReason),
		boolToInt(sub.AutoRenew), sub.CollectionMethod, nullString(sub.GatewayID), nullString(sub.PaymentMethodID),
		nullString(sub.GatewayCustomerID), nullString(sub.GatewaySubscriptionID), sub.Quantity, sub.GracePeriodDays,
		sub.FailureCount, nullTime(sub.LastReminderAt), nullTime(sub.NextReminderAt), nullString(sub.ApprovalStatus),
		sub.CreatedAt, sub.UpdatedAt)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE constraint failed") {
			return errSubscriptionExists
		}
		return err
	}
	return nil
}

func (s *SQLiteStorage) UpdateSubscription(ctx context.Context, sub *Subscription) error {
	if sub == nil {
		return fmt.Errorf("subscription is nil")
	}
	sub.UpdatedAt = time.Now()
	normalizeSubscriptionBillingDefaults(sub)

	query := `UPDATE subscriptions SET client_id=?, product_id=?, plan_id=?, license_id=?, status=?, start_date=?, end_date=?, billing_cycle=?, next_billing_date=?, cancelled_at=?, cancel_reason=?, auto_renew=?, collection_method=?, gateway_id=?, payment_method_id=?, gateway_customer_id=?, gateway_subscription_id=?, quantity=?, grace_period_days=?, failure_count=?, last_reminder_at=?, next_reminder_at=?, approval_status=?, updated_at=?, version=version+1 WHERE id=? AND (? = 0 OR version = ?)`
	result, err := s.q(ctx).ExecContext(ctx, query,
		sub.ClientID, sub.ProductID, sub.PlanID, nullString(sub.LicenseID),
		sub.Status, sub.StartDate, sub.EndDate, sub.BillingCycle,
		nullTime(sub.NextBillingDate), nullTime(sub.CancelledAt), nullString(sub.CancelReason),
		boolToInt(sub.AutoRenew), sub.CollectionMethod, nullString(sub.GatewayID), nullString(sub.PaymentMethodID),
		nullString(sub.GatewayCustomerID), nullString(sub.GatewaySubscriptionID), sub.Quantity, sub.GracePeriodDays,
		sub.FailureCount, nullTime(sub.LastReminderAt), nullTime(sub.NextReminderAt), nullString(sub.ApprovalStatus),
		sub.UpdatedAt, sub.ID, sub.Version, sub.Version)
	if err != nil {
		return err
	}
	rowsAffected, _ := result.RowsAffected()
	if rowsAffected == 0 {
		if sub.Version > 0 {
			if _, gerr := s.GetSubscription(ctx, sub.ID); gerr == nil {
				return ErrVersionConflict
			}
		}
		return errSubscriptionMissing
	}
	sub.Version++
	return nil
}

func (s *SQLiteStorage) GetSubscription(ctx context.Context, subID string) (*Subscription, error) {
	query := subscriptionSelectSQL() + ` WHERE id=?`
	row := s.q(ctx).QueryRowContext(ctx, query, subID)
	return s.scanSubscription(row)
}

func (s *SQLiteStorage) ListSubscriptions(ctx context.Context) ([]*Subscription, error) {
	query := subscriptionSelectSQL() + ` ORDER BY created_at DESC`
	rows, err := s.q(ctx).QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	subs := make([]*Subscription, 0)
	for rows.Next() {
		sub, err := s.scanSubscriptionRow(rows)
		if err != nil {
			return nil, err
		}
		subs = append(subs, sub)
	}
	return subs, rows.Err()
}

func (s *SQLiteStorage) ListSubscriptionsByClient(ctx context.Context, clientID string) ([]*Subscription, error) {
	query := subscriptionSelectSQL() + ` WHERE client_id=? ORDER BY created_at DESC`
	rows, err := s.q(ctx).QueryContext(ctx, query, clientID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	subs := make([]*Subscription, 0)
	for rows.Next() {
		sub, err := s.scanSubscriptionRow(rows)
		if err != nil {
			return nil, err
		}
		subs = append(subs, sub)
	}
	return subs, rows.Err()
}

func (s *SQLiteStorage) DeleteSubscription(ctx context.Context, subID string) error {
	var invoices int
	if err := s.q(ctx).QueryRowContext(ctx, `SELECT COUNT(*) FROM billing_invoices WHERE subscription_id = ?`, subID).Scan(&invoices); err != nil {
		return err
	}
	if invoices > 0 {
		return fmt.Errorf("%w: subscription %s has %d invoice(s); cancel it instead of deleting financial history", ErrProductInUse, subID, invoices)
	}
	query := `DELETE FROM subscriptions WHERE id=?`
	result, err := s.q(ctx).ExecContext(ctx, query, subID)
	if err != nil {
		return err
	}
	rowsAffected, _ := result.RowsAffected()
	if rowsAffected == 0 {
		return errSubscriptionMissing
	}
	return nil
}

func subscriptionSelectSQL() string {
	return `SELECT id, client_id, product_id, plan_id, license_id, status, start_date, end_date, billing_cycle, next_billing_date, cancelled_at, cancel_reason, auto_renew, collection_method, gateway_id, payment_method_id, gateway_customer_id, gateway_subscription_id, quantity, grace_period_days, failure_count, last_reminder_at, next_reminder_at, approval_status, created_at, updated_at, version FROM subscriptions`
}

func normalizeSubscriptionBillingDefaults(sub *Subscription) {
	if sub.CollectionMethod == "" {
		sub.CollectionMethod = CollectionMethodAutomatic
	}
	if sub.Quantity < 1 {
		sub.Quantity = 1
	}
	if sub.GracePeriodDays < 0 {
		sub.GracePeriodDays = 0
	}
	if sub.ApprovalStatus == "" {
		sub.ApprovalStatus = ApprovalStatusApproved
	}
}

func (s *SQLiteStorage) scanSubscription(scanner productRowScanner) (*Subscription, error) {
	sub := &Subscription{}
	var licenseID, cancelReason, collectionMethod, gatewayID, paymentMethodID, gatewayCustomerID, gatewaySubscriptionID, approvalStatus sql.NullString
	var autoRenew int
	var startDate, endDate, nextBillingDate, cancelledAt, lastReminderAt, nextReminderAt, createdAt, updatedAt sqliteTimeValue
	err := scanner.Scan(&sub.ID, &sub.ClientID, &sub.ProductID, &sub.PlanID, &licenseID,
		&sub.Status, &startDate, &endDate, &sub.BillingCycle,
		&nextBillingDate, &cancelledAt, &cancelReason,
		&autoRenew, &collectionMethod, &gatewayID, &paymentMethodID, &gatewayCustomerID, &gatewaySubscriptionID,
		&sub.Quantity, &sub.GracePeriodDays, &sub.FailureCount, &lastReminderAt, &nextReminderAt, &approvalStatus,
		&createdAt, &updatedAt, &sub.Version)
	if err == sql.ErrNoRows {
		return nil, errSubscriptionMissing
	}
	if err != nil {
		return nil, err
	}
	sub.LicenseID = licenseID.String
	sub.StartDate = startDate.Time
	sub.EndDate = endDate.Time
	sub.NextBillingDate = nextBillingDate.Time
	sub.CancelledAt = cancelledAt.Time
	sub.CancelReason = cancelReason.String
	sub.AutoRenew = intToBool(autoRenew)
	sub.CollectionMethod = collectionMethod.String
	sub.GatewayID = gatewayID.String
	sub.PaymentMethodID = paymentMethodID.String
	sub.GatewayCustomerID = gatewayCustomerID.String
	sub.GatewaySubscriptionID = gatewaySubscriptionID.String
	sub.LastReminderAt = lastReminderAt.Time
	sub.NextReminderAt = nextReminderAt.Time
	sub.ApprovalStatus = approvalStatus.String
	sub.CreatedAt = createdAt.Time
	sub.UpdatedAt = updatedAt.Time
	normalizeSubscriptionBillingDefaults(sub)
	return sub, nil
}

func (s *SQLiteStorage) scanSubscriptionRow(scanner productRowScanner) (*Subscription, error) {
	sub := &Subscription{}
	var licenseID, cancelReason, collectionMethod, gatewayID, paymentMethodID, gatewayCustomerID, gatewaySubscriptionID, approvalStatus sql.NullString
	var autoRenew int
	var startDate, endDate, nextBillingDate, cancelledAt, lastReminderAt, nextReminderAt, createdAt, updatedAt sqliteTimeValue
	err := scanner.Scan(&sub.ID, &sub.ClientID, &sub.ProductID, &sub.PlanID, &licenseID,
		&sub.Status, &startDate, &endDate, &sub.BillingCycle,
		&nextBillingDate, &cancelledAt, &cancelReason,
		&autoRenew, &collectionMethod, &gatewayID, &paymentMethodID, &gatewayCustomerID, &gatewaySubscriptionID,
		&sub.Quantity, &sub.GracePeriodDays, &sub.FailureCount, &lastReminderAt, &nextReminderAt, &approvalStatus,
		&createdAt, &updatedAt, &sub.Version)
	if err != nil {
		return nil, err
	}
	sub.LicenseID = licenseID.String
	sub.StartDate = startDate.Time
	sub.EndDate = endDate.Time
	sub.NextBillingDate = nextBillingDate.Time
	sub.CancelledAt = cancelledAt.Time
	sub.CancelReason = cancelReason.String
	sub.AutoRenew = intToBool(autoRenew)
	sub.CollectionMethod = collectionMethod.String
	sub.GatewayID = gatewayID.String
	sub.PaymentMethodID = paymentMethodID.String
	sub.GatewayCustomerID = gatewayCustomerID.String
	sub.GatewaySubscriptionID = gatewaySubscriptionID.String
	sub.LastReminderAt = lastReminderAt.Time
	sub.NextReminderAt = nextReminderAt.Time
	sub.ApprovalStatus = approvalStatus.String
	sub.CreatedAt = createdAt.Time
	sub.UpdatedAt = updatedAt.Time
	normalizeSubscriptionBillingDefaults(sub)
	return sub, nil
}
