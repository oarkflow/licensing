//go:build distribution

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"strings"

	licensingclient "github.com/oarkflow/licensing/pkg/client"
)

func runWithDistributionLicense(ctx context.Context, run func(context.Context)) {
	cfg, err := loadDistributionLicenseConfig()
	if err != nil {
		log.Fatalf("Distribution license configuration failed: %v", err)
	}
	licenseData, err := verifyDistributionLicense(cfg)
	if err != nil {
		log.Fatalf("Distribution license activation/verification failed: %v", err)
	}
	if err := validateDistributionLicense(cfg, licenseData.ProductID, licenseData.IsRevoked, licenseData.ExpiresAt, licenseData.HasFeature); err != nil {
		log.Fatalf("Distribution license rejected: %v", err)
	}
	log.Printf("Distribution license verified: plan=%s client=%s", licenseData.PlanSlug, licenseData.ClientID)
	run(ctx)
}

func verifyDistributionLicense(cfg distributionLicenseConfig) (*licensingclient.LicenseData, error) {
	serverURL := strings.TrimSpace(os.Getenv("LICENSE_SERVER_DISTRIBUTION_SERVER_URL"))
	keyPath := strings.TrimSpace(os.Getenv("LICENSE_SERVER_DISTRIBUTION_TRUSTED_SIGNING_KEY_PATH"))
	if serverURL == "" || keyPath == "" {
		return nil, fmt.Errorf("LICENSE_SERVER_DISTRIBUTION_SERVER_URL and LICENSE_SERVER_DISTRIBUTION_TRUSTED_SIGNING_KEY_PATH are required")
	}
	trustedKey, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, fmt.Errorf("read trusted distribution signing key: %w", err)
	}
	client, err := licensingclient.New(licensingclient.Config{
		AppName:                     "Licensing Server",
		AppVersion:                  buildVersion,
		ProductID:                   cfg.ProductID,
		ServerURL:                   serverURL,
		ConfigDir:                   distributionLicenseConfigDir(),
		DeviceKeyFile:               distributionLicenseDeviceKeyFile(),
		DeviceKeyProvider:           "auto",
		TrustedSigningPublicKeysPEM: []string{string(trustedKey)},
	})
	if err != nil {
		return nil, fmt.Errorf("create distribution licensing client: %w", err)
	}
	if !client.IsActivated() {
		credentialsPath := strings.TrimSpace(os.Getenv("LICENSE_SERVER_DISTRIBUTION_CREDENTIALS_FILE"))
		if credentialsPath == "" {
			return nil, fmt.Errorf("distribution license is not activated; set LICENSE_SERVER_DISTRIBUTION_CREDENTIALS_FILE for first activation")
		}
		data, err := os.ReadFile(credentialsPath)
		if err != nil {
			return nil, fmt.Errorf("read distribution credentials: %w", err)
		}
		var credentials struct {
			Email      string `json:"email"`
			ClientID   string `json:"client_id"`
			LicenseKey string `json:"license_key"`
		}
		if err := json.Unmarshal(data, &credentials); err != nil {
			return nil, fmt.Errorf("parse distribution credentials: %w", err)
		}
		if credentials.Email == "" || credentials.ClientID == "" || credentials.LicenseKey == "" {
			return nil, fmt.Errorf("distribution credentials require email, client_id, and license_key")
		}
		if err := client.Activate(credentials.Email, credentials.ClientID, credentials.LicenseKey); err != nil {
			return nil, err
		}
	}
	return client.Verify()
}
