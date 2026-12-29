#!/usr/bin/env php
<?php
/**
 * Basic License Verification Example
 *
 * This example demonstrates how to:
 * 1. Load credentials from a JSON file
 * 2. Load and decrypt a stored license file
 * 3. Check license validity and expiration
 * 4. Access license data and check features/scopes
 *
 * Usage:
 *   php index.php --license-file /path/to/.license.dat
 *   php index.php --credentials-file /path/to/credentials.json
 */

declare(strict_types=1);

require_once __DIR__ . '/../../vendor/autoload.php';

use Oarkflow\Licensing\License;
use Oarkflow\Licensing\Client;

/**
 * Parse command line arguments
 */
function parseArgs(): array
{
    $options = getopt('l:c:h', [
        'license-file:',
        'credentials-file:',
        'server-url:',
        'product-id:',
        'config-dir:',
        'trusted-signing-key:',
        'activate',
        'verify',
        'allow-insecure-http',
        'help',
    ]);

    return [
        'license_file' => $options['license-file'] ?? $options['l'] ?? null,
        'credentials_file' => $options['credentials-file'] ?? $options['c'] ?? null,
        'server_url' => $options['server-url'] ?? null,
        'product_id' => $options['product-id'] ?? null,
        'config_dir' => $options['config-dir'] ?? null,
        'trusted_signing_key' => $options['trusted-signing-key'] ?? null,
        'activate' => isset($options['activate']),
        'verify' => isset($options['verify']),
        'allow_insecure_http' => isset($options['allow-insecure-http']),
        'help' => isset($options['help']) || isset($options['h']),
    ];
}

function trustedSigningKeys(?string $path): array
{
    if ($path === null || !is_file($path)) {
        throw new RuntimeException('--trusted-signing-key is required for license verification');
    }
    $pem = file_get_contents($path);
    if ($pem === false) {
        throw new RuntimeException('failed to read trusted signing key');
    }
    return [$pem];
}

/**
 * Print usage information
 */
function printUsage(): void
{
    echo <<<USAGE

PHP Licensing SDK - Basic Example

Usage:
  php index.php --license-file <path>       Load and verify a license file
  php index.php --credentials-file <path>   Load credentials for activation
  php index.php --activate --credentials-file <path> --server-url http://localhost:6601 --allow-insecure-http
  php index.php --verify --credentials-file <path> --server-url http://localhost:6601 --allow-insecure-http

Options:
  --trusted-signing-key <path>   Trusted server RSA public key PEM
  -l, --license-file <path>      Path to stored license file (.license.dat)
  -c, --credentials-file <path>  Path to credentials JSON file
  --server-url <url>             Licensing server URL
  --product-id <id-or-slug>      Product ID/slug for activation or verification
  --config-dir <path>            Local SDK config directory
  --activate                     Activate and save a license file
  --verify                       Verify with the server and refresh the license file
  --allow-insecure-http          Permit http:// server URLs for local development
  -h, --help                     Show this help message

Credentials file format:
  {
    "email": "user@example.com",
    "client_id": "client-123",
    "license_key": "XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX"
  }

USAGE;
}

/**
 * Format a date string for display
 */
function formatDate(string $dateStr): string
{
    $date = new DateTime($dateStr);
    return $date->format('Y-m-d H:i:s');
}

/**
 * Print license information
 * @param array<string,mixed> $license
 */
function printLicenseInfo(array $license): void
{
    echo "\n=== License Information ===\n";
    echo sprintf("ID:            %s\n", $license['id'] ?? 'N/A');
    echo sprintf("Email:         %s\n", $license['email'] ?? 'N/A');
    echo sprintf("Client ID:     %s\n", $license['client_id'] ?? 'N/A');
    echo sprintf("Plan:          %s\n", $license['plan_slug'] ?? 'N/A');
    echo sprintf("Issued:        %s\n", formatDate($license['issued_at'] ?? ''));
    echo sprintf("Expires:       %s\n", formatDate($license['expires_at'] ?? ''));
    echo sprintf("Max Devices:   %d\n", $license['max_devices'] ?? 0);
    echo sprintf("Activations:   %d\n", $license['current_activations'] ?? 0);
    echo sprintf("Check Mode:    %s\n", $license['check_mode'] ?? 'N/A');

    if (!empty($license['is_revoked'])) {
        $reason = $license['revoke_reason'] ?? 'No reason provided';
        echo sprintf("\n⚠️  LICENSE REVOKED: %s\n", $reason);
    }
}

/**
 * Print feature entitlements
 * @param array<string,mixed> $license
 */
function printEntitlements(array $license): void
{
    echo "\n=== Feature Entitlements ===\n";

    if (!isset($license['entitlements']['features'])) {
        echo "No feature entitlements configured for this license.\n";
        echo "Configure a product, plan, and features in the license server\n";
        echo "to enable feature-based access control.\n";
        return;
    }

    echo sprintf("Product: %s\n", $license['entitlements']['product_slug'] ?? 'N/A');
    echo sprintf("Plan:    %s\n", $license['entitlements']['plan_slug'] ?? 'N/A');
    echo "\n";

    // List all features
    foreach ($license['entitlements']['features'] as $slug => $feature) {
        $status = ($feature['enabled'] ?? false) ? "✅ Enabled" : "❌ Disabled";
        echo sprintf("  Feature: %s - %s\n", $slug, $status);

        // List scopes
        if (isset($feature['scopes']) && is_array($feature['scopes'])) {
            foreach ($feature['scopes'] as $scopeSlug => $scope) {
                $permission = $scope['permission'] ?? 'deny';
                if (isset($scope['limit']) && $scope['limit'] > 0) {
                    $permission = sprintf("%s (limit: %d)", $permission, $scope['limit']);
                }
                echo sprintf("    - %s: %s\n", $scopeSlug, $permission);
            }
        }
    }
}

/**
 * Check features
 * @param array<string,mixed> $license
 */
function checkFeatures(array $license): void
{
    echo "\n=== Feature Checks ===\n";

    $features = ['gui', 'cli', 'api', 'premium'];
    foreach ($features as $feat) {
        if (License::hasFeature($license, $feat)) {
            echo sprintf("✅ Feature '%s' is available\n", $feat);
        } else {
            echo sprintf("❌ Feature '%s' is not available\n", $feat);
        }
    }
}

/**
 * Check scopes
 * @param array<string,mixed> $license
 */
function checkScopes(array $license): void
{
    echo "\n=== Scope Checks ===\n";

    $scopes = [
        ['gui', 'list'],
        ['gui', 'create'],
        ['gui', 'update'],
        ['gui', 'delete'],
        ['api', 'read'],
        ['api', 'write'],
    ];

    foreach ($scopes as [$feature, $scope]) {
        $result = License::canPerform($license, $feature, $scope);
        if ($result['allowed']) {
            if ($result['limit'] > 0) {
                echo sprintf("✅ Can %s:%s (limit: %d)\n", $feature, $scope, $result['limit']);
            } else {
                echo sprintf("✅ Can %s:%s\n", $feature, $scope);
            }
        } else {
            echo sprintf("❌ Cannot %s:%s\n", $feature, $scope);
        }
    }
}

/**
 * Main function
 */
function main(): int
{
    echo "=== PHP Licensing SDK - Basic Example ===\n";

    $args = parseArgs();

    if ($args['help']) {
        printUsage();
        return 0;
    }

    // Load credentials file if provided
    if ($args['credentials_file'] !== null) {
        $credPath = $args['credentials_file'];

        if (!file_exists($credPath)) {
            echo sprintf("❌ Credentials file not found: %s\n", $credPath);
            return 1;
        }

        try {
            echo sprintf("📄 Loading credentials from: %s\n", $credPath);
            $creds = License::loadCredentialsFile($credPath);

            if ($args['activate'] || $args['verify']) {
                $client = new Client([
                    'trusted_signing_public_keys_pem' => trustedSigningKeys($args['trusted_signing_key']),
                    'server_url' => $args['server_url'] ?? 'https://localhost:6601',
                    'allow_insecure_http' => $args['allow_insecure_http'],
                    'config_dir' => $args['config_dir'] ?? null,
                    'license_file' => $args['license_file'] ?? null,
                    'product_id' => $args['product_id'] ?? null,
                    'app_name' => 'php-basic-example',
                    'app_version' => '0.3.0',
                ]);
                $result = $args['activate']
                    ? $client->activate($creds, ['product_id' => $args['product_id'], 'license_file' => $args['license_file'] ?? null])
                    : $client->verify($creds, ['product_id' => $args['product_id'], 'license_file' => $args['license_file'] ?? null]);
                echo sprintf("\n✅ %s succeeded\n", $args['activate'] ? 'Activation' : 'Verification');
                echo sprintf("Saved license: %s\n", $args['license_file'] ?? $client->licenseFile());
                $license = License::decrypt($result['stored'], $client->deviceIdentity()['fingerprint'], trustedSigningKeys($args['trusted_signing_key']))['license'];
                printLicenseInfo($license);
                printEntitlements($license);
                return 0;
            }

            echo "\n=== Credentials Loaded ===\n";
            echo sprintf("Email:       %s\n", $creds['email']);
            echo sprintf("Client ID:   %s\n", $creds['client_id']);
            echo sprintf("License Key: %s...\n", substr($creds['license_key'], 0, 10));
            echo "\n✅ Credentials are valid and ready for activation\n";
            echo "Use --activate or --verify with --server-url to contact a licensing server.\n";
        } catch (Exception $e) {
            echo sprintf("❌ Failed to load credentials: %s\n", $e->getMessage());
            return 1;
        }
        return 0;
    }

    // Load and verify license file
    if ($args['license_file'] !== null) {
        $licensePath = $args['license_file'];

        if (!file_exists($licensePath)) {
            echo sprintf("❌ License file not found: %s\n", $licensePath);
            return 1;
        }

        try {
            echo sprintf("📄 Loading license from: %s\n", $licensePath);

            $content = file_get_contents($licensePath);
            if ($content === false) {
                throw new RuntimeException("Failed to read license file");
            }

            $stored = json_decode($content, true, flags: JSON_THROW_ON_ERROR);

            echo "🔍 Verifying signature...\n";
            echo "🔓 Decrypting license...\n";

            $deviceClient = new Client(['trusted_signing_public_keys_pem' => trustedSigningKeys($args['trusted_signing_key']), 'server_url' => $args['server_url'] ?? 'https://localhost:6601', 'config_dir' => $args['config_dir'] ?? null, 'license_file' => $args['license_file'] ?? null]);
            $result = License::decrypt($stored, $deviceClient->deviceIdentity()['fingerprint'], trustedSigningKeys($args['trusted_signing_key']));
            $license = $result['license'];

            echo "✅ License verified and decrypted!\n";

            // Check expiration
            $expiresAt = new DateTime($license['expires_at'] ?? 'now');
            $now = new DateTime();

            if ($now > $expiresAt) {
                echo sprintf("\n❌ LICENSE EXPIRED on %s\n", $expiresAt->format('Y-m-d'));
                return 1;
            }

            $daysLeft = (int) $now->diff($expiresAt)->days;
            if ($daysLeft <= 30) {
                echo sprintf("\n⚠️  License expires in %d days!\n", $daysLeft);
            }

            printLicenseInfo($license);
            printEntitlements($license);
            checkFeatures($license);
            checkScopes($license);

            echo "\n=== Done ===\n";
        } catch (Exception $e) {
            echo sprintf("❌ Failed to verify license: %s\n", $e->getMessage());
            return 1;
        }
        return 0;
    }

    // No arguments provided
    printUsage();
    return 1;
}

exit(main());
