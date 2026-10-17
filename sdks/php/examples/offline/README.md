PHP Offline SDK Example

This example shows how to verify an offline signed bundle and sync the revocation manifest.

Usage:
  php index.php --server https://localhost:6601 --bundle /path/to/bundle.json --cache /tmp/licensing-cache --key-id KEY_ID --public-key trusted-ed25519.pem --device-fingerprint DEVICE_FP
