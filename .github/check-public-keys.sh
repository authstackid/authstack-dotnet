#!/usr/bin/env bash
# The package trusts only the license public keys compiled into it, and leaves out an entry that isn't one, so a
# release packed with none, or with a mistyped one, would refuse every license key. Stops the run unless
# AuthStackLicensePublicKeys holds 32-byte keys in hex, comma-separated: publish.yml sets it from AUTHSTACK_PUBLIC_KEY.
set -euo pipefail

if ! printf '%s' "${AuthStackLicensePublicKeys:-}" | grep -Eqx '[0-9A-Fa-f]{64}(,[0-9A-Fa-f]{64})*'; then
  echo "::error::The AUTHSTACK_PUBLIC_KEY secret must hold the portal's license public key, 64 hex digits, or several comma-separated. A package packed without it refuses every license key."
  exit 1
fi
echo "License public keys: $(printf '%s\n' "$AuthStackLicensePublicKeys" | awk -F, '{ print NF }')"
