#!/bin/bash
# Makes a throwaway signing key in $GNUPGHOME, for tests of build-repo.sh.
set -euo pipefail
: "${GNUPGHOME:?}"; mkdir -p -m 700 "$GNUPGHOME"
gpg --batch --quiet --pinentry-mode loopback --passphrase '' --quick-generate-key 'antiVirs test key' rsa3072 sign 1d
