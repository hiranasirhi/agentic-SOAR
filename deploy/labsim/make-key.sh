#!/bin/sh
# Creates the lab-sim SSH key pair in secrets/ (git-ignored). Lab use only.
cd "$(dirname "$0")/../.." || exit 1
mkdir -p secrets
[ -f secrets/labsim_ed25519 ] || ssh-keygen -t ed25519 -N "" -C protego-labsim -f secrets/labsim_ed25519
echo "key: secrets/labsim_ed25519(.pub)"
