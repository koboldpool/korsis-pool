#!/bin/sh
# Kobold Pool Korsis payout wrapper (13 Dec 2026). Reads the pool wallet password from the mounted
# file into the environment (korsis-wallet reads KORSIS_WALLET_PASSWORD); it never goes on a command line.
set -eu
KORSIS_WALLET_PASSWORD="$(cat /run/pool-pass)"
export KORSIS_WALLET_PASSWORD
exec python3 -I /usr/local/lib/korsis/payout.py "$@"
