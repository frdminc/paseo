#!/bin/sh
# Run the reviewed macOS cutover in a persistent physical console terminal.
# Enforces external kit manifest verification on both Macs and mandatory
# fresh controller + mac canary admission before every forward bigmac mutation.
set -eu
umask 077

TARGET_MAC=${1:?usage: mac-offline.sh HOST RUN_DIR}
RUN=${2:?usage: mac-offline.sh HOST RUN_DIR}
case "$TARGET_MAC" in mac|bigmac) ;; *) exit 2 ;; esac
KIT=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd -P)
REPO_ROOT=$(CDPATH='' cd -- "$KIT/../.." && pwd -P)

CS() {
    /bin/sh "$KIT/cs.sh" --host "$TARGET_MAC" "$@"
}

verify_forward_gate() {
    if [ -z "${PASEO_ROLLOUT_KIT_MANIFEST:-}" ]; then
        printf 'STOP PASEO_ROLLOUT_KIT_MANIFEST must be set for external kit verification\n' >&2
        exit 2
    fi
    /usr/bin/python3 -I -B "$KIT/mac_canary_receipt.py" verify-kit \
        --repo-root "$REPO_ROOT" \
        --manifest "$PASEO_ROLLOUT_KIT_MANIFEST" >/dev/null
    if [ "$TARGET_MAC" = "bigmac" ]; then
        /usr/bin/python3 -I -B "$KIT/mac_canary_receipt.py" verify \
            --host bigmac \
            --receipt "${PASEO_ROLLOUT_CANARY_RECEIPT:?PASEO_ROLLOUT_CANARY_RECEIPT required on bigmac}" \
            --pins-file "${PASEO_ROLLOUT_PINS_FILE:?PASEO_ROLLOUT_PINS_FILE required on bigmac}" \
            --control-state "${PASEO_ROLLOUT_CONTROL_STATE:?PASEO_ROLLOUT_CONTROL_STATE required on bigmac}" \
            --kit-manifest "$PASEO_ROLLOUT_KIT_MANIFEST" \
            --repo-root "$REPO_ROOT" \
            --require-offline-handoff >/dev/null
    fi
}

gate_prompt() {
    printf '\n%s\n' "$1"
    printf '%s\n' 'Tell the rollout lead through the separate channel. Press Return only after the lead says to continue.'
    IFS= read -r answer
    test -z "$answer"
}

trap 'printf "\nInterrupted. Keep the current network state and report the displayed step to the rollout lead.\n" >&2; exit 1' INT TERM
verify_forward_gate
CS quiet-check --run-dir "$RUN"
gate_prompt 'OFFLINE PREPARATION. Leave vendor Paseo open. Never click Install or Restart to Update. Once the lead confirms, remove connectivity by any means. Then press Return to start the offline checks.'
if ! CS quit-gate --run-dir "$RUN" --target old --phase before --retry-network; then
    CS window-facts --run-dir "$RUN" --window vendor
    exit 1
fi

printf '\nAFTER MANUAL QUIT. When the vendor window closes, stay offline and press Return immediately for the after gate.\n'
IFS= read -r after_quit
test -z "$after_quit"
if ! CS quit-gate --run-dir "$RUN" --target old --phase after; then
    CS window-facts --run-dir "$RUN" --window vendor
    exit 1
fi

if ! CS stop-check --run-dir "$RUN" --expect-stopped; then
    CS stop-check --run-dir "$RUN"
    verify_forward_gate
    gate_prompt 'STEP 4 STOP. Open the fresh stop approval when directed. Click Allow only on the matching dialog and enter any OS password in the local Terminal.'
    CS stop --run-dir "$RUN" --apply
    CS stop-check --run-dir "$RUN" --expect-stopped
fi

CS snapshot --run-dir "$RUN"
verify_forward_gate
gate_prompt 'STEP 5 SNAPSHOT. Open the fresh snapshot approval when directed. Click Allow only on the matching dialog.'
CS snapshot --run-dir "$RUN" --apply

CS stage --run-dir "$RUN"
verify_forward_gate
gate_prompt 'STEP 6 STAGE. Open the fresh stage approval when directed. Click Allow only on the matching dialog.'
CS stage --run-dir "$RUN" --apply

CS swap --run-dir "$RUN"
verify_forward_gate
gate_prompt 'STEP 7 SWAP. Open the fresh swap approval when directed. Click Allow only on the matching dialog.'
CS swap --run-dir "$RUN" --apply
printf '\nFORK SWAP COMPLETE. Leave the app closed. Report the result and reconnect only at the reviewed reconnection point.\n'
