#!/bin/sh
# Step-0 clean-environment wrapper for cutover_steps.py.
# Strips inherited environment variables (including PASEO_HOST and PASEO_AGENT_ID)
# and invokes cutover_steps.py in isolated, bytecode-free Python mode.
set -eu
umask 077

KIT=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd -P)
exec /usr/bin/env -i \
    HOME="$HOME" \
    USER="$USER" \
    LOGNAME="$LOGNAME" \
    TERM="${TERM:-}" \
    TMPDIR="${TMPDIR:-}" \
    LANG="${LANG:-}" \
    LC_ALL="C.UTF-8" \
    PATH="/usr/bin:/bin:/usr/sbin:/sbin" \
    /usr/bin/python3 -I -B "$KIT/cutover_steps.py" "$@"
