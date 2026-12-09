#!/usr/bin/env bash
. bash/shared/default.sh
exec "${SPRK_BIN_DIR:-bin}"/server "${1:-$SERVER_PORTV4}"
