#!/usr/bin/env bash
. bash/shared/default.sh
exec "${SPRK_BIN_DIR:-bin}"/user_keygen "$@"
