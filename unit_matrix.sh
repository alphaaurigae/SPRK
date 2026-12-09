#!/usr/bin/env bash
set -euo pipefail
. bash/shared/default.sh
check_workdir

SUITE="${1:-main}"
STATE_FILE="${UNIT_MATRIX_STATE:-${TMPDIR:-/tmp}/sprk_matrix_${SUITE}.state}"
RUN_LIMIT="${UNIT_MATRIX_RUN_LIMIT:-6}"
MAX_TRIES="${UNIT_MATRIX_MAX_TRIES:-80}"
OPENSSL_BIN="${OPENSSL_BIN:-openssl}"
USERS=(ron beth bob)
WANT_ORDERINGS=6

touch "$STATE_FILE"

fp_of_user() {
	"$OPENSSL_BIN" pkey -in "sample/$1.sk.pem" -pubout -outform DER 2>/dev/null | tail -c 2592 | sha256sum | cut -c1-64
}

ordering_key() {
	local u
	for u in "${USERS[@]}"; do
		printf '%s %s\n' "$(fp_of_user "$u")" "$u"
	done | sort | awk '{printf "%s%s", sep, $2; sep="<"}'
}

covered_count() { grep -c . "$STATE_FILE" || true; }

runs=0
tries=0
while (( $(covered_count) < WANT_ORDERINGS && runs < RUN_LIMIT && tries < MAX_TRIES )); do
	for u in "${USERS[@]}"; do
		./keygen_run.sh "$u" --out-dir sample >/dev/null
	done
	tries=$((tries + 1))
	key=$(ordering_key)
	if grep -qxF "$key" "$STATE_FILE"; then
		continue
	fi
	print_status "matrix[$SUITE]: fingerprint ordering $key ($(covered_count)/$WANT_ORDERINGS covered)"
	UNIT_SUITE="$SUITE" ./unit.sh
	echo "$key" >> "$STATE_FILE"
	runs=$((runs + 1))
done

print_status "matrix[$SUITE]: covered $(covered_count)/$WANT_ORDERINGS orderings"
[[ $(covered_count) -ge $WANT_ORDERINGS ]] || print_warning "matrix[$SUITE]: more runs needed (state: $STATE_FILE)"
