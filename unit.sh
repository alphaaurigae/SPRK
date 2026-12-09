#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/bash/shared/default.sh"

FP_BETH_FROM_RON=""
FP_RON_FROM_BETH=""
FP_BOB_FROM_RON=""
FP_BOB_FROM_BETH=""
FP_RON_FROM_BOB=""
FP_BETH_FROM_BOB=""

TMUX_SESSION="sprk_test_$$"

DELAY_SERVER_START="1"
DELAY_USER_CONNECT_INIT="0.3"
DELAY_USER_CONNECT_EST="0.3"
DELAY_USER_HELLO_MSG="0.3"
DELAY_USER_LISTUSER="0.3"
DELAY_USER_SHOW_PUBK="0.3"
DELAY_USER_QUIT="0.3"
DELAY_TMUX_SHUTDOWN="0.3"

PASSED_CHECKS=()
HAS_FAILED="false"
FAILED_DESC=""
FAILED_PATTERN=""
FAILED_OUTPUT=""
FAILED_TARGET=""

declare -A CLIENT_EXPECTED_EXIT
CLIENT_EXPECTED_EXIT[bob]=true

send_cmd() {
	local target=$1 cmd=$2 desc=${3:-""}
	printf "%s%s%s%s\n" "${BOLD}${WHITE}" "STATUS:" "${RESET}" " >>> Sending to $target: '$cmd' $desc" >&2
	tmux send-keys -t "$TMUX_SESSION:$target" "$cmd" C-m
}

dump_all_panes() {
	local w
	for w in server ron beth bob; do
		tmux capture-pane -p -S -5000 -t "$TMUX_SESSION:$w" > "${UNIT_ARTIFACT_DIR:-/tmp}/sprk_unit_${w}.log" 2>/dev/null || true
	done
}

print_final_failure_banner() {
	dump_all_panes
	printf "%s%s%s\n" "${BOLD}${BRIGHT_RED}" "TEST FAILED" "${RESET}"
	printf "\n%s%s%s\n" "${BOLD}${WHITE}" "FAILED CHECK:" "${RESET}"
	printf "   %s%s%s\n" "${BOLD}${BRIGHT_RED}" "$FAILED_DESC" "${RESET}"
	printf "\n%s%s%s\n" "${BOLD}${WHITE}" "EXPECTED PATTERN:" "${RESET}"
	printf "   %s%s%s\n" "${BOLD}${YELLOW}" "$FAILED_PATTERN" "${RESET}"
	printf "\n%s%s%s\n" "${BOLD}${WHITE}" "LAST OUTPUT FROM $FAILED_TARGET:" "${RESET}"
	printf "%s%s%s\n" "${BOLD}${WHITE}" "$FAILED_OUTPUT" "${RESET}"
	printf "%s%s%s\n" "${BOLD}${BRIGHT_RED}" "TEST SUITE ABORTED" "${RESET}"
}

check_output() {
	local target=$1 pattern=$2 desc=$3 timeout=$(( ${4:-2} * ${UNIT_TIMEOUT_SCALE:-1} )) baseline_count=${5:-} waited=0 grace_period=3 output="" output_normalized matches=0
	printf "%s\n" "DEBUG: check_output target=${target} pattern=${pattern} baseline=${baseline_count:-none} timeout=${timeout}" >&2
	while (( waited < timeout )); do
		if (( waited >= grace_period )); then
			if ! tmux list-windows -t "$TMUX_SESSION" 2>/dev/null | grep -qE "^[0-9]+: $target([*[:space:]]|$)"; then
				HAS_FAILED=true; FAILED_DESC="Client $target crashed during check: $desc"
				FAILED_TARGET="$target"; FAILED_OUTPUT="tmux window gone"; FAILED_PATTERN="$pattern"
				print_final_failure_banner; exit 1
			fi
		fi
		output=$(tmux capture-pane -p -J -S -3000 -t "$TMUX_SESSION:$target" 2>/dev/null || echo "ERROR: capture failed")
		if [[ -n "$baseline_count" ]]; then
			matches=$(grep -cE "$pattern" <<<"$output" || true)
			if (( matches > baseline_count )); then
				printf "%s%s%s%s\n" "${BOLD}${BRIGHT_GREEN}" "PASS:" "${RESET}" " $desc" >&2
				PASSED_CHECKS+=("$desc"); return 0
			fi
		else
			output_normalized=$(echo "$output" | tr -d '\n\r' | tr -s ' ')
			if echo "$output_normalized" | grep -qE "$pattern"; then
				printf "%s%s%s%s\n" "${BOLD}${BRIGHT_GREEN}" "PASS:" "${RESET}" " $desc" >&2
				PASSED_CHECKS+=("$desc"); return 0
			fi
		fi
		sleep 1; ((waited++))
	done
	HAS_FAILED=true; FAILED_DESC="$desc"; FAILED_PATTERN="$pattern"; FAILED_OUTPUT="$output"; FAILED_TARGET="$target"
	printf "%s%s%s%s\n" "${BOLD}${BRIGHT_RED}" "FAIL:" "${RESET}" " $desc (timeout ${timeout}s)" >&2
	print_final_failure_banner; exit 1
}

count_in_pane() {
	local target=$1 pattern=$2 out
	out=$(tmux capture-pane -p -J -S -5000 -t "$TMUX_SESSION:$target" 2>/dev/null || true)
	grep -cE "$pattern" <<<"$out" || true
}

fail_check() {
	local target=$1 pattern=$2 desc=$3 output=${4:-}
	HAS_FAILED=true; FAILED_DESC="$desc"; FAILED_PATTERN="$pattern"; FAILED_OUTPUT="$output"; FAILED_TARGET="$target"
	printf "%s%s%s%s\n" "${BOLD}${BRIGHT_RED}" "FAIL:" "${RESET}" " $desc" >&2
	print_final_failure_banner; exit 1
}

pass_check() {
	printf "%s%s%s%s\n" "${BOLD}${BRIGHT_GREEN}" "PASS:" "${RESET}" " $1" >&2
	PASSED_CHECKS+=("$1")
}

wait_for_count() {
	local target=$1 pattern=$2 min=$3 desc=$4 timeout=$(( ${5:-10} * ${UNIT_TIMEOUT_SCALE:-1} )) waited=0 have=0
	while (( waited < timeout )); do
		have=$(count_in_pane "$target" "$pattern")
		if (( have >= min )); then pass_check "$desc"; return 0; fi
		sleep 1; ((waited++))
	done
	fail_check "$target" "$pattern (need >= $min, have $have)" "$desc (timeout ${timeout}s)" "$(tmux capture-pane -p -J -S -200 -t "$TMUX_SESSION:$target" 2>/dev/null || true)"
}

fp_of() {
	case "$1:$2" in
		ron:beth) echo "$FP_BETH_FROM_RON" ;;
		ron:bob) echo "$FP_BOB_FROM_RON" ;;
		beth:ron) echo "$FP_RON_FROM_BETH" ;;
		beth:bob) echo "$FP_BOB_FROM_BETH" ;;
		bob:ron) echo "$FP_RON_FROM_BOB" ;;
		bob:beth) echo "$FP_BETH_FROM_BOB" ;;
	esac
}

send_and_expect() {
	local from=$1 to=$2 text=$3
	send_cmd "$from" "$(fp_of "$from" "$to") $text" "($from->$to)"
	sleep $DELAY_USER_HELLO_MSG
	check_output "$to" "\[.*\] \[$from .*] $text" "$to got '$text' from $from" 6
}

verify_all_directions() {
	local stage=$1 a b
	for a in ron beth bob; do
		for b in ron beth bob; do
			[[ $a == "$b" ]] && continue
			send_and_expect "$a" "$b" "$stage-$a-to-$b"
		done
	done
}

extract_fps_from_client() {
	local client=$1 desc=$2
	printf "%s%s%s%s\n" "${BOLD}${WHITE}" "STATUS:" "${RESET}" " Extracting FPs from $client ($desc)" >&2
	send_cmd "$client" "list users" "(extract FPs)"
	sleep $DELAY_SERVER_START
	local output
	output=$(tmux capture-pane -p -t "$TMUX_SESSION:$client" 2>/dev/null)
	local ron_fp=$(echo "$output" | grep -oE "ron \[([a-f0-9]{64})\]" | grep -oE "[a-f0-9]{64}" | head -1)
	local beth_fp=$(echo "$output" | grep -oE "beth \[([a-f0-9]{64})\]" | grep -oE "[a-f0-9]{64}" | head -1)
	local bob_fp=$(echo "$output" | grep -oE "bob \[([a-f0-9]{64})\]" | grep -oE "[a-f0-9]{64}" | head -1)
	case "$client" in
		ron)  [[ -n "$beth_fp" ]] && FP_BETH_FROM_RON="$beth_fp"; [[ -n "$bob_fp" ]] && FP_BOB_FROM_RON="$bob_fp" ;;
		beth) [[ -n "$ron_fp" ]] && FP_RON_FROM_BETH="$ron_fp"; [[ -n "$bob_fp" ]] && FP_BOB_FROM_BETH="$bob_fp" ;;
		bob)  [[ -n "$ron_fp" ]] && FP_RON_FROM_BOB="$ron_fp"; [[ -n "$beth_fp" ]] && FP_BETH_FROM_BOB="$beth_fp" ;;
	esac
}

cleanup() {
	pkill -f "^${SERVER_BIN} ${SERVER_PORTV4}$" || true
	pkill -f "${CLIENT_BIN}.*${SERVER_PORTV4}" || true
	tmux kill-session -t "$TMUX_SESSION" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

Test_001_Client_help() {
	local out=$("$CLIENT_BIN" 2>&1 || true)
	[[ $out == *"Usage: chat_client"* ]] || return 1
}

EXEC_002_Start_server() {
	tmux new-session -d -s "$TMUX_SESSION" -c "$SCRIPT_DIR"
	tmux rename-window -t "$TMUX_SESSION:0" server
	send_cmd server "$SERVER_BIN $SERVER_PORTV4" "(start server)"
	sleep $DELAY_SERVER_START
	nc -z "$SERVER_IPV4" "$SERVER_PORTV4" || return 1
}

Test_003_Ron_connect() {
	tmux new-window -t "$TMUX_SESSION:1" -n ron
	send_cmd ron "$CLIENT_BIN $SERVER_IPV4 $SERVER_PORTV4 ron $KEY_RON_PEM $CERT_RON --sessionid $SESSION_ID_001" "(ron login)"
	sleep $DELAY_USER_CONNECT_INIT
	check_output ron "TLS handshake successful" "Ron connected"
	sleep $DELAY_USER_CONNECT_EST
	check_output server "connect ron session=.*" "Server sees ron"
}

Test_004_Beth_connect() {
	tmux new-window -t "$TMUX_SESSION:2" -n beth
	send_cmd beth "$CLIENT_BIN $SERVER_IPV4 $SERVER_PORTV4 beth $KEY_BETH_PEM $CERT_BETH --sessionid $SESSION_ID_001" "(beth login)"
	sleep $DELAY_USER_CONNECT_INIT
	check_output beth "TLS handshake successful" "Beth connected"
	check_output beth "peer ron ready" "Beth ready with ron" 10
}

Test_005_Ron_Beth_bidir_messaging() {
	extract_fps_from_client "ron" "after connect"
	extract_fps_from_client "beth" "from Beth's view"
	# Both directions before checking either -- regression test for the fixed
	# cross-direction nonce reuse (both sides at seq=0 simultaneously).
	send_cmd ron "$FP_BETH_FROM_RON hello beth from ron" "(ron->beth)"
	send_cmd beth "$FP_RON_FROM_BETH hello ron from beth" "(beth->ron)"
	sleep $DELAY_USER_HELLO_MSG
	check_output beth "\[.*\] \[ron .*] hello beth from ron" "Beth received from ron"
	check_output ron "\[.*\] \[beth .*] hello ron from beth" "Ron received from beth"
}

Test_006_Bob_connect_and_triangular() {
	tmux new-window -t "$TMUX_SESSION:3" -n bob
	send_cmd bob "$CLIENT_BIN $SERVER_IPV4 $SERVER_PORTV4 bob $KEY_BOB_PEM $CERT_BOB --sessionid $SESSION_ID_001" "(bob login)"
	sleep $DELAY_USER_CONNECT_INIT
	check_output bob "TLS handshake successful" "Bob connected"
	check_output bob "peer ron ready" "Bob ready with ron" 45
	check_output bob "peer beth ready" "Bob ready with beth" 45
	extract_fps_from_client "ron" "after bob"
	extract_fps_from_client "beth" "after bob"
	extract_fps_from_client "bob" "after bob"

	send_cmd ron "$FP_BOB_FROM_RON hi bob from ron" "(ron->bob)"; sleep $DELAY_USER_HELLO_MSG
	check_output bob "\[.*\] \[ron .*] hi bob from ron" "Bob got from ron"
	send_cmd bob "$FP_RON_FROM_BOB hi ron from bob" "(bob->ron)"; sleep $DELAY_USER_HELLO_MSG
	check_output ron "\[.*\] \[bob .*] hi ron from bob" "Ron got from bob"
	send_cmd bob "$FP_BETH_FROM_BOB hi beth from bob" "(bob->beth)"; sleep $DELAY_USER_HELLO_MSG
	check_output beth "\[.*\] \[bob .*] hi beth from bob" "Beth got from bob"
	send_cmd beth "$FP_BOB_FROM_BETH hi bob from beth" "(beth->bob)"; sleep $DELAY_USER_HELLO_MSG
	check_output bob "\[.*\] \[beth .*] hi bob from beth" "Bob got from beth"
}

Test_007_Multi_recipient() {
	send_cmd ron "$FP_BETH_FROM_RON,$FP_BOB_FROM_RON group hello from ron" "(group)"
	sleep $DELAY_USER_HELLO_MSG
	check_output beth "\[.*\] \[ron .*] group hello from ron" "Beth got group"
	check_output bob "\[.*\] \[ron .*] group hello from ron" "Bob got group"
}

Test_008_Beth_disconnect_reconnect_then_message_all() {
	# The user-specified scenario this test exists for: a mid-session
	# disconnect/reconnect of ONE party in a 3-way chat, then verify BOTH
	# directions with BOTH other parties still work afterward -- this is what
	# originally exposed the "reconnect leaves other clients' ready state
	# stale" bug (fixed via the target_fp wire-protocol addition).
	send_cmd beth "q" "(beth disconnects)"
	sleep $DELAY_USER_QUIT
	tmux kill-window -t "$TMUX_SESSION:beth" || true
	sleep $DELAY_TMUX_SHUTDOWN

	tmux new-window -t "$TMUX_SESSION:2" -n beth
	local beth_tls_before beth_ron_ready_before beth_bob_ready_before
	beth_tls_before=$(count_in_pane beth "TLS handshake successful")
	beth_ron_ready_before=$(count_in_pane beth "peer ron ready")
	beth_bob_ready_before=$(count_in_pane beth "peer bob ready")
	send_cmd beth "$CLIENT_BIN $SERVER_IPV4 $SERVER_PORTV4 beth $KEY_BETH_PEM $CERT_BETH --sessionid $SESSION_ID_001" "(beth rejoins)"
	sleep $DELAY_USER_CONNECT_INIT
	check_output beth "TLS handshake successful" "Beth reconnected" 2 "$beth_tls_before"
	check_output beth "peer ron ready" "Beth ready with ron post-reconnect" 45 "$beth_ron_ready_before"
	check_output beth "peer bob ready" "Beth ready with bob post-reconnect" 45 "$beth_bob_ready_before"

	extract_fps_from_client "beth" "post-reconnect"

	send_cmd beth "$FP_BOB_FROM_BETH beth to bob post-reconnect" "(beth->bob)"; sleep $DELAY_USER_HELLO_MSG
	check_output bob "\[.*\] \[beth .*] beth to bob post-reconnect" "Bob got beth's post-reconnect message"
	send_cmd beth "$FP_RON_FROM_BETH beth to ron post-reconnect" "(beth->ron)"; sleep $DELAY_USER_HELLO_MSG
	check_output ron "\[.*\] \[beth .*] beth to ron post-reconnect" "Ron got beth's post-reconnect message"
}

Test_009_Bob_disconnect_ron_beth_continue() {
	send_cmd bob "q" "(bob disconnects)"
	sleep "$DELAY_USER_QUIT"
	tmux kill-window -t "$TMUX_SESSION:bob" 2>/dev/null || true
	sleep "$DELAY_TMUX_SHUTDOWN"
	send_cmd ron "$FP_BETH_FROM_RON ron to beth while bob is down" "(ron->beth)"; sleep $DELAY_USER_HELLO_MSG
	check_output beth "\[.*\] \[ron .*] ron to beth while bob is down" "Beth got ron's message while bob is down"
	send_cmd beth "$FP_RON_FROM_BETH beth to ron while bob is down" "(beth->ron)"; sleep $DELAY_USER_HELLO_MSG
	check_output ron "\[.*\] \[beth .*] beth to ron while bob is down" "Ron got beth's message while bob is down"
}

Test_010_Bob_reconnect_full_triangle_again() {
	tmux kill-window -t "$TMUX_SESSION:bob" 2>/dev/null || true
	if ! tmux new-window -t "$TMUX_SESSION:3" -n bob; then
		fail_check server "free tmux window index 3" "Could not create a fresh Bob window" "$(tmux list-windows -t "$TMUX_SESSION" 2>/dev/null || true)"
	fi
	local bob_tls_before bob_ron_ready_before bob_beth_ready_before
	bob_tls_before=$(count_in_pane bob "TLS handshake successful")
	bob_ron_ready_before=$(count_in_pane bob "peer ron ready")
	bob_beth_ready_before=$(count_in_pane bob "peer beth ready")
	send_cmd bob "$CLIENT_BIN $SERVER_IPV4 $SERVER_PORTV4 bob $KEY_BOB_PEM $CERT_BOB --sessionid $SESSION_ID_001" "(bob reconnects)"
	sleep $DELAY_USER_CONNECT_INIT
	check_output bob "TLS handshake successful" "Bob reconnected" 2 "$bob_tls_before"
	check_output bob "peer ron ready" "Bob ready with ron post-reconnect" 45 "$bob_ron_ready_before"
	check_output bob "peer beth ready" "Bob ready with beth post-reconnect" 45 "$bob_beth_ready_before"

	extract_fps_from_client "bob" "final"
	send_cmd bob "$FP_RON_FROM_BOB bob to ron final" "(bob->ron)"; sleep $DELAY_USER_HELLO_MSG
	check_output ron "\[.*\] \[bob .*] bob to ron final" "Ron got bob's final message"
	send_cmd bob "$FP_BETH_FROM_BOB bob to beth final" "(bob->beth)"; sleep $DELAY_USER_HELLO_MSG
	check_output beth "\[.*\] \[bob .*] bob to beth final" "Beth got bob's final message"
}


Rekey_003_Connect_triangle_no_traffic() {
	tmux new-window -t "$TMUX_SESSION:1" -n ron
	send_cmd ron "$CLIENT_BIN $SERVER_IPV4 $SERVER_PORTV4 ron $KEY_RON_PEM $CERT_RON --sessionid $SESSION_ID_001" "(ron login)"
	sleep $DELAY_USER_CONNECT_INIT
	check_output ron "TLS handshake successful" "Ron connected"
	tmux new-window -t "$TMUX_SESSION:2" -n beth
	send_cmd beth "$CLIENT_BIN $SERVER_IPV4 $SERVER_PORTV4 beth $KEY_BETH_PEM $CERT_BETH --sessionid $SESSION_ID_001" "(beth login)"
	sleep $DELAY_USER_CONNECT_INIT
	check_output beth "peer ron ready" "Beth ready with ron" 10
	tmux new-window -t "$TMUX_SESSION:3" -n bob
	send_cmd bob "$CLIENT_BIN $SERVER_IPV4 $SERVER_PORTV4 bob $KEY_BOB_PEM $CERT_BOB --sessionid $SESSION_ID_001" "(bob login)"
	sleep $DELAY_USER_CONNECT_INIT
	check_output bob "peer ron ready" "Bob ready with ron" 45
	check_output bob "peer beth ready" "Bob ready with beth" 45
	extract_fps_from_client "ron" "rekey suite"
	extract_fps_from_client "beth" "rekey suite"
	extract_fps_from_client "bob" "rekey suite"
}

trigger_rekey_from() {
	local rotator=$1 stage=$2 p q peer_a peer_b
	case "$rotator" in
		ron) peer_a=beth; peer_b=bob ;;
		beth) peer_a=ron; peer_b=bob ;;
		bob) peer_a=ron; peer_b=beth ;;
	esac
	local r_a r_b a_r b_r
	r_a=$(count_in_pane "$rotator" "peer $peer_a ready")
	r_b=$(count_in_pane "$rotator" "peer $peer_b ready")
	a_r=$(count_in_pane "$peer_a" "peer $rotator ready")
	b_r=$(count_in_pane "$peer_b" "peer $rotator ready")
	local rk_before
	rk_before=$(count_in_pane "$peer_a" "peer $rotator rekeyed")

	local i rotated=false got
	for i in 1 2 3 4 5 6 7 8; do
		send_cmd "$rotator" "$(fp_of "$rotator" "$peer_a") $stage-fill-$i" "($rotator->$peer_a fill $i)"
		sleep $DELAY_USER_HELLO_MSG
		local waited=0 limit=$(( 6 * ${UNIT_TIMEOUT_SCALE:-1} ))
		while (( waited < limit )); do
			if (( $(count_in_pane "$peer_a" "peer $rotator rekeyed") > rk_before )); then rotated=true; break; fi
			got=$(count_in_pane "$peer_a" "\\] $stage-fill-$i")
			if (( got >= 1 )); then break; fi
			sleep 1; ((waited++))
		done
		[[ $rotated == true ]] && break
	done
	[[ $rotated == true ]] || fail_check "$rotator" "$peer_a sees '$rotator rekeyed'" "$rotator never rotated its ephemeral key within 8 sends" ""
	pass_check "$rotator rotated its ephemeral key ($stage)"

	wait_for_count "$rotator" "peer $peer_a ready" $((r_a + 1)) "$rotator re-ready with $peer_a after its own rekey ($stage)" 45
	wait_for_count "$rotator" "peer $peer_b ready" $((r_b + 1)) "$rotator re-ready with $peer_b after its own rekey ($stage)" 45
	wait_for_count "$peer_a" "peer $rotator ready" $((a_r + 1)) "$peer_a re-ready with $rotator after its rekey ($stage)" 45
	wait_for_count "$peer_b" "peer $rotator ready" $((b_r + 1)) "$peer_b re-ready with $rotator after its rekey ($stage)" 45
}

Rekey_010_Ron_rotates_all_directions_recover() {
	trigger_rekey_from ron rk1
	verify_all_directions rk1
}

Rekey_011_Bob_rotates_all_directions_recover() {
	trigger_rekey_from bob rk2
	verify_all_directions rk2
}

Rekey_012_Beth_reconnects_after_rekey() {
	send_cmd beth "q" "(beth disconnects)"
	sleep $DELAY_USER_QUIT
	tmux kill-window -t "$TMUX_SESSION:beth" || true
	sleep $DELAY_TMUX_SHUTDOWN
	tmux new-window -t "$TMUX_SESSION:2" -n beth
	send_cmd beth "$CLIENT_BIN $SERVER_IPV4 $SERVER_PORTV4 beth $KEY_BETH_PEM $CERT_BETH --sessionid $SESSION_ID_001" "(beth rejoins)"
	sleep $DELAY_USER_CONNECT_INIT
	check_output beth "TLS handshake successful" "Beth reconnected after rekeys"
	check_output beth "peer ron ready" "Beth ready with ron post-reconnect" 45
	check_output beth "peer bob ready" "Beth ready with bob post-reconnect" 45
	wait_for_count ron "peer beth ready" 3 "Ron re-ready with beth after beth reconnect" 45
	wait_for_count bob "peer beth ready" 3 "Bob re-ready with beth after beth reconnect" 45
	extract_fps_from_client "beth" "post-reconnect"
	verify_all_directions rk3
}

Rekey_013_Beth_rotates_after_reconnect() {
	trigger_rekey_from beth rk4
	verify_all_directions rk4
}

Rekey_014_Ron_rotates_again() {
	trigger_rekey_from ron rk5
	verify_all_directions rk5
}

Test_090_No_key_material_in_logs() {
	local w hits=0 n
	for w in server ron beth bob; do
		n=$(count_in_pane "$w" "\\[KEY\\]|send=[0-9a-f]{16} recv=[0-9a-f]{16}")
		hits=$(( hits + n ))
	done
	if (( hits != 0 )); then
		fail_check ron "no [KEY] lines" "session key material is being logged ($hits hits)" ""
	fi
	pass_check "No session key material in any pane output"
}

run_test() {
	local t=$1
	printf "%s%s%s\n" "${BOLD}${WHITE}" "RUNNING: $t" "${RESET}" >&2
	if ! "$t"; then
		HAS_FAILED=true
		FAILED_DESC="${FAILED_DESC:-$t failed}"
		FAILED_TARGET="${FAILED_TARGET:-$t}"
		print_final_failure_banner
		exit 1
	fi
}

TESTS=(
	Test_001_Client_help
	EXEC_002_Start_server
	Test_003_Ron_connect
	Test_004_Beth_connect
	Test_005_Ron_Beth_bidir_messaging
	Test_006_Bob_connect_and_triangular
	Test_007_Multi_recipient
	Test_008_Beth_disconnect_reconnect_then_message_all
	Test_009_Bob_disconnect_ron_beth_continue
	Test_010_Bob_reconnect_full_triangle_again
	Test_090_No_key_material_in_logs
)

if [[ "${UNIT_SUITE:-main}" == "rekey" ]]; then
	TESTS=(
		Test_001_Client_help
		EXEC_002_Start_server
		Rekey_003_Connect_triangle_no_traffic
		Rekey_010_Ron_rotates_all_directions_recover
		Rekey_011_Bob_rotates_all_directions_recover
		Rekey_012_Beth_reconnects_after_rekey
		Rekey_013_Beth_rotates_after_reconnect
		Rekey_014_Ron_rotates_again
		Test_090_No_key_material_in_logs
	)
fi

main() {
	HAS_FAILED=false
	for t in "${TESTS[@]}"; do run_test "$t"; done
	if [ "$HAS_FAILED" = false ]; then
		printf "%s%s%s\n" "${BOLD}${BRIGHT_GREEN}" "ALL TESTS PASS" "${RESET}"
		for check in "${PASSED_CHECKS[@]}"; do printf "   ✓ %s\n" "$check"; done
		printf "Total successful checks: %d\n" "${#PASSED_CHECKS[@]}"
		exit 0
	fi
	exit 1
}

main
