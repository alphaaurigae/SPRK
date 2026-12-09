# SPRK-Chat

Experimental post-quantum end-to-end encrypted chat system: ML-DSA-87 signatures, ML-KEM-768 KEM,
X25519MLKEM768 hybrid TLS 1.3. Native OpenSSL 3.5+ -- no liboqs, no oqs-provider.

> See `docs/CONTINUATION_NOTES.md` for the full engineering history, every finding, every fix, and
> exact next steps. See `docs/TODO.md` for the current verified status and open items.

## Overview
Client-server relay with client-side E2E encryption. Server coordinates connections but cannot decrypt.
TOFU trust model with SHA-256 fingerprints. Auto key exchange, forward secrecy via ephemeral rotation,
replay protection, exponential backoff reconnect.

**Stack:** C++23, Asio async I/O, OpenSSL 3.5+ (native ML-KEM/ML-DSA), Poco

**Limitations:** In-memory only (no persistence), 1-to-1/group messaging over a shared relay, TOFU (no
PKI), metadata visible to server, experimental/unaudited. The C++ server is a transitional bridge; see
`docs/server_elixir_grid_plan.md` for the intended production server architecture.

## Crypto Primitives

| Layer | Algorithm | Details |
|-------|-----------|---------|
| **TLS** | X25519MLKEM768 | Hybrid KEM (X25519 + ML-KEM-768), hybrid-only, no plain-X25519 fallback |
| | AES-256-GCM, ChaCha20-Poly1305 | Cipher suites |
| **Identity** | ML-DSA-87 | 2592B pubkey, ~4627B sig, signs eph_pk\|\|session_id\|\|username |
| **KEM** | ML-KEM-768 | 1184B pubkey, 1088B ciphertext, 32B shared secret |
| **KDF** | HKDF-SHA256 | Two role-labeled directional keys per peer pair (see below) |
| **AEAD** | ChaCha20-Poly1305 | Nonce=HMAC-SHA256(key,seq)[:12], AAD=sorted(fp)\|seq, 16B tag |
| **Fingerprint** | SHA-256 | Hash of identity_pk, 64-char hex (display 10-char prefix) |

**Directional keys:** each pairwise session derives *two* keys (`send_key`/`recv_key` per side, mirrored
across the pair) via HKDF-expand with distinct labels (`SPRK-v2-initiator-to-responder` /
`SPRK-v2-responder-to-initiator`), not one shared key. This closes a critical cross-direction nonce-reuse
vulnerability present in the original prototype -- see `docs/audit_code_bestpractice.md` §1.1 and
`docs/CONTINUATION_NOTES.md` §2.

**Target-addressed KEM replies:** `MSG_HELLO` carries an explicit `target_fp` field alongside any
encapsulation ciphertext, naming exactly which peer that ciphertext is for. This is "protocol v2.1" --
see `docs/CONTINUATION_NOTES.md` §4 for why it's necessary (multi-party rekey and reconnect correctness).
A bare HELLO (no encaps) also uses `target_fp`: empty means "announcement" (connect, reconnect, ephemeral
rotation); non-empty means "addressed copy" (server cache replay to the recipient, responder reflex).
A ready initiator re-encapsulates only on an *unaddressed* bare HELLO from a peer with an unchanged
ephemeral key.

**Sequence numbers (per peer, per key epoch):**
- Send: the number is reserved under `peers_mtx` (never reused, never wraps; exhausted space refuses to
  send) and the frame is written only if the key epoch is unchanged since the reservation.
- Receive: state is committed only after the AEAD tag verifies. `recv_seq` is the next expected number.
  Policy: strictly increasing; forward gaps up to `DEFAULT_MAX_SEQ_GAP + DEFAULT_SEQ_JITTER_BUFFER` (103)
  are accepted (lost messages); anything below `recv_seq` (duplicate, replay, reordered) is rejected;
  `UINT32_MAX` is never accepted. Rate limiting is charged after authentication.
- Installing or clearing keys (`PeerInfo::install_keys` / `reset_channel`) resets both counters and bumps
  the epoch. A KEM ciphertext already seen from a peer (bounded ring of 32) is rejected, so a replayed
  key-establishment frame cannot reset counters under an old key.
- If delivery can reorder (e.g. S2S federation), replace the rule with a sliding-window bitmap.

**Locking:** `peers_mtx` -> `ssl_io_mtx` is the only nesting order. `handle_disconnect` is never called
with either held. All client socket writes go through a single-flight queue (`enqueue_frame_locked`);
the server does the same per connection (`ClientState::send_frame`).

## Security

**Guarantees:** Confidentiality (AEAD, direction-separated keys), authentication (ML-DSA-87 + fingerprint,
signature covers username), integrity (Poly1305 tag), forward secrecy (ephemeral rotation), replay
protection (seq validation), quantum resistance (ML-DSA-87 + ML-KEM-768).

**Limitations:** Traffic analysis visible, server logs metadata/graph, TOFU (no PKI), device compromise
fatal, forward secrecy resets at rekey, `target_fp` and `encaps` are not covered by the HELLO signature
(see `docs/TODO.md` B1), the message that crosses `REKEY_INTERVAL` is dropped.

**Threat model:** Network attacker (read/modify/replay), honest-but-curious server, trusted client
software.

## References

- FIPS 204 (ML-DSA): https://csrc.nist.gov/pubs/fips/204/final
- FIPS 203 (ML-KEM): https://csrc.nist.gov/pubs/fips/203/final
- RFC 8439 (ChaCha20-Poly1305): https://tools.ietf.org/html/rfc8439
- OpenSSL 3.5 ML-KEM/ML-DSA docs: `EVP_PKEY-ML-KEM.pod`, `EVP_SIGNATURE-ML-DSA.pod` (shipped with OpenSSL)

## Build (Ubuntu 26.04 LTS -- no custom OpenSSL build needed)

```bash
sudo apt install libssl-dev libasio-dev libpoco-dev cmake build-essential tmux netcat-openbsd
./build_cmake.sh           # -> bin/client, bin/server, bin/user_keygen
./generate_pq_certs.sh     # -> sample/sample_test_cert/{server,ca,ron,beth,bob}.{crt,key}
./keygen_run.sh ron  --out-dir sample
./keygen_run.sh beth --out-dir sample
./keygen_run.sh bob  --out-dir sample
./server.sh
# 'launching without session-id generates a session ID'
./client.sh 127.0.0.1 1566 ron  sample/ron.sk.pem  sample/ron.crt
# 'subsequent users can join an existing session'
./client.sh 127.0.0.1 1566 beth sample/beth.sk.pem sample/beth.crt --sessionid <60-char-id>
./client.sh 127.0.0.1 1566 bob sample/beth.sk.pem sample/beth.crt --sessionid <60-char-id>
```

If building on an OS without OpenSSL 3.5+ in its repositories, build OpenSSL from the `openssl-3.5`
branch yourself and pass `-DOPENSSL_ROOT_DIR=/path/to/install` to `cmake` (see
`docs/CONTINUATION_NOTES.md` §6 for the exact commands used during development). Do not export
`LD_LIBRARY_PATH` for a custom OpenSSL: the executables carry an RPATH to it.

CMake cache options: `SPRK_REKEY_INTERVAL` (default 1024; test builds only), `SPRK_BIN_DIR`
(output directory; the `*.sh` wrappers honour the same variable in the environment), `ENABLE_TSAN`
(ThreadSanitizer instead of the ASan/UBSan suite), `BUILD_TESTS`.

## Runtime commands

```
list | list users         list connected users
pubk <username>           fetch user public key
<fp[,fp...]> <message>    send message to peer(s), comma-separated fingerprint prefixes for groups
q                         quit
```

## Testing

```bash
./run_tests.sh [cmake args]     # unit/regression tests: ASan+UBSan+LSan, then TSan (ctest)
./unit.sh                       # tmux integration suite: connect, bidirectional, triangle, group,
                                # reconnect (beth, bob), no key material in logs
```

```
unit.sh	Executes the actual integration tests once
unit_matrix.sh	Generates different fingerprints and repeatedly executes unit.sh


unit_matrix.sh invokes unit.sh internally. It generates keys, checks fingerprint ordering and records successful combinations.   unit_matrix.sh
Recommended workflow
First: Quick integration test
./unit.sh

Second: Full fingerprint ordering matrix
./unit_matrix.sh main

This tests all six possible fingerprint orderings.

Third: Rekey testing
./unit_matrix.sh rekey

This runs the rekey-specific test suite across the fingerprint orderings.
One important detail
unit_matrix.sh maintains a state file:
/tmp/sprk_matrix_main.state

It skips fingerprint orderings that have already passed.
```

Rekey suite (needs a client built with a small interval):

```bash
cmake -S . -B build_rekey -DSPRK_REKEY_INTERVAL=5 -DSPRK_BIN_DIR="$PWD/bin_rekey" -DBUILD_TESTS=OFF
cmake --build build_rekey --target client server user_keygen
SPRK_BIN_DIR=bin_rekey UNIT_SUITE=rekey ./unit.sh
```

The rekey suite makes ron, bob and beth each rotate their ephemeral key, reconnects beth after two
rotations, and verifies all six message directions after every step.

Role coverage: initiator/responder roles follow the fingerprint order, so one key set exercises only one
of six orderings. `./unit_matrix.sh main` and `./unit_matrix.sh rekey` regenerate identity keys until all six
orderings have run (state in `$UNIT_MATRIX_STATE`, default `/tmp/sprk_matrix_<suite>.state`;
`UNIT_MATRIX_RUN_LIMIT` caps runs per invocation). Set `OPENSSL_BIN` if `openssl` on `PATH` is not 3.5+.

`UNIT_TIMEOUT_SCALE=<n>` multiplies every wait/timeout in `unit.sh` (slow machines). On failure the pane
contents are written to `${UNIT_ARTIFACT_DIR:-/tmp}/sprk_unit_<window>.log`.

`tests/test_client_state.cpp` and `tests/test_timers.cpp` are written so they also compile against the
pre-fix sources; run against those they fail exactly on the confirmed defects.

```
SPRK/unit_matrix.sh' 
matrix[main]: fingerprint ordering bob<ron<beth (0/6 covered)
RUNNING: Test_001_Client_help
RUNNING: EXEC_002_Start_server
STATUS: >>> Sending to server: '/home/mmmm/Desktop/SPRK_DEV/new/SPRK/server.sh 1566' (start server)
Connection to 127.0.0.1 1566 port [tcp/*] succeeded!
RUNNING: Test_003_Ron_connect
STATUS: >>> Sending to ron: '/home/mmmm/Desktop/SPRK_DEV/new/SPRK/client.sh 127.0.0.1 1566 ron /home/mmmm/Desktop/SPRK_DEV/new/SPRK/sample/ron.sk.pem /home/mmmm/Desktop/SPRK_DEV/new/SPRK/sample/ron.crt --sessionid nHkrMugYTkqiQzZxUDq6wzb5NMXPbRv7gBjHmaUCyLFR21onNu9KWwL3CYMK' (ron login)
DEBUG: check_output target=ron pattern=TLS handshake successful baseline=none timeout=2
PASS: Ron connected
DEBUG: check_output target=server pattern=connect ron session=.* baseline=none timeout=2
PASS: Server sees ron
RUNNING: Test_004_Beth_connect
STATUS: >>> Sending to beth: '/home/mmmm/Desktop/SPRK_DEV/new/SPRK/client.sh 127.0.0.1 1566 beth /home/mmmm/Desktop/SPRK_DEV/new/SPRK/sample/beth.sk.pem /home/mmmm/Desktop/SPRK_DEV/new/SPRK/sample/beth.crt --sessionid nHkrMugYTkqiQzZxUDq6wzb5NMXPbRv7gBjHmaUCyLFR21onNu9KWwL3CYMK' (beth login)
DEBUG: check_output target=beth pattern=TLS handshake successful baseline=none timeout=2
PASS: Beth connected
DEBUG: check_output target=beth pattern=peer ron ready baseline=none timeout=10
PASS: Beth ready with ron
RUNNING: Test_005_Ron_Beth_bidir_messaging
STATUS: Extracting FPs from ron (after connect)
STATUS: >>> Sending to ron: 'list users' (extract FPs)
STATUS: Extracting FPs from beth (from Beth's view)
STATUS: >>> Sending to beth: 'list users' (extract FPs)
STATUS: >>> Sending to ron: 'df20273272694eddbeb687b4e66dd90a96629c6897d953a90bf751d5d55a7400 hello beth from ron' (ron->beth)
STATUS: >>> Sending to beth: 'be3b5c046a5944b6d78c402eb918c369b462c66a148577601913691140446ef7 hello ron from beth' (beth->ron)
DEBUG: check_output target=beth pattern=\[.*\] \[ron .*] hello beth from ron baseline=none timeout=2
PASS: Beth received from ron
DEBUG: check_output target=ron pattern=\[.*\] \[beth .*] hello ron from beth baseline=none timeout=2
PASS: Ron received from beth
RUNNING: Test_006_Bob_connect_and_triangular
STATUS: >>> Sending to bob: '/home/mmmm/Desktop/SPRK_DEV/new/SPRK/client.sh 127.0.0.1 1566 bob /home/mmmm/Desktop/SPRK_DEV/new/SPRK/sample/bob.sk.pem /home/mmmm/Desktop/SPRK_DEV/new/SPRK/sample/bob.crt --sessionid nHkrMugYTkqiQzZxUDq6wzb5NMXPbRv7gBjHmaUCyLFR21onNu9KWwL3CYMK' (bob login)
DEBUG: check_output target=bob pattern=TLS handshake successful baseline=none timeout=2
PASS: Bob connected
DEBUG: check_output target=bob pattern=peer ron ready baseline=none timeout=45
PASS: Bob ready with ron
DEBUG: check_output target=bob pattern=peer beth ready baseline=none timeout=45
PASS: Bob ready with beth
STATUS: Extracting FPs from ron (after bob)
STATUS: >>> Sending to ron: 'list users' (extract FPs)
STATUS: Extracting FPs from beth (after bob)
STATUS: >>> Sending to beth: 'list users' (extract FPs)
STATUS: Extracting FPs from bob (after bob)
STATUS: >>> Sending to bob: 'list users' (extract FPs)
STATUS: >>> Sending to ron: '71470690f0fb3fc26c4788ffb4b0815d64d3e1ac8ba677a5bd2aed06494703c0 hi bob from ron' (ron->bob)
DEBUG: check_output target=bob pattern=\[.*\] \[ron .*] hi bob from ron baseline=none timeout=2
PASS: Bob got from ron
STATUS: >>> Sending to bob: 'be3b5c046a5944b6d78c402eb918c369b462c66a148577601913691140446ef7 hi ron from bob' (bob->ron)
DEBUG: check_output target=ron pattern=\[.*\] \[bob .*] hi ron from bob baseline=none timeout=2
PASS: Ron got from bob
STATUS: >>> Sending to bob: 'df20273272694eddbeb687b4e66dd90a96629c6897d953a90bf751d5d55a7400 hi beth from bob' (bob->beth)
DEBUG: check_output target=beth pattern=\[.*\] \[bob .*] hi beth from bob baseline=none timeout=2
PASS: Beth got from bob
STATUS: >>> Sending to beth: '71470690f0fb3fc26c4788ffb4b0815d64d3e1ac8ba677a5bd2aed06494703c0 hi bob from beth' (beth->bob)
DEBUG: check_output target=bob pattern=\[.*\] \[beth .*] hi bob from beth baseline=none timeout=2
PASS: Bob got from beth
RUNNING: Test_007_Multi_recipient
STATUS: >>> Sending to ron: 'df20273272694eddbeb687b4e66dd90a96629c6897d953a90bf751d5d55a7400,71470690f0fb3fc26c4788ffb4b0815d64d3e1ac8ba677a5bd2aed06494703c0 group hello from ron' (group)
DEBUG: check_output target=beth pattern=\[.*\] \[ron .*] group hello from ron baseline=none timeout=2
PASS: Beth got group
DEBUG: check_output target=bob pattern=\[.*\] \[ron .*] group hello from ron baseline=none timeout=2
PASS: Bob got group
RUNNING: Test_008_Beth_disconnect_reconnect_then_message_all
STATUS: >>> Sending to beth: 'q' (beth disconnects)
STATUS: >>> Sending to beth: '/home/mmmm/Desktop/SPRK_DEV/new/SPRK/client.sh 127.0.0.1 1566 beth /home/mmmm/Desktop/SPRK_DEV/new/SPRK/sample/beth.sk.pem /home/mmmm/Desktop/SPRK_DEV/new/SPRK/sample/beth.crt --sessionid nHkrMugYTkqiQzZxUDq6wzb5NMXPbRv7gBjHmaUCyLFR21onNu9KWwL3CYMK' (beth rejoins)
DEBUG: check_output target=beth pattern=TLS handshake successful baseline=0 timeout=2
PASS: Beth reconnected
DEBUG: check_output target=beth pattern=peer ron ready baseline=0 timeout=45
PASS: Beth ready with ron post-reconnect
DEBUG: check_output target=beth pattern=peer bob ready baseline=0 timeout=45
PASS: Beth ready with bob post-reconnect
STATUS: Extracting FPs from beth (post-reconnect)
STATUS: >>> Sending to beth: 'list users' (extract FPs)
STATUS: >>> Sending to beth: '71470690f0fb3fc26c4788ffb4b0815d64d3e1ac8ba677a5bd2aed06494703c0 beth to bob post-reconnect' (beth->bob)
DEBUG: check_output target=bob pattern=\[.*\] \[beth .*] beth to bob post-reconnect baseline=none timeout=2
PASS: Bob got beth's post-reconnect message
STATUS: >>> Sending to beth: 'be3b5c046a5944b6d78c402eb918c369b462c66a148577601913691140446ef7 beth to ron post-reconnect' (beth->ron)
DEBUG: check_output target=ron pattern=\[.*\] \[beth .*] beth to ron post-reconnect baseline=none timeout=2
PASS: Ron got beth's post-reconnect message
RUNNING: Test_009_Bob_disconnect_ron_beth_continue
STATUS: >>> Sending to bob: 'q' (bob disconnects)
STATUS: >>> Sending to ron: 'df20273272694eddbeb687b4e66dd90a96629c6897d953a90bf751d5d55a7400 ron to beth while bob is down' (ron->beth)
DEBUG: check_output target=beth pattern=\[.*\] \[ron .*] ron to beth while bob is down baseline=none timeout=2
PASS: Beth got ron's message while bob is down
STATUS: >>> Sending to beth: 'be3b5c046a5944b6d78c402eb918c369b462c66a148577601913691140446ef7 beth to ron while bob is down' (beth->ron)
DEBUG: check_output target=ron pattern=\[.*\] \[beth .*] beth to ron while bob is down baseline=none timeout=2
PASS: Ron got beth's message while bob is down
RUNNING: Test_010_Bob_reconnect_full_triangle_again
STATUS: >>> Sending to bob: '/home/mmmm/Desktop/SPRK_DEV/new/SPRK/client.sh 127.0.0.1 1566 bob /home/mmmm/Desktop/SPRK_DEV/new/SPRK/sample/bob.sk.pem /home/mmmm/Desktop/SPRK_DEV/new/SPRK/sample/bob.crt --sessionid nHkrMugYTkqiQzZxUDq6wzb5NMXPbRv7gBjHmaUCyLFR21onNu9KWwL3CYMK' (bob reconnects)
DEBUG: check_output target=bob pattern=TLS handshake successful baseline=0 timeout=2
PASS: Bob reconnected
DEBUG: check_output target=bob pattern=peer ron ready baseline=0 timeout=45
PASS: Bob ready with ron post-reconnect
DEBUG: check_output target=bob pattern=peer beth ready baseline=0 timeout=45
PASS: Bob ready with beth post-reconnect
STATUS: Extracting FPs from bob (final)
STATUS: >>> Sending to bob: 'list users' (extract FPs)
STATUS: >>> Sending to bob: 'be3b5c046a5944b6d78c402eb918c369b462c66a148577601913691140446ef7 bob to ron final' (bob->ron)
DEBUG: check_output target=ron pattern=\[.*\] \[bob .*] bob to ron final baseline=none timeout=2
PASS: Ron got bob's final message
STATUS: >>> Sending to bob: 'df20273272694eddbeb687b4e66dd90a96629c6897d953a90bf751d5d55a7400 bob to beth final' (bob->beth)
DEBUG: check_output target=beth pattern=\[.*\] \[bob .*] bob to beth final baseline=none timeout=2
PASS: Beth got bob's final message
RUNNING: Test_090_No_key_material_in_logs
PASS: No session key material in any pane output
ALL TESTS PASS
   ✓ Ron connected
   ✓ Server sees ron
   ✓ Beth connected
   ✓ Beth ready with ron
   ✓ Beth received from ron
   ✓ Ron received from beth
   ✓ Bob connected
   ✓ Bob ready with ron
   ✓ Bob ready with beth
   ✓ Bob got from ron
   ✓ Ron got from bob
   ✓ Beth got from bob
   ✓ Bob got from beth
   ✓ Beth got group
   ✓ Bob got group
   ✓ Beth reconnected
   ✓ Beth ready with ron post-reconnect
   ✓ Beth ready with bob post-reconnect
   ✓ Bob got beth's post-reconnect message
   ✓ Ron got beth's post-reconnect message
   ✓ Beth got ron's message while bob is down
   ✓ Ron got beth's message while bob is down
   ✓ Bob reconnected
   ✓ Bob ready with ron post-reconnect
   ✓ Bob ready with beth post-reconnect
   ✓ Ron got bob's final message
   ✓ Beth got bob's final message
   ✓ No session key material in any pane output
Total successful checks: 28
matrix[main]: fingerprint ordering beth<ron<bob (1/6 covered)
RUNNING: Test_001_Client_help
RUNNING: EXEC_002_Start_server
STATUS: >>> Sending to server: '/home/mmmm/Desktop/SPRK_DEV/new/SPRK/server.sh 1566' (start server)
Connection to 127.0.0.1 1566 port [tcp/*] succeeded!
RUNNING: Test_003_Ron_connect
STATUS: >>> Sending to ron: '/home/mmmm/Desktop/SPRK_DEV/new/SPRK/client.sh 127.0.0.1 1566 ron /home/mmmm/Desktop/SPRK_DEV/new/SPRK/sample/ron.sk.pem /home/mmmm/Desktop/SPRK_DEV/new/SPRK/sample/ron.crt --sessionid nHkrMugYTkqiQzZxUDq6wzb5NMXPbRv7gBjHmaUCyLFR21onNu9KWwL3CYMK' (ron login)
DEBUG: check_output target=ron pattern=TLS handshake successful baseline=none timeout=2
PASS: Ron connected
DEBUG: check_output target=server pattern=connect ron session=.* baseline=none timeout=2
PASS: Server sees ron
RUNNING: Test_004_Beth_connect
STATUS: >>> Sending to beth: '/home/mmmm/Desktop/SPRK_DEV/new/SPRK/client.sh 127.0.0.1 1566 beth /home/mmmm/Desktop/SPRK_DEV/new/SPRK/sample/beth.sk.pem /home/mmmm/Desktop/SPRK_DEV/new/SPRK/sample/beth.crt --sessionid nHkrMugYTkqiQzZxUDq6wzb5NMXPbRv7gBjHmaUCyLFR21onNu9KWwL3CYMK' (beth login)
DEBUG: check_output target=beth pattern=TLS handshake successful baseline=none timeout=2
PASS: Beth connected
DEBUG: check_output target=beth pattern=peer ron ready baseline=none timeout=10
PASS: Beth ready with ron
RUNNING: Test_005_Ron_Beth_bidir_messaging
STATUS: Extracting FPs from ron (after connect)
STATUS: >>> Sending to ron: 'list users' (extract FPs)
STATUS: Extracting FPs from beth (from Beth's view)
STATUS: >>> Sending to beth: 'list users' (extract FPs)
STATUS: >>> Sending to ron: '5c2ddb5b33e734ca1d5a233f01ec78819a3fcab623a1c5219dbae2be697530e7 hello beth from ron' (ron->beth)
STATUS: >>> Sending to beth: '765733c90949f6e4c769a1402ad272bbef2bb3210188a12461613523229fa46c hello ron from beth' (beth->ron)
DEBUG: check_output target=beth pattern=\[.*\] \[ron .*] hello beth from ron baseline=none timeout=2
PASS: Beth received from ron
DEBUG: check_output target=ron pattern=\[.*\] \[beth .*] hello ron from beth baseline=none timeout=2
PASS: Ron received from beth
RUNNING: Test_006_Bob_connect_and_triangular
STATUS: >>> Sending to bob: '/home/mmmm/Desktop/SPRK_DEV/new/SPRK/client.sh 127.0.0.1 1566 bob /home/mmmm/Desktop/SPRK_DEV/new/SPRK/sample/bob.sk.pem /home/mmmm/Desktop/SPRK_DEV/new/SPRK/sample/bob.crt --sessionid nHkrMugYTkqiQzZxUDq6wzb5NMXPbRv7gBjHmaUCyLFR21onNu9KWwL3CYMK' (bob login)
DEBUG: check_output target=bob pattern=TLS handshake successful baseline=none timeout=2
PASS: Bob connected
DEBUG: check_output target=bob pattern=peer ron ready baseline=none timeout=45
PASS: Bob ready with ron
DEBUG: check_output target=bob pattern=peer beth ready baseline=none timeout=45
PASS: Bob ready with beth
STATUS: Extracting FPs from ron (after bob)
STATUS: >>> Sending to ron: 'list users' (extract FPs)
STATUS: Extracting FPs from beth (after bob)
STATUS: >>> Sending to beth: 'list users' (extract FPs)
STATUS: Extracting FPs from bob (after bob)
STATUS: >>> Sending to bob: 'list users' (extract FPs)
STATUS: >>> Sending to ron: 'f97440a2af27969d91f2c7c3ce48dd53fbc74787288791aa65ce4ab5431c85cd hi bob from ron' (ron->bob)
DEBUG: check_output target=bob pattern=\[.*\] \[ron .*] hi bob from ron baseline=none timeout=2
PASS: Bob got from ron
STATUS: >>> Sending to bob: '765733c90949f6e4c769a1402ad272bbef2bb3210188a12461613523229fa46c hi ron from bob' (bob->ron)
DEBUG: check_output target=ron pattern=\[.*\] \[bob .*] hi ron from bob baseline=none timeout=2
PASS: Ron got from bob
STATUS: >>> Sending to bob: '5c2ddb5b33e734ca1d5a233f01ec78819a3fcab623a1c5219dbae2be697530e7 hi beth from bob' (bob->beth)
DEBUG: check_output target=beth pattern=\[.*\] \[bob .*] hi beth from bob baseline=none timeout=2
PASS: Beth got from bob
STATUS: >>> Sending to beth: 'f97440a2af27969d91f2c7c3ce48dd53fbc74787288791aa65ce4ab5431c85cd hi bob from beth' (beth->bob)
DEBUG: check_output target=bob pattern=\[.*\] \[beth .*] hi bob from beth baseline=none timeout=2
PASS: Bob got from beth
RUNNING: Test_007_Multi_recipient
STATUS: >>> Sending to ron: '5c2ddb5b33e734ca1d5a233f01ec78819a3fcab623a1c5219dbae2be697530e7,f97440a2af27969d91f2c7c3ce48dd53fbc74787288791aa65ce4ab5431c85cd group hello from ron' (group)
DEBUG: check_output target=beth pattern=\[.*\] \[ron .*] group hello from ron baseline=none timeout=2
PASS: Beth got group
DEBUG: check_output target=bob pattern=\[.*\] \[ron .*] group hello from ron baseline=none timeout=2
PASS: Bob got group
RUNNING: Test_008_Beth_disconnect_reconnect_then_message_all
STATUS: >>> Sending to beth: 'q' (beth disconnects)
STATUS: >>> Sending to beth: '/home/mmmm/Desktop/SPRK_DEV/new/SPRK/client.sh 127.0.0.1 1566 beth /home/mmmm/Desktop/SPRK_DEV/new/SPRK/sample/beth.sk.pem /home/mmmm/Desktop/SPRK_DEV/new/SPRK/sample/beth.crt --sessionid nHkrMugYTkqiQzZxUDq6wzb5NMXPbRv7gBjHmaUCyLFR21onNu9KWwL3CYMK' (beth rejoins)
DEBUG: check_output target=beth pattern=TLS handshake successful baseline=0 timeout=2
PASS: Beth reconnected
DEBUG: check_output target=beth pattern=peer ron ready baseline=0 timeout=45
PASS: Beth ready with ron post-reconnect
DEBUG: check_output target=beth pattern=peer bob ready baseline=0 timeout=45
PASS: Beth ready with bob post-reconnect
STATUS: Extracting FPs from beth (post-reconnect)
STATUS: >>> Sending to beth: 'list users' (extract FPs)
STATUS: >>> Sending to beth: 'f97440a2af27969d91f2c7c3ce48dd53fbc74787288791aa65ce4ab5431c85cd beth to bob post-reconnect' (beth->bob)
DEBUG: check_output target=bob pattern=\[.*\] \[beth .*] beth to bob post-reconnect baseline=none timeout=2
PASS: Bob got beth's post-reconnect message
STATUS: >>> Sending to beth: '765733c90949f6e4c769a1402ad272bbef2bb3210188a12461613523229fa46c beth to ron post-reconnect' (beth->ron)
DEBUG: check_output target=ron pattern=\[.*\] \[beth .*] beth to ron post-reconnect baseline=none timeout=2
PASS: Ron got beth's post-reconnect message
RUNNING: Test_009_Bob_disconnect_ron_beth_continue
STATUS: >>> Sending to bob: 'q' (bob disconnects)
STATUS: >>> Sending to ron: '5c2ddb5b33e734ca1d5a233f01ec78819a3fcab623a1c5219dbae2be697530e7 ron to beth while bob is down' (ron->beth)
DEBUG: check_output target=beth pattern=\[.*\] \[ron .*] ron to beth while bob is down baseline=none timeout=2
PASS: Beth got ron's message while bob is down
STATUS: >>> Sending to beth: '765733c90949f6e4c769a1402ad272bbef2bb3210188a12461613523229fa46c beth to ron while bob is down' (beth->ron)
DEBUG: check_output target=ron pattern=\[.*\] \[beth .*] beth to ron while bob is down baseline=none timeout=2
PASS: Ron got beth's message while bob is down
RUNNING: Test_010_Bob_reconnect_full_triangle_again
STATUS: >>> Sending to bob: '/home/mmmm/Desktop/SPRK_DEV/new/SPRK/client.sh 127.0.0.1 1566 bob /home/mmmm/Desktop/SPRK_DEV/new/SPRK/sample/bob.sk.pem /home/mmmm/Desktop/SPRK_DEV/new/SPRK/sample/bob.crt --sessionid nHkrMugYTkqiQzZxUDq6wzb5NMXPbRv7gBjHmaUCyLFR21onNu9KWwL3CYMK' (bob reconnects)
DEBUG: check_output target=bob pattern=TLS handshake successful baseline=0 timeout=2
PASS: Bob reconnected
DEBUG: check_output target=bob pattern=peer ron ready baseline=0 timeout=45
PASS: Bob ready with ron post-reconnect
DEBUG: check_output target=bob pattern=peer beth ready baseline=0 timeout=45
PASS: Bob ready with beth post-reconnect
STATUS: Extracting FPs from bob (final)
STATUS: >>> Sending to bob: 'list users' (extract FPs)
STATUS: >>> Sending to bob: '765733c90949f6e4c769a1402ad272bbef2bb3210188a12461613523229fa46c bob to ron final' (bob->ron)
DEBUG: check_output target=ron pattern=\[.*\] \[bob .*] bob to ron final baseline=none timeout=2
PASS: Ron got bob's final message
STATUS: >>> Sending to bob: '5c2ddb5b33e734ca1d5a233f01ec78819a3fcab623a1c5219dbae2be697530e7 bob to beth final' (bob->beth)
DEBUG: check_output target=beth pattern=\[.*\] \[bob .*] bob to beth final baseline=none timeout=2
PASS: Beth got bob's final message
RUNNING: Test_090_No_key_material_in_logs
PASS: No session key material in any pane output
ALL TESTS PASS
   ✓ Ron connected
   ✓ Server sees ron
   ✓ Beth connected
   ✓ Beth ready with ron
   ✓ Beth received from ron
   ✓ Ron received from beth
   ✓ Bob connected
   ✓ Bob ready with ron
   ✓ Bob ready with beth
   ✓ Bob got from ron
   ✓ Ron got from bob
   ✓ Beth got from bob
   ✓ Bob got from beth
   ✓ Beth got group
   ✓ Bob got group
   ✓ Beth reconnected
   ✓ Beth ready with ron post-reconnect
   ✓ Beth ready with bob post-reconnect
   ✓ Bob got beth's post-reconnect message
   ✓ Ron got beth's post-reconnect message
   ✓ Beth got ron's message while bob is down
   ✓ Ron got beth's message while bob is down
   ✓ Bob reconnected
   ✓ Bob ready with ron post-reconnect
   ✓ Bob ready with beth post-reconnect
   ✓ Ron got bob's final message
   ✓ Beth got bob's final message
   ✓ No session key material in any pane output
Total successful checks: 28
matrix[main]: fingerprint ordering beth<bob<ron (2/6 covered)
RUNNING: Test_001_Client_help
RUNNING: EXEC_002_Start_server
STATUS: >>> Sending to server: '/home/mmmm/Desktop/SPRK_DEV/new/SPRK/server.sh 1566' (start server)
Connection to 127.0.0.1 1566 port [tcp/*] succeeded!
RUNNING: Test_003_Ron_connect
STATUS: >>> Sending to ron: '/home/mmmm/Desktop/SPRK_DEV/new/SPRK/client.sh 127.0.0.1 1566 ron /home/mmmm/Desktop/SPRK_DEV/new/SPRK/sample/ron.sk.pem /home/mmmm/Desktop/SPRK_DEV/new/SPRK/sample/ron.crt --sessionid nHkrMugYTkqiQzZxUDq6wzb5NMXPbRv7gBjHmaUCyLFR21onNu9KWwL3CYMK' (ron login)
DEBUG: check_output target=ron pattern=TLS handshake successful baseline=none timeout=2
PASS: Ron connected
DEBUG: check_output target=server pattern=connect ron session=.* baseline=none timeout=2
PASS: Server sees ron
RUNNING: Test_004_Beth_connect
STATUS: >>> Sending to beth: '/home/mmmm/Desktop/SPRK_DEV/new/SPRK/client.sh 127.0.0.1 1566 beth /home/mmmm/Desktop/SPRK_DEV/new/SPRK/sample/beth.sk.pem /home/mmmm/Desktop/SPRK_DEV/new/SPRK/sample/beth.crt --sessionid nHkrMugYTkqiQzZxUDq6wzb5NMXPbRv7gBjHmaUCyLFR21onNu9KWwL3CYMK' (beth login)
DEBUG: check_output target=beth pattern=TLS handshake successful baseline=none timeout=2
PASS: Beth connected
DEBUG: check_output target=beth pattern=peer ron ready baseline=none timeout=10
PASS: Beth ready with ron
RUNNING: Test_005_Ron_Beth_bidir_messaging
STATUS: Extracting FPs from ron (after connect)
STATUS: >>> Sending to ron: 'list users' (extract FPs)
STATUS: Extracting FPs from beth (from Beth's view)
STATUS: >>> Sending to beth: 'list users' (extract FPs)
STATUS: >>> Sending to ron: '1ebb808316ae978faccc3cdea57b2a01b9a06d4dc46c699e83fc61ebe67dc1ea hello beth from ron' (ron->beth)
STATUS: >>> Sending to beth: 'ccbcf64fdbbae75782c9cbd474810475abce593a1b946b2146bf488610ca9333 hello ron from beth' (beth->ron)
DEBUG: check_output target=beth pattern=\[.*\] \[ron .*] hello beth from ron baseline=none timeout=2
PASS: Beth received from ron
DEBUG: check_output target=ron pattern=\[.*\] \[beth .*] hello ron from beth baseline=none timeout=2
PASS: Ron received from beth
RUNNING: Test_006_Bob_connect_and_triangular
STATUS: >>> Sending to bob: '/home/mmmm/Desktop/SPRK_DEV/new/SPRK/client.sh 127.0.0.1 1566 bob /home/mmmm/Desktop/SPRK_DEV/new/SPRK/sample/bob.sk.pem /home/mmmm/Desktop/SPRK_DEV/new/SPRK/sample/bob.crt --sessionid nHkrMugYTkqiQzZxUDq6wzb5NMXPbRv7gBjHmaUCyLFR21onNu9KWwL3CYMK' (bob login)
DEBUG: check_output target=bob pattern=TLS handshake successful baseline=none timeout=2
PASS: Bob connected
DEBUG: check_output target=bob pattern=peer ron ready baseline=none timeout=45
PASS: Bob ready with ron
DEBUG: check_output target=bob pattern=peer beth ready baseline=none timeout=45
PASS: Bob ready with beth
STATUS: Extracting FPs from ron (after bob)
STATUS: >>> Sending to ron: 'list users' (extract FPs)
STATUS: Extracting FPs from beth (after bob)
STATUS: >>> Sending to beth: 'list users' (extract FPs)
STATUS: Extracting FPs from bob (after bob)
STATUS: >>> Sending to bob: 'list users' (extract FPs)
STATUS: >>> Sending to ron: '92b2a08ee01ba24022caf413ae4aab28590f094f277419169b7db51d9346b350 hi bob from ron' (ron->bob)
DEBUG: check_output target=bob pattern=\[.*\] \[ron .*] hi bob from ron baseline=none timeout=2
PASS: Bob got from ron
STATUS: >>> Sending to bob: 'ccbcf64fdbbae75782c9cbd474810475abce593a1b946b2146bf488610ca9333 hi ron from bob' (bob->ron)
DEBUG: check_output target=ron pattern=\[.*\] \[bob .*] hi ron from bob baseline=none timeout=2
PASS: Ron got from bob
STATUS: >>> Sending to bob: '1ebb808316ae978faccc3cdea57b2a01b9a06d4dc46c699e83fc61ebe67dc1ea hi beth from bob' (bob->beth)
DEBUG: check_output target=beth pattern=\[.*\] \[bob .*] hi beth from bob baseline=none timeout=2
PASS: Beth got from bob
STATUS: >>> Sending to beth: '92b2a08ee01ba24022caf413ae4aab28590f094f277419169b7db51d9346b350 hi bob from beth' (beth->bob)
DEBUG: check_output target=bob pattern=\[.*\] \[beth .*] hi bob from beth baseline=none timeout=2
PASS: Bob got from beth
RUNNING: Test_007_Multi_recipient
STATUS: >>> Sending to ron: '1ebb808316ae978faccc3cdea57b2a01b9a06d4dc46c699e83fc61ebe67dc1ea,92b2a08ee01ba24022caf413ae4aab28590f094f277419169b7db51d9346b350 group hello from ron' (group)
DEBUG: check_output target=beth pattern=\[.*\] \[ron .*] group hello from ron baseline=none timeout=2
PASS: Beth got group
DEBUG: check_output target=bob pattern=\[.*\] \[ron .*] group hello from ron baseline=none timeout=2
PASS: Bob got group
RUNNING: Test_008_Beth_disconnect_reconnect_then_message_all
STATUS: >>> Sending to beth: 'q' (beth disconnects)
STATUS: >>> Sending to beth: '/home/mmmm/Desktop/SPRK_DEV/new/SPRK/client.sh 127.0.0.1 1566 beth /home/mmmm/Desktop/SPRK_DEV/new/SPRK/sample/beth.sk.pem /home/mmmm/Desktop/SPRK_DEV/new/SPRK/sample/beth.crt --sessionid nHkrMugYTkqiQzZxUDq6wzb5NMXPbRv7gBjHmaUCyLFR21onNu9KWwL3CYMK' (beth rejoins)
DEBUG: check_output target=beth pattern=TLS handshake successful baseline=0 timeout=2
PASS: Beth reconnected
DEBUG: check_output target=beth pattern=peer ron ready baseline=0 timeout=45
PASS: Beth ready with ron post-reconnect
DEBUG: check_output target=beth pattern=peer bob ready baseline=0 timeout=45
PASS: Beth ready with bob post-reconnect
STATUS: Extracting FPs from beth (post-reconnect)
STATUS: >>> Sending to beth: 'list users' (extract FPs)
STATUS: >>> Sending to beth: '92b2a08ee01ba24022caf413ae4aab28590f094f277419169b7db51d9346b350 beth to bob post-reconnect' (beth->bob)
DEBUG: check_output target=bob pattern=\[.*\] \[beth .*] beth to bob post-reconnect baseline=none timeout=2
PASS: Bob got beth's post-reconnect message
STATUS: >>> Sending to beth: 'ccbcf64fdbbae75782c9cbd474810475abce593a1b946b2146bf488610ca9333 beth to ron post-reconnect' (beth->ron)
DEBUG: check_output target=ron pattern=\[.*\] \[beth .*] beth to ron post-reconnect baseline=none timeout=2
PASS: Ron got beth's post-reconnect message
RUNNING: Test_009_Bob_disconnect_ron_beth_continue
STATUS: >>> Sending to bob: 'q' (bob disconnects)
STATUS: >>> Sending to ron: '1ebb808316ae978faccc3cdea57b2a01b9a06d4dc46c699e83fc61ebe67dc1ea ron to beth while bob is down' (ron->beth)
DEBUG: check_output target=beth pattern=\[.*\] \[ron .*] ron to beth while bob is down baseline=none timeout=2
PASS: Beth got ron's message while bob is down
STATUS: >>> Sending to beth: 'ccbcf64fdbbae75782c9cbd474810475abce593a1b946b2146bf488610ca9333 beth to ron while bob is down' (beth->ron)
DEBUG: check_output target=ron pattern=\[.*\] \[beth .*] beth to ron while bob is down baseline=none timeout=2
PASS: Ron got beth's message while bob is down
RUNNING: Test_010_Bob_reconnect_full_triangle_again
STATUS: >>> Sending to bob: '/home/mmmm/Desktop/SPRK_DEV/new/SPRK/client.sh 127.0.0.1 1566 bob /home/mmmm/Desktop/SPRK_DEV/new/SPRK/sample/bob.sk.pem /home/mmmm/Desktop/SPRK_DEV/new/SPRK/sample/bob.crt --sessionid nHkrMugYTkqiQzZxUDq6wzb5NMXPbRv7gBjHmaUCyLFR21onNu9KWwL3CYMK' (bob reconnects)
DEBUG: check_output target=bob pattern=TLS handshake successful baseline=0 timeout=2
PASS: Bob reconnected
DEBUG: check_output target=bob pattern=peer ron ready baseline=0 timeout=45
PASS: Bob ready with ron post-reconnect
DEBUG: check_output target=bob pattern=peer beth ready baseline=0 timeout=45
PASS: Bob ready with beth post-reconnect
STATUS: Extracting FPs from bob (final)
STATUS: >>> Sending to bob: 'list users' (extract FPs)
STATUS: >>> Sending to bob: 'ccbcf64fdbbae75782c9cbd474810475abce593a1b946b2146bf488610ca9333 bob to ron final' (bob->ron)
DEBUG: check_output target=ron pattern=\[.*\] \[bob .*] bob to ron final baseline=none timeout=2
PASS: Ron got bob's final message
STATUS: >>> Sending to bob: '1ebb808316ae978faccc3cdea57b2a01b9a06d4dc46c699e83fc61ebe67dc1ea bob to beth final' (bob->beth)
DEBUG: check_output target=beth pattern=\[.*\] \[bob .*] bob to beth final baseline=none timeout=2
PASS: Beth got bob's final message
RUNNING: Test_090_No_key_material_in_logs
PASS: No session key material in any pane output
ALL TESTS PASS
   ✓ Ron connected
   ✓ Server sees ron
   ✓ Beth connected
   ✓ Beth ready with ron
   ✓ Beth received from ron
   ✓ Ron received from beth
   ✓ Bob connected
   ✓ Bob ready with ron
   ✓ Bob ready with beth
   ✓ Bob got from ron
   ✓ Ron got from bob
   ✓ Beth got from bob
   ✓ Bob got from beth
   ✓ Beth got group
   ✓ Bob got group
   ✓ Beth reconnected
   ✓ Beth ready with ron post-reconnect
   ✓ Beth ready with bob post-reconnect
   ✓ Bob got beth's post-reconnect message
   ✓ Ron got beth's post-reconnect message
   ✓ Beth got ron's message while bob is down
   ✓ Ron got beth's message while bob is down
   ✓ Bob reconnected
   ✓ Bob ready with ron post-reconnect
   ✓ Bob ready with beth post-reconnect
   ✓ Ron got bob's final message
   ✓ Beth got bob's final message
   ✓ No session key material in any pane output
Total successful checks: 28
matrix[main]: fingerprint ordering bob<beth<ron (3/6 covered)
RUNNING: Test_001_Client_help
RUNNING: EXEC_002_Start_server
STATUS: >>> Sending to server: '/home/mmmm/Desktop/SPRK_DEV/new/SPRK/server.sh 1566' (start server)
Connection to 127.0.0.1 1566 port [tcp/*] succeeded!
RUNNING: Test_003_Ron_connect
STATUS: >>> Sending to ron: '/home/mmmm/Desktop/SPRK_DEV/new/SPRK/client.sh 127.0.0.1 1566 ron /home/mmmm/Desktop/SPRK_DEV/new/SPRK/sample/ron.sk.pem /home/mmmm/Desktop/SPRK_DEV/new/SPRK/sample/ron.crt --sessionid nHkrMugYTkqiQzZxUDq6wzb5NMXPbRv7gBjHmaUCyLFR21onNu9KWwL3CYMK' (ron login)
DEBUG: check_output target=ron pattern=TLS handshake successful baseline=none timeout=2
PASS: Ron connected
DEBUG: check_output target=server pattern=connect ron session=.* baseline=none timeout=2
PASS: Server sees ron
RUNNING: Test_004_Beth_connect
STATUS: >>> Sending to beth: '/home/mmmm/Desktop/SPRK_DEV/new/SPRK/client.sh 127.0.0.1 1566 beth /home/mmmm/Desktop/SPRK_DEV/new/SPRK/sample/beth.sk.pem /home/mmmm/Desktop/SPRK_DEV/new/SPRK/sample/beth.crt --sessionid nHkrMugYTkqiQzZxUDq6wzb5NMXPbRv7gBjHmaUCyLFR21onNu9KWwL3CYMK' (beth login)
DEBUG: check_output target=beth pattern=TLS handshake successful baseline=none timeout=2
PASS: Beth connected
DEBUG: check_output target=beth pattern=peer ron ready baseline=none timeout=10
PASS: Beth ready with ron
RUNNING: Test_005_Ron_Beth_bidir_messaging
STATUS: Extracting FPs from ron (after connect)
STATUS: >>> Sending to ron: 'list users' (extract FPs)
STATUS: Extracting FPs from beth (from Beth's view)
STATUS: >>> Sending to beth: 'list users' (extract FPs)
STATUS: >>> Sending to ron: '510870eaf4c4aa8d1a0019ca276e36b4921d15dd612d9d6fb5226f10bb629e75 hello beth from ron' (ron->beth)
STATUS: >>> Sending to beth: 'df2a696f7473125f405150b25ac288e3bfd9b3a2abcdd5db098b18f91cf1f9b8 hello ron from beth' (beth->ron)
DEBUG: check_output target=beth pattern=\[.*\] \[ron .*] hello beth from ron baseline=none timeout=2
PASS: Beth received from ron
DEBUG: check_output target=ron pattern=\[.*\] \[beth .*] hello ron from beth baseline=none timeout=2
PASS: Ron received from beth
RUNNING: Test_006_Bob_connect_and_triangular
STATUS: >>> Sending to bob: '/home/mmmm/Desktop/SPRK_DEV/new/SPRK/client.sh 127.0.0.1 1566 bob /home/mmmm/Desktop/SPRK_DEV/new/SPRK/sample/bob.sk.pem /home/mmmm/Desktop/SPRK_DEV/new/SPRK/sample/bob.crt --sessionid nHkrMugYTkqiQzZxUDq6wzb5NMXPbRv7gBjHmaUCyLFR21onNu9KWwL3CYMK' (bob login)
DEBUG: check_output target=bob pattern=TLS handshake successful baseline=none timeout=2
PASS: Bob connected
DEBUG: check_output target=bob pattern=peer ron ready baseline=none timeout=45
PASS: Bob ready with ron
DEBUG: check_output target=bob pattern=peer beth ready baseline=none timeout=45
PASS: Bob ready with beth
STATUS: Extracting FPs from ron (after bob)
STATUS: >>> Sending to ron: 'list users' (extract FPs)
STATUS: Extracting FPs from beth (after bob)
STATUS: >>> Sending to beth: 'list users' (extract FPs)
STATUS: Extracting FPs from bob (after bob)
STATUS: >>> Sending to bob: 'list users' (extract FPs)
STATUS: >>> Sending to ron: '3e887a77935b36ce6dd63ce98b894563ba95af2c1ce07a394830f3d3d4f258bf hi bob from ron' (ron->bob)
DEBUG: check_output target=bob pattern=\[.*\] \[ron .*] hi bob from ron baseline=none timeout=2
PASS: Bob got from ron
STATUS: >>> Sending to bob: 'df2a696f7473125f405150b25ac288e3bfd9b3a2abcdd5db098b18f91cf1f9b8 hi ron from bob' (bob->ron)
DEBUG: check_output target=ron pattern=\[.*\] \[bob .*] hi ron from bob baseline=none timeout=2
PASS: Ron got from bob
STATUS: >>> Sending to bob: '510870eaf4c4aa8d1a0019ca276e36b4921d15dd612d9d6fb5226f10bb629e75 hi beth from bob' (bob->beth)
DEBUG: check_output target=beth pattern=\[.*\] \[bob .*] hi beth from bob baseline=none timeout=2
PASS: Beth got from bob
STATUS: >>> Sending to beth: '3e887a77935b36ce6dd63ce98b894563ba95af2c1ce07a394830f3d3d4f258bf hi bob from beth' (beth->bob)
DEBUG: check_output target=bob pattern=\[.*\] \[beth .*] hi bob from beth baseline=none timeout=2
PASS: Bob got from beth
RUNNING: Test_007_Multi_recipient
STATUS: >>> Sending to ron: '510870eaf4c4aa8d1a0019ca276e36b4921d15dd612d9d6fb5226f10bb629e75,3e887a77935b36ce6dd63ce98b894563ba95af2c1ce07a394830f3d3d4f258bf group hello from ron' (group)
DEBUG: check_output target=beth pattern=\[.*\] \[ron .*] group hello from ron baseline=none timeout=2
PASS: Beth got group
DEBUG: check_output target=bob pattern=\[.*\] \[ron .*] group hello from ron baseline=none timeout=2
PASS: Bob got group
RUNNING: Test_008_Beth_disconnect_reconnect_then_message_all
STATUS: >>> Sending to beth: 'q' (beth disconnects)
STATUS: >>> Sending to beth: '/home/mmmm/Desktop/SPRK_DEV/new/SPRK/client.sh 127.0.0.1 1566 beth /home/mmmm/Desktop/SPRK_DEV/new/SPRK/sample/beth.sk.pem /home/mmmm/Desktop/SPRK_DEV/new/SPRK/sample/beth.crt --sessionid nHkrMugYTkqiQzZxUDq6wzb5NMXPbRv7gBjHmaUCyLFR21onNu9KWwL3CYMK' (beth rejoins)
DEBUG: check_output target=beth pattern=TLS handshake successful baseline=0 timeout=2
PASS: Beth reconnected
DEBUG: check_output target=beth pattern=peer ron ready baseline=0 timeout=45
PASS: Beth ready with ron post-reconnect
DEBUG: check_output target=beth pattern=peer bob ready baseline=0 timeout=45
PASS: Beth ready with bob post-reconnect
STATUS: Extracting FPs from beth (post-reconnect)
STATUS: >>> Sending to beth: 'list users' (extract FPs)
STATUS: >>> Sending to beth: '3e887a77935b36ce6dd63ce98b894563ba95af2c1ce07a394830f3d3d4f258bf beth to bob post-reconnect' (beth->bob)
DEBUG: check_output target=bob pattern=\[.*\] \[beth .*] beth to bob post-reconnect baseline=none timeout=2
PASS: Bob got beth's post-reconnect message
STATUS: >>> Sending to beth: 'df2a696f7473125f405150b25ac288e3bfd9b3a2abcdd5db098b18f91cf1f9b8 beth to ron post-reconnect' (beth->ron)
DEBUG: check_output target=ron pattern=\[.*\] \[beth .*] beth to ron post-reconnect baseline=none timeout=2
PASS: Ron got beth's post-reconnect message
RUNNING: Test_009_Bob_disconnect_ron_beth_continue
STATUS: >>> Sending to bob: 'q' (bob disconnects)
STATUS: >>> Sending to ron: '510870eaf4c4aa8d1a0019ca276e36b4921d15dd612d9d6fb5226f10bb629e75 ron to beth while bob is down' (ron->beth)
DEBUG: check_output target=beth pattern=\[.*\] \[ron .*] ron to beth while bob is down baseline=none timeout=2
PASS: Beth got ron's message while bob is down
STATUS: >>> Sending to beth: 'df2a696f7473125f405150b25ac288e3bfd9b3a2abcdd5db098b18f91cf1f9b8 beth to ron while bob is down' (beth->ron)
DEBUG: check_output target=ron pattern=\[.*\] \[beth .*] beth to ron while bob is down baseline=none timeout=2
PASS: Ron got beth's message while bob is down
RUNNING: Test_010_Bob_reconnect_full_triangle_again
STATUS: >>> Sending to bob: '/home/mmmm/Desktop/SPRK_DEV/new/SPRK/client.sh 127.0.0.1 1566 bob /home/mmmm/Desktop/SPRK_DEV/new/SPRK/sample/bob.sk.pem /home/mmmm/Desktop/SPRK_DEV/new/SPRK/sample/bob.crt --sessionid nHkrMugYTkqiQzZxUDq6wzb5NMXPbRv7gBjHmaUCyLFR21onNu9KWwL3CYMK' (bob reconnects)
DEBUG: check_output target=bob pattern=TLS handshake successful baseline=0 timeout=2
PASS: Bob reconnected
DEBUG: check_output target=bob pattern=peer ron ready baseline=0 timeout=45
PASS: Bob ready with ron post-reconnect
DEBUG: check_output target=bob pattern=peer beth ready baseline=0 timeout=45
PASS: Bob ready with beth post-reconnect
STATUS: Extracting FPs from bob (final)
STATUS: >>> Sending to bob: 'list users' (extract FPs)
STATUS: >>> Sending to bob: 'df2a696f7473125f405150b25ac288e3bfd9b3a2abcdd5db098b18f91cf1f9b8 bob to ron final' (bob->ron)
DEBUG: check_output target=ron pattern=\[.*\] \[bob .*] bob to ron final baseline=none timeout=2
PASS: Ron got bob's final message
STATUS: >>> Sending to bob: '510870eaf4c4aa8d1a0019ca276e36b4921d15dd612d9d6fb5226f10bb629e75 bob to beth final' (bob->beth)
DEBUG: check_output target=beth pattern=\[.*\] \[bob .*] bob to beth final baseline=none timeout=2
PASS: Beth got bob's final message
RUNNING: Test_090_No_key_material_in_logs
PASS: No session key material in any pane output
ALL TESTS PASS
   ✓ Ron connected
   ✓ Server sees ron
   ✓ Beth connected
   ✓ Beth ready with ron
   ✓ Beth received from ron
   ✓ Ron received from beth
   ✓ Bob connected
   ✓ Bob ready with ron
   ✓ Bob ready with beth
   ✓ Bob got from ron
   ✓ Ron got from bob
   ✓ Beth got from bob
   ✓ Bob got from beth
   ✓ Beth got group
   ✓ Bob got group
   ✓ Beth reconnected
   ✓ Beth ready with ron post-reconnect
   ✓ Beth ready with bob post-reconnect
   ✓ Bob got beth's post-reconnect message
   ✓ Ron got beth's post-reconnect message
   ✓ Beth got ron's message while bob is down
   ✓ Ron got beth's message while bob is down
   ✓ Bob reconnected
   ✓ Bob ready with ron post-reconnect
   ✓ Bob ready with beth post-reconnect
   ✓ Ron got bob's final message
   ✓ Beth got bob's final message
   ✓ No session key material in any pane output
Total successful checks: 28
matrix[main]: fingerprint ordering ron<beth<bob (4/6 covered)
RUNNING: Test_001_Client_help
RUNNING: EXEC_002_Start_server
STATUS: >>> Sending to server: '/home/mmmm/Desktop/SPRK_DEV/new/SPRK/server.sh 1566' (start server)
Connection to 127.0.0.1 1566 port [tcp/*] succeeded!
RUNNING: Test_003_Ron_connect
STATUS: >>> Sending to ron: '/home/mmmm/Desktop/SPRK_DEV/new/SPRK/client.sh 127.0.0.1 1566 ron /home/mmmm/Desktop/SPRK_DEV/new/SPRK/sample/ron.sk.pem /home/mmmm/Desktop/SPRK_DEV/new/SPRK/sample/ron.crt --sessionid nHkrMugYTkqiQzZxUDq6wzb5NMXPbRv7gBjHmaUCyLFR21onNu9KWwL3CYMK' (ron login)
DEBUG: check_output target=ron pattern=TLS handshake successful baseline=none timeout=2
PASS: Ron connected
DEBUG: check_output target=server pattern=connect ron session=.* baseline=none timeout=2
PASS: Server sees ron
RUNNING: Test_004_Beth_connect
STATUS: >>> Sending to beth: '/home/mmmm/Desktop/SPRK_DEV/new/SPRK/client.sh 127.0.0.1 1566 beth /home/mmmm/Desktop/SPRK_DEV/new/SPRK/sample/beth.sk.pem /home/mmmm/Desktop/SPRK_DEV/new/SPRK/sample/beth.crt --sessionid nHkrMugYTkqiQzZxUDq6wzb5NMXPbRv7gBjHmaUCyLFR21onNu9KWwL3CYMK' (beth login)
DEBUG: check_output target=beth pattern=TLS handshake successful baseline=none timeout=2
PASS: Beth connected
DEBUG: check_output target=beth pattern=peer ron ready baseline=none timeout=10
PASS: Beth ready with ron
RUNNING: Test_005_Ron_Beth_bidir_messaging
STATUS: Extracting FPs from ron (after connect)
STATUS: >>> Sending to ron: 'list users' (extract FPs)
STATUS: Extracting FPs from beth (from Beth's view)
STATUS: >>> Sending to beth: 'list users' (extract FPs)
STATUS: >>> Sending to ron: '63ed47d6d8411c51e8460dab110d5529c61bc6036396388e9ea27defafdf49ef hello beth from ron' (ron->beth)
STATUS: >>> Sending to beth: '2ca9a29778c82acc7f8acd2ac7820b7015eb2ce8a6d9bc489ced58a0e8314b31 hello ron from beth' (beth->ron)
DEBUG: check_output target=beth pattern=\[.*\] \[ron .*] hello beth from ron baseline=none timeout=2
PASS: Beth received from ron
DEBUG: check_output target=ron pattern=\[.*\] \[beth .*] hello ron from beth baseline=none timeout=2
PASS: Ron received from beth
RUNNING: Test_006_Bob_connect_and_triangular
STATUS: >>> Sending to bob: '/home/mmmm/Desktop/SPRK_DEV/new/SPRK/client.sh 127.0.0.1 1566 bob /home/mmmm/Desktop/SPRK_DEV/new/SPRK/sample/bob.sk.pem /home/mmmm/Desktop/SPRK_DEV/new/SPRK/sample/bob.crt --sessionid nHkrMugYTkqiQzZxUDq6wzb5NMXPbRv7gBjHmaUCyLFR21onNu9KWwL3CYMK' (bob login)
DEBUG: check_output target=bob pattern=TLS handshake successful baseline=none timeout=2
PASS: Bob connected
DEBUG: check_output target=bob pattern=peer ron ready baseline=none timeout=45
PASS: Bob ready with ron
DEBUG: check_output target=bob pattern=peer beth ready baseline=none timeout=45
PASS: Bob ready with beth
STATUS: Extracting FPs from ron (after bob)
STATUS: >>> Sending to ron: 'list users' (extract FPs)
STATUS: Extracting FPs from beth (after bob)
STATUS: >>> Sending to beth: 'list users' (extract FPs)
STATUS: Extracting FPs from bob (after bob)
STATUS: >>> Sending to bob: 'list users' (extract FPs)
STATUS: >>> Sending to ron: '87c1939d926ff2ad25cb4ea318b5a0ecdf3f836cd7e2ea431cc4bd6d7051b6a1 hi bob from ron' (ron->bob)
DEBUG: check_output target=bob pattern=\[.*\] \[ron .*] hi bob from ron baseline=none timeout=2
PASS: Bob got from ron
STATUS: >>> Sending to bob: '2ca9a29778c82acc7f8acd2ac7820b7015eb2ce8a6d9bc489ced58a0e8314b31 hi ron from bob' (bob->ron)
DEBUG: check_output target=ron pattern=\[.*\] \[bob .*] hi ron from bob baseline=none timeout=2
PASS: Ron got from bob
STATUS: >>> Sending to bob: '63ed47d6d8411c51e8460dab110d5529c61bc6036396388e9ea27defafdf49ef hi beth from bob' (bob->beth)
DEBUG: check_output target=beth pattern=\[.*\] \[bob .*] hi beth from bob baseline=none timeout=2
PASS: Beth got from bob
STATUS: >>> Sending to beth: '87c1939d926ff2ad25cb4ea318b5a0ecdf3f836cd7e2ea431cc4bd6d7051b6a1 hi bob from beth' (beth->bob)
DEBUG: check_output target=bob pattern=\[.*\] \[beth .*] hi bob from beth baseline=none timeout=2
PASS: Bob got from beth
RUNNING: Test_007_Multi_recipient
STATUS: >>> Sending to ron: '63ed47d6d8411c51e8460dab110d5529c61bc6036396388e9ea27defafdf49ef,87c1939d926ff2ad25cb4ea318b5a0ecdf3f836cd7e2ea431cc4bd6d7051b6a1 group hello from ron' (group)
DEBUG: check_output target=beth pattern=\[.*\] \[ron .*] group hello from ron baseline=none timeout=2
PASS: Beth got group
DEBUG: check_output target=bob pattern=\[.*\] \[ron .*] group hello from ron baseline=none timeout=2
PASS: Bob got group
RUNNING: Test_008_Beth_disconnect_reconnect_then_message_all
STATUS: >>> Sending to beth: 'q' (beth disconnects)
STATUS: >>> Sending to beth: '/home/mmmm/Desktop/SPRK_DEV/new/SPRK/client.sh 127.0.0.1 1566 beth /home/mmmm/Desktop/SPRK_DEV/new/SPRK/sample/beth.sk.pem /home/mmmm/Desktop/SPRK_DEV/new/SPRK/sample/beth.crt --sessionid nHkrMugYTkqiQzZxUDq6wzb5NMXPbRv7gBjHmaUCyLFR21onNu9KWwL3CYMK' (beth rejoins)
DEBUG: check_output target=beth pattern=TLS handshake successful baseline=0 timeout=2
PASS: Beth reconnected
DEBUG: check_output target=beth pattern=peer ron ready baseline=0 timeout=45
PASS: Beth ready with ron post-reconnect
DEBUG: check_output target=beth pattern=peer bob ready baseline=0 timeout=45
PASS: Beth ready with bob post-reconnect
STATUS: Extracting FPs from beth (post-reconnect)
STATUS: >>> Sending to beth: 'list users' (extract FPs)
STATUS: >>> Sending to beth: '87c1939d926ff2ad25cb4ea318b5a0ecdf3f836cd7e2ea431cc4bd6d7051b6a1 beth to bob post-reconnect' (beth->bob)
DEBUG: check_output target=bob pattern=\[.*\] \[beth .*] beth to bob post-reconnect baseline=none timeout=2
PASS: Bob got beth's post-reconnect message
STATUS: >>> Sending to beth: '2ca9a29778c82acc7f8acd2ac7820b7015eb2ce8a6d9bc489ced58a0e8314b31 beth to ron post-reconnect' (beth->ron)
DEBUG: check_output target=ron pattern=\[.*\] \[beth .*] beth to ron post-reconnect baseline=none timeout=2
PASS: Ron got beth's post-reconnect message
RUNNING: Test_009_Bob_disconnect_ron_beth_continue
STATUS: >>> Sending to bob: 'q' (bob disconnects)
STATUS: >>> Sending to ron: '63ed47d6d8411c51e8460dab110d5529c61bc6036396388e9ea27defafdf49ef ron to beth while bob is down' (ron->beth)
DEBUG: check_output target=beth pattern=\[.*\] \[ron .*] ron to beth while bob is down baseline=none timeout=2
PASS: Beth got ron's message while bob is down
STATUS: >>> Sending to beth: '2ca9a29778c82acc7f8acd2ac7820b7015eb2ce8a6d9bc489ced58a0e8314b31 beth to ron while bob is down' (beth->ron)
DEBUG: check_output target=ron pattern=\[.*\] \[beth .*] beth to ron while bob is down baseline=none timeout=2
PASS: Ron got beth's message while bob is down
RUNNING: Test_010_Bob_reconnect_full_triangle_again
STATUS: >>> Sending to bob: '/home/mmmm/Desktop/SPRK_DEV/new/SPRK/client.sh 127.0.0.1 1566 bob /home/mmmm/Desktop/SPRK_DEV/new/SPRK/sample/bob.sk.pem /home/mmmm/Desktop/SPRK_DEV/new/SPRK/sample/bob.crt --sessionid nHkrMugYTkqiQzZxUDq6wzb5NMXPbRv7gBjHmaUCyLFR21onNu9KWwL3CYMK' (bob reconnects)
DEBUG: check_output target=bob pattern=TLS handshake successful baseline=0 timeout=2
PASS: Bob reconnected
DEBUG: check_output target=bob pattern=peer ron ready baseline=0 timeout=45
PASS: Bob ready with ron post-reconnect
DEBUG: check_output target=bob pattern=peer beth ready baseline=0 timeout=45
PASS: Bob ready with beth post-reconnect
STATUS: Extracting FPs from bob (final)
STATUS: >>> Sending to bob: 'list users' (extract FPs)
STATUS: >>> Sending to bob: '2ca9a29778c82acc7f8acd2ac7820b7015eb2ce8a6d9bc489ced58a0e8314b31 bob to ron final' (bob->ron)
DEBUG: check_output target=ron pattern=\[.*\] \[bob .*] bob to ron final baseline=none timeout=2
PASS: Ron got bob's final message
STATUS: >>> Sending to bob: '63ed47d6d8411c51e8460dab110d5529c61bc6036396388e9ea27defafdf49ef bob to beth final' (bob->beth)
DEBUG: check_output target=beth pattern=\[.*\] \[bob .*] bob to beth final baseline=none timeout=2
PASS: Beth got bob's final message
RUNNING: Test_090_No_key_material_in_logs
PASS: No session key material in any pane output
ALL TESTS PASS
   ✓ Ron connected
   ✓ Server sees ron
   ✓ Beth connected
   ✓ Beth ready with ron
   ✓ Beth received from ron
   ✓ Ron received from beth
   ✓ Bob connected
   ✓ Bob ready with ron
   ✓ Bob ready with beth
   ✓ Bob got from ron
   ✓ Ron got from bob
   ✓ Beth got from bob
   ✓ Bob got from beth
   ✓ Beth got group
   ✓ Bob got group
   ✓ Beth reconnected
   ✓ Beth ready with ron post-reconnect
   ✓ Beth ready with bob post-reconnect
   ✓ Bob got beth's post-reconnect message
   ✓ Ron got beth's post-reconnect message
   ✓ Beth got ron's message while bob is down
   ✓ Ron got beth's message while bob is down
   ✓ Bob reconnected
   ✓ Bob ready with ron post-reconnect
   ✓ Bob ready with beth post-reconnect
   ✓ Ron got bob's final message
   ✓ Beth got bob's final message
   ✓ No session key material in any pane output
Total successful checks: 28
matrix[main]: fingerprint ordering ron<bob<beth (5/6 covered)
RUNNING: Test_001_Client_help
RUNNING: EXEC_002_Start_server
STATUS: >>> Sending to server: '/home/mmmm/Desktop/SPRK_DEV/new/SPRK/server.sh 1566' (start server)
Connection to 127.0.0.1 1566 port [tcp/*] succeeded!
RUNNING: Test_003_Ron_connect
STATUS: >>> Sending to ron: '/home/mmmm/Desktop/SPRK_DEV/new/SPRK/client.sh 127.0.0.1 1566 ron /home/mmmm/Desktop/SPRK_DEV/new/SPRK/sample/ron.sk.pem /home/mmmm/Desktop/SPRK_DEV/new/SPRK/sample/ron.crt --sessionid nHkrMugYTkqiQzZxUDq6wzb5NMXPbRv7gBjHmaUCyLFR21onNu9KWwL3CYMK' (ron login)
DEBUG: check_output target=ron pattern=TLS handshake successful baseline=none timeout=2
PASS: Ron connected
DEBUG: check_output target=server pattern=connect ron session=.* baseline=none timeout=2
PASS: Server sees ron
RUNNING: Test_004_Beth_connect
STATUS: >>> Sending to beth: '/home/mmmm/Desktop/SPRK_DEV/new/SPRK/client.sh 127.0.0.1 1566 beth /home/mmmm/Desktop/SPRK_DEV/new/SPRK/sample/beth.sk.pem /home/mmmm/Desktop/SPRK_DEV/new/SPRK/sample/beth.crt --sessionid nHkrMugYTkqiQzZxUDq6wzb5NMXPbRv7gBjHmaUCyLFR21onNu9KWwL3CYMK' (beth login)
DEBUG: check_output target=beth pattern=TLS handshake successful baseline=none timeout=2
PASS: Beth connected
DEBUG: check_output target=beth pattern=peer ron ready baseline=none timeout=10
PASS: Beth ready with ron
RUNNING: Test_005_Ron_Beth_bidir_messaging
STATUS: Extracting FPs from ron (after connect)
STATUS: >>> Sending to ron: 'list users' (extract FPs)
STATUS: Extracting FPs from beth (from Beth's view)
STATUS: >>> Sending to beth: 'list users' (extract FPs)
STATUS: >>> Sending to ron: 'e53db4641fe36924a6bc9f205d089f1e7966c1e42692c294daab633befd1e5f8 hello beth from ron' (ron->beth)
STATUS: >>> Sending to beth: '1627fc4afce5e4cf1facff2ceae516fd50082f44ccc2409c94d50c158d0871fe hello ron from beth' (beth->ron)
DEBUG: check_output target=beth pattern=\[.*\] \[ron .*] hello beth from ron baseline=none timeout=2
PASS: Beth received from ron
DEBUG: check_output target=ron pattern=\[.*\] \[beth .*] hello ron from beth baseline=none timeout=2
PASS: Ron received from beth
RUNNING: Test_006_Bob_connect_and_triangular
STATUS: >>> Sending to bob: '/home/mmmm/Desktop/SPRK_DEV/new/SPRK/client.sh 127.0.0.1 1566 bob /home/mmmm/Desktop/SPRK_DEV/new/SPRK/sample/bob.sk.pem /home/mmmm/Desktop/SPRK_DEV/new/SPRK/sample/bob.crt --sessionid nHkrMugYTkqiQzZxUDq6wzb5NMXPbRv7gBjHmaUCyLFR21onNu9KWwL3CYMK' (bob login)
DEBUG: check_output target=bob pattern=TLS handshake successful baseline=none timeout=2
PASS: Bob connected
DEBUG: check_output target=bob pattern=peer ron ready baseline=none timeout=45
PASS: Bob ready with ron
DEBUG: check_output target=bob pattern=peer beth ready baseline=none timeout=45
PASS: Bob ready with beth
STATUS: Extracting FPs from ron (after bob)
STATUS: >>> Sending to ron: 'list users' (extract FPs)
STATUS: Extracting FPs from beth (after bob)
STATUS: >>> Sending to beth: 'list users' (extract FPs)
STATUS: Extracting FPs from bob (after bob)
STATUS: >>> Sending to bob: 'list users' (extract FPs)
STATUS: >>> Sending to ron: '244b33a82367f5b400e7691824e8d6e1aca007ecf7432e598f436e2b16564570 hi bob from ron' (ron->bob)
DEBUG: check_output target=bob pattern=\[.*\] \[ron .*] hi bob from ron baseline=none timeout=2
PASS: Bob got from ron
STATUS: >>> Sending to bob: '1627fc4afce5e4cf1facff2ceae516fd50082f44ccc2409c94d50c158d0871fe hi ron from bob' (bob->ron)
DEBUG: check_output target=ron pattern=\[.*\] \[bob .*] hi ron from bob baseline=none timeout=2
PASS: Ron got from bob
STATUS: >>> Sending to bob: 'e53db4641fe36924a6bc9f205d089f1e7966c1e42692c294daab633befd1e5f8 hi beth from bob' (bob->beth)
DEBUG: check_output target=beth pattern=\[.*\] \[bob .*] hi beth from bob baseline=none timeout=2
PASS: Beth got from bob
STATUS: >>> Sending to beth: '244b33a82367f5b400e7691824e8d6e1aca007ecf7432e598f436e2b16564570 hi bob from beth' (beth->bob)
DEBUG: check_output target=bob pattern=\[.*\] \[beth .*] hi bob from beth baseline=none timeout=2
PASS: Bob got from beth
RUNNING: Test_007_Multi_recipient
STATUS: >>> Sending to ron: 'e53db4641fe36924a6bc9f205d089f1e7966c1e42692c294daab633befd1e5f8,244b33a82367f5b400e7691824e8d6e1aca007ecf7432e598f436e2b16564570 group hello from ron' (group)
DEBUG: check_output target=beth pattern=\[.*\] \[ron .*] group hello from ron baseline=none timeout=2
PASS: Beth got group
DEBUG: check_output target=bob pattern=\[.*\] \[ron .*] group hello from ron baseline=none timeout=2
PASS: Bob got group
RUNNING: Test_008_Beth_disconnect_reconnect_then_message_all
STATUS: >>> Sending to beth: 'q' (beth disconnects)
STATUS: >>> Sending to beth: '/home/mmmm/Desktop/SPRK_DEV/new/SPRK/client.sh 127.0.0.1 1566 beth /home/mmmm/Desktop/SPRK_DEV/new/SPRK/sample/beth.sk.pem /home/mmmm/Desktop/SPRK_DEV/new/SPRK/sample/beth.crt --sessionid nHkrMugYTkqiQzZxUDq6wzb5NMXPbRv7gBjHmaUCyLFR21onNu9KWwL3CYMK' (beth rejoins)
DEBUG: check_output target=beth pattern=TLS handshake successful baseline=0 timeout=2
PASS: Beth reconnected
DEBUG: check_output target=beth pattern=peer ron ready baseline=0 timeout=45
PASS: Beth ready with ron post-reconnect
DEBUG: check_output target=beth pattern=peer bob ready baseline=0 timeout=45
PASS: Beth ready with bob post-reconnect
STATUS: Extracting FPs from beth (post-reconnect)
STATUS: >>> Sending to beth: 'list users' (extract FPs)
STATUS: >>> Sending to beth: '244b33a82367f5b400e7691824e8d6e1aca007ecf7432e598f436e2b16564570 beth to bob post-reconnect' (beth->bob)
DEBUG: check_output target=bob pattern=\[.*\] \[beth .*] beth to bob post-reconnect baseline=none timeout=2
PASS: Bob got beth's post-reconnect message
STATUS: >>> Sending to beth: '1627fc4afce5e4cf1facff2ceae516fd50082f44ccc2409c94d50c158d0871fe beth to ron post-reconnect' (beth->ron)
DEBUG: check_output target=ron pattern=\[.*\] \[beth .*] beth to ron post-reconnect baseline=none timeout=2
PASS: Ron got beth's post-reconnect message
RUNNING: Test_009_Bob_disconnect_ron_beth_continue
STATUS: >>> Sending to bob: 'q' (bob disconnects)
STATUS: >>> Sending to ron: 'e53db4641fe36924a6bc9f205d089f1e7966c1e42692c294daab633befd1e5f8 ron to beth while bob is down' (ron->beth)
DEBUG: check_output target=beth pattern=\[.*\] \[ron .*] ron to beth while bob is down baseline=none timeout=2
PASS: Beth got ron's message while bob is down
STATUS: >>> Sending to beth: '1627fc4afce5e4cf1facff2ceae516fd50082f44ccc2409c94d50c158d0871fe beth to ron while bob is down' (beth->ron)
DEBUG: check_output target=ron pattern=\[.*\] \[beth .*] beth to ron while bob is down baseline=none timeout=2
PASS: Ron got beth's message while bob is down
RUNNING: Test_010_Bob_reconnect_full_triangle_again
STATUS: >>> Sending to bob: '/home/mmmm/Desktop/SPRK_DEV/new/SPRK/client.sh 127.0.0.1 1566 bob /home/mmmm/Desktop/SPRK_DEV/new/SPRK/sample/bob.sk.pem /home/mmmm/Desktop/SPRK_DEV/new/SPRK/sample/bob.crt --sessionid nHkrMugYTkqiQzZxUDq6wzb5NMXPbRv7gBjHmaUCyLFR21onNu9KWwL3CYMK' (bob reconnects)
DEBUG: check_output target=bob pattern=TLS handshake successful baseline=0 timeout=2
PASS: Bob reconnected
DEBUG: check_output target=bob pattern=peer ron ready baseline=0 timeout=45
PASS: Bob ready with ron post-reconnect
DEBUG: check_output target=bob pattern=peer beth ready baseline=0 timeout=45
PASS: Bob ready with beth post-reconnect
STATUS: Extracting FPs from bob (final)
STATUS: >>> Sending to bob: 'list users' (extract FPs)
STATUS: >>> Sending to bob: '1627fc4afce5e4cf1facff2ceae516fd50082f44ccc2409c94d50c158d0871fe bob to ron final' (bob->ron)
DEBUG: check_output target=ron pattern=\[.*\] \[bob .*] bob to ron final baseline=none timeout=2
PASS: Ron got bob's final message
STATUS: >>> Sending to bob: 'e53db4641fe36924a6bc9f205d089f1e7966c1e42692c294daab633befd1e5f8 bob to beth final' (bob->beth)
DEBUG: check_output target=beth pattern=\[.*\] \[bob .*] bob to beth final baseline=none timeout=2
PASS: Beth got bob's final message
RUNNING: Test_090_No_key_material_in_logs
PASS: No session key material in any pane output
ALL TESTS PASS
   ✓ Ron connected
   ✓ Server sees ron
   ✓ Beth connected
   ✓ Beth ready with ron
   ✓ Beth received from ron
   ✓ Ron received from beth
   ✓ Bob connected
   ✓ Bob ready with ron
   ✓ Bob ready with beth
   ✓ Bob got from ron
   ✓ Ron got from bob
   ✓ Beth got from bob
   ✓ Bob got from beth
   ✓ Beth got group
   ✓ Bob got group
   ✓ Beth reconnected
   ✓ Beth ready with ron post-reconnect
   ✓ Beth ready with bob post-reconnect
   ✓ Bob got beth's post-reconnect message
   ✓ Ron got beth's post-reconnect message
   ✓ Beth got ron's message while bob is down
   ✓ Ron got beth's message while bob is down
   ✓ Bob reconnected
   ✓ Bob ready with ron post-reconnect
   ✓ Bob ready with beth post-reconnect
   ✓ Ron got bob's final message
   ✓ Beth got bob's final message
   ✓ No session key material in any pane output
Total successful checks: 28
matrix[main]: covered 6/6 orderings

```


