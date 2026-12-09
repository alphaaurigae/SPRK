#include "shared_common_crypto.h"
#include "shared_common_util.h"
#include "shared_net_common_protocol.h"
#include "shared_net_key_util.h"
#include "shared_net_message_util.h"
#include "shared_net_rekey_util.h"

#include "client_commands.h"
#include "client_crypto_util.h"
#include "client_message_util.h"
#include "client_peer_manager.h"
#include "client_runtime.h"

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <iostream>
#include <set>
#include <sstream>
#include <streambuf>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace {

int g_failures = 0;
int g_checks = 0;
std::ostream *g_report = nullptr;

void check(bool ok, const std::string &what) {
  ++g_checks;
  if (!ok)
    ++g_failures;
  (*g_report) << (ok ? "PASS: " : "FAIL: ") << what << "\n";
}

struct NullBuf : std::streambuf {
  int overflow(int c) override { return c; }
};

class Capture {
public:
  Capture()
      : old_out_{std::cout.rdbuf(out_.rdbuf())},
        old_err_{std::cerr.rdbuf(&null_)} {}
  ~Capture() {
    std::cout.rdbuf(old_out_);
    std::cerr.rdbuf(old_err_);
  }
  Capture(const Capture &) = delete;
  Capture &operator=(const Capture &) = delete;

  [[nodiscard]] std::string text() const { return out_.str(); }
  [[nodiscard]] size_t count(const std::string &needle) const {
    const std::string hay = out_.str();
    size_t n = 0;
    for (size_t pos = hay.find(needle); pos != std::string::npos;
         pos = hay.find(needle, pos + 1))
      ++n;
    return n;
  }

private:
  std::ostringstream out_;
  NullBuf null_;
  std::streambuf *old_out_;
  std::streambuf *old_err_;
};

struct Fixture {
  std::string peer_fp;
  secure_vector peer_pk;
  secure_vector inbound_key;
  std::array<unsigned char, SHA256_LEN> peer_fp_raw{};
};

Fixture install_peer(const std::string &name) {
  Fixture f;
  f.peer_pk = random_bytes(2592);
  f.peer_fp_raw = fingerprint_sha256(f.peer_pk);
  f.peer_fp = fingerprint_to_hex(f.peer_fp_raw);
  f.inbound_key = random_bytes(32);

  const std::lock_guard<std::mutex> lk(peer_globals::peers_mtx());
  PeerInfo &pi = peer_globals::peers()[f.peer_fp];
  pi.username = name;
  pi.peer_fp_hex = f.peer_fp;
  pi.identity_pk = f.peer_pk;
  pi.keys.recv_key = f.inbound_key;
  pi.keys.send_key = random_bytes(32);
  pi.ready = true;
  return f;
}

Parsed make_chat(const Fixture &f, const std::string &from, uint32_t seq,
                 const std::string &text, bool corrupt = false) {
  const auto nonce = derive_nonce_from_session(f.inbound_key, seq);
  const std::string aad_s =
      AADBuilder{peer_globals::my_fp_hex(), f.peer_fp}.build_for_seq(seq);
  const std::vector<unsigned char> aad(aad_s.begin(), aad_s.end());
  auto ct = aead_encrypt_with_nonce(
      f.inbound_key,
      std::span<const unsigned char>(
          reinterpret_cast<const unsigned char *>(text.data()), text.size()),
      aad, nonce);
  if (corrupt)
    ct[0] ^= 0x5A;

  Parsed p;
  p.type = MSG_CHAT;
  p.from = from;
  p.to = peer_globals::my_username();
  p.identity_pk.assign(f.peer_fp_raw.begin(), f.peer_fp_raw.end());
  p.seq = seq;
  p.nonce.assign(nonce.begin(), nonce.end());
  p.ciphertext = std::move(ct);
  return p;
}

std::string line_for(const std::string &text) { return "] " + text + "\n"; }

void phase_receive_policy() {
  peer_globals::peers().clear();
  const Fixture f = install_peer("bob");

  auto feed = [&](uint32_t seq, const std::string &text, bool corrupt = false) {
    Capture cap;
    handle_chat(make_chat(f, "bob", seq, text, corrupt));
    return cap.count(line_for(text));
  };

  check(feed(50, "forged-050", true) == 0, "forged frame (bad tag, seq=50) is not delivered");
  check(feed(0, "msg-000") == 1, "valid seq=0 delivered after forged frame");
  check(feed(0, "msg-000") == 0, "duplicate of last accepted seq=0 rejected");
  check(feed(1, "msg-001") == 1, "seq=1 delivered (forged frame did not poison receive state)");
  check(feed(5, "msg-005") == 1, "forward gap of 3 (seq=5, expected 2) delivered");
  check(feed(3, "msg-003") == 0, "backward seq=3 rejected (no reordering policy)");
  check(feed(60, "msg-060") == 1, "forward gap within window (seq=60, expected 6) delivered");
  check(feed(300, "msg-300") == 0, "forward gap beyond window (seq=300) rejected");
  check(feed(61, "msg-061") == 1, "seq=61 delivered after rejected far-future frame");
  check(feed(61, "msg-061") == 0, "duplicate seq=61 rejected");
  check(feed(60, "msg-060") == 0, "replay of earlier seq=60 rejected");

#ifdef SPRK_TEST_NEW_API
  {
    const std::lock_guard<std::mutex> lk(peer_globals::peers_mtx());
    PeerInfo &pi = peer_globals::peers().at(f.peer_fp);
    const uint64_t before = pi.epoch;
    check(pi.recv_seq == 62, "recv_seq is next-expected (62) after seq=61");
    pi.reset_channel();
    check(pi.epoch == before + 1 && !pi.ready && pi.recv_seq == 0 &&
              pi.send_seq == 0 && pi.keys.recv_key.empty(),
          "reset_channel bumps epoch, clears keys and counters");
    DirectionalSessionKeys fresh;
    fresh.send_key = random_bytes(32);
    fresh.recv_key = f.inbound_key;
    pi.install_keys(std::move(fresh));
    check(pi.ready && pi.epoch == before + 2 && pi.recv_seq == 0,
          "install_keys bumps epoch and re-arms channel with fresh counters");
    const auto ct = random_bytes(1088);
    check(pi.remember_encaps(ct), "first encaps ciphertext accepted");
    check(!pi.remember_encaps(ct), "replayed encaps ciphertext rejected");
  }
  check(feed(0, "msg-new-000") == 1, "seq=0 accepted again after new key epoch");
  check(classify_recv_seq(UINT32_MAX, 0) == RecvSeqVerdict::Exhausted,
        "UINT32_MAX seq is never accepted");
  {
    uint32_t next = UINT32_MAX - 1;
    const auto a = reserve_send_seq(next);
    const auto b = reserve_send_seq(next);
    check(a.has_value() && !b.has_value() && next == UINT32_MAX,
          "send counter never wraps");
  }
#endif
}

void phase_send_reservation() {
  std::unordered_map<std::string, PeerInfo> peers;
  std::mutex mtx;
  const std::string fp = "peer";
  {
    PeerInfo &pi = peers[fp];
    pi.username = "bob";
    pi.peer_fp_hex = "peerfp";
    pi.keys.send_key = random_bytes(32);
    pi.ready = true;
  }

  constexpr int kThreads = 8;
  constexpr int kPerThread = 2000;
  std::vector<std::vector<uint32_t>> seen(kThreads);
  std::vector<std::thread> threads;
  threads.reserve(kThreads);
  for (int t = 0; t < kThreads; ++t) {
    threads.emplace_back([&, t] {
      seen[static_cast<size_t>(t)].reserve(kPerThread);
      for (int i = 0; i < kPerThread; ++i) {
        const auto ctx = prepare_message_context(fp, "myfp", peers, mtx);
        if (ctx.valid)
          seen[static_cast<size_t>(t)].push_back(ctx.seq);
      }
    });
  }
  for (auto &th : threads)
    th.join();

  std::set<uint32_t> unique;
  size_t total = 0;
  for (const auto &v : seen) {
    total += v.size();
    unique.insert(v.begin(), v.end());
  }
  check(unique.size() == total,
        "concurrent send reservations never hand out the same seq twice");
  check(total == static_cast<size_t>(kThreads) * kPerThread,
        "every concurrent reservation succeeded");

  {
    const std::lock_guard<std::mutex> lk(mtx);
    peers[fp].send_seq = UINT32_MAX;
  }
  check(!prepare_message_context(fp, "myfp", peers, mtx).valid,
        "no reservation once the 32-bit sequence space is exhausted");
}

void phase_threads() {
  peer_globals::peers().clear();
  const Fixture f = install_peer("bob");

  std::atomic<bool> stop{false};
  std::thread churn([&] {
    unsigned i = 0;
    while (!stop.load(std::memory_order_acquire)) {
      const std::string key = "dummy" + std::to_string(i++ % 512);
      {
        const std::lock_guard<std::mutex> lk(peer_globals::peers_mtx());
        peer_globals::peers()[key].username = "x";
      }
      {
        const std::lock_guard<std::mutex> lk(peer_globals::peers_mtx());
        peer_globals::peers().erase(key);
      }
    }
  });

  {
    Capture cap;
    for (uint32_t seq = 0; seq < 400; ++seq)
      handle_chat(make_chat(f, "bob", seq, "thr-" + std::to_string(seq)));
  }
  stop.store(true, std::memory_order_release);
  churn.join();
  check(true, "handle_chat concurrent with peer-map mutation completed");
}

void phase_reannounce_rule() {
  peer_globals::peers().clear();
  peer_globals::fps_by_username().clear();
  const std::string saved_my_fp = peer_globals::my_fp_hex();

  const auto [peer_pk, peer_sk] = pqsig_keypair(SIG_ALG_NAME);
  const auto peer_fp_raw = fingerprint_sha256(peer_pk);
  const std::string peer_fp = fingerprint_to_hex(peer_fp_raw);
  const std::string sid(SESSION_ID_LEN, 'A');
  const secure_vector eph = random_bytes(ML_KEM_768_PUBLIC_KEY_LEN);
  std::unordered_set<std::string> fps;

  auto prime = [&]() -> PeerInfo & {
    PeerInfo &pi = peer_globals::peers()[peer_fp];
    pi.username = "bob";
    pi.peer_fp_hex = peer_fp;
    pi.identity_pk = secure_vector(peer_pk.begin(), peer_pk.end());
    pi.eph_pk = eph;
    pi.keys.send_key = random_bytes(32);
    pi.keys.recv_key = random_bytes(32);
    pi.ready = true;
    pi.sent_hello = true;
    pi.rate_limit_counter = 0;
    return pi;
  };

  auto hello = [&](const secure_vector &hello_eph,
                   const std::vector<unsigned char> &target) {
    Parsed p;
    p.type = MSG_HELLO;
    p.username = "bob";
    p.eph_pk.assign(hello_eph.begin(), hello_eph.end());
    p.id_alg = ALGO_MLDSA87;
    p.identity_pk = peer_pk;
    p.session_id = sid;
    p.target_fp = target;
    std::vector<unsigned char> msg(p.eph_pk);
    msg.insert(msg.end(), sid.begin(), sid.end());
    msg.insert(msg.end(), p.username.begin(), p.username.end());
    p.signature = pqsig_sign(SIG_ALG_NAME, peer_sk, msg);
    return p;
  };

  auto run = [&](PeerInfo &pi, const Parsed &p) {
    Capture cap;
    return update_peer_state(pi, p, PeerNameIn{"bob"}, PeerKeyIn{peer_fp},
                             PeerFpHexIn{peer_fp}, FpsSetRef{fps}, MsU{1});
  };

  peer_globals::my_fp_hex() = std::string(64, '0');
  {
    PeerInfo &pi = prime();
    const bool proceed = run(pi, hello(eph, {}));
    check(proceed && !pi.ready && !pi.sent_hello,
          "initiator resets a ready channel on an untargeted bare re-announce (same eph key)");
  }
  {
    PeerInfo &pi = prime();
    const bool proceed =
        run(pi, hello(eph, std::vector<unsigned char>(peer_fp_raw.begin(),
                                                       peer_fp_raw.end())));
    check(!proceed && pi.ready,
          "addressed bare hello (server cache copy / reflex) does not reset a ready initiator");
  }

  peer_globals::my_fp_hex() = std::string(64, 'f');
  {
    PeerInfo &pi = prime();
    const bool proceed = run(pi, hello(eph, {}));
    check(!proceed && pi.ready,
          "responder keeps a ready channel on a bare re-announce (initiator will re-encapsulate)");
  }

  peer_globals::my_fp_hex() = std::string(64, '0');
  {
    PeerInfo &pi = prime();
    const secure_vector other_eph = random_bytes(ML_KEM_768_PUBLIC_KEY_LEN);
    const bool proceed = run(pi, hello(other_eph, {}));
    check(proceed && !pi.ready, "new ephemeral key from peer resets the channel");
  }

  peer_globals::my_fp_hex() = saved_my_fp;
  peer_globals::peers().clear();
  peer_globals::fps_by_username().clear();
}

} // namespace

int main() {
  g_report = &std::cerr;
  peer_globals::my_username() = "ron";
  peer_globals::my_fp_hex() = to_hex(random_bytes(32));

  phase_receive_policy();
  phase_send_reservation();
  phase_threads();
  phase_reannounce_rule();

  std::cerr << "checks=" << g_checks << " failures=" << g_failures << "\n";
  return g_failures == 0 ? 0 : 1;
}
