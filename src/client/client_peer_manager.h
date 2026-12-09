#ifndef CLIENT_PEER_MANAGER_H
#define CLIENT_PEER_MANAGER_H

#include "shared_common_crypto.h"
#include "shared_common_util.h"
#include "shared_net_rekey_util.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <mutex>
#include <openssl/crypto.h>
#include <span>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

struct PeerParsed;

struct PeerInfo {
  std::string username{};
  std::string bound_session_id{};
  secure_vector eph_pk{};
  secure_vector identity_pk{};
  std::string peer_fp_hex{};
  DirectionalSessionKeys keys{};
  uint32_t recv_seq = 0;
  uint32_t send_seq = 0;
  uint64_t epoch = 0;
  std::vector<std::array<unsigned char, SHA256_LEN>> seen_encaps{};
  uint64_t last_recv_time = 0;
  uint64_t last_send_time = 0;
  uint32_t rate_limit_counter = 0;
  uint64_t rate_limit_window_start = 0;
  bool ready = false;
  bool sent_hello = false;
  bool identity_verified = false;

  static constexpr size_t MAX_SEEN_ENCAPS = 32;

  void wipe_keys() noexcept {
    if (!keys.send_key.empty())
      OPENSSL_cleanse(keys.send_key.data(), keys.send_key.size());
    if (!keys.recv_key.empty())
      OPENSSL_cleanse(keys.recv_key.data(), keys.recv_key.size());
    keys.send_key.clear();
    keys.recv_key.clear();
  }

  void reset_channel() noexcept {
    wipe_keys();
    ready = false;
    sent_hello = false;
    send_seq = 0;
    recv_seq = 0;
    ++epoch;
  }

  void install_keys(DirectionalSessionKeys &&fresh) noexcept {
    wipe_keys();
    keys = std::move(fresh);
    send_seq = 0;
    recv_seq = 0;
    ++epoch;
    ready = true;
    identity_verified = true;
  }

  [[nodiscard]] bool remember_encaps(std::span<const unsigned char> ct) {
    const auto digest = fingerprint_sha256(ct);
    if (std::ranges::find(seen_encaps, digest) != seen_encaps.end())
      return false;
    if (seen_encaps.size() >= MAX_SEEN_ENCAPS)
      seen_encaps.erase(seen_encaps.begin());
    seen_encaps.push_back(digest);
    return true;
  }
};

struct MsU {
  uint64_t v{};
  explicit MsU(uint64_t x) noexcept : v(x) {}
};

struct PeerNameStr {
  std::string_view v{};
  explicit PeerNameStr(std::string_view s) noexcept : v(s) {}
};

struct PeerFpHexStr {
  std::string_view v{};
  explicit PeerFpHexStr(std::string_view s) noexcept : v(s) {}
};

#ifndef SPRK_REKEY_INTERVAL
#define SPRK_REKEY_INTERVAL 1024
#endif
static constexpr uint32_t REKEY_INTERVAL = SPRK_REKEY_INTERVAL;
static constexpr size_t MAX_PEERS = 256;
static constexpr uint32_t RATE_LIMIT_MSGS = 100;
static constexpr uint64_t RATE_LIMIT_WINDOW_MS = 1000;

namespace peer_globals {

inline std::unordered_map<std::string, PeerInfo> &peers() noexcept {
  static std::unordered_map<std::string, PeerInfo> obj;
  return obj;
}

inline std::unordered_map<std::string, std::unordered_set<std::string>> &
fps_by_username() noexcept {
  static std::unordered_map<std::string, std::unordered_set<std::string>> obj;
  return obj;
}

inline std::mutex &peers_mtx() noexcept {
  static std::mutex obj;
  return obj;
}

inline std::string &my_username() noexcept {
  static std::string obj;
  return obj;
}

inline std::string &session_id() noexcept {
  static std::string obj;
  return obj;
}

inline secure_vector &my_eph_pk() noexcept {
  static secure_vector obj;
  return obj;
}

inline secure_vector &my_eph_sk() noexcept {
  static secure_vector obj;
  return obj;
}

inline secure_vector &my_identity_pk() noexcept {
  static secure_vector obj;
  return obj;
}

inline secure_vector &my_identity_sk() noexcept {
  static secure_vector obj;
  return obj;
}

inline std::string &my_fp_hex() noexcept {
  static std::string obj;
  return obj;
}

} // namespace peer_globals

static bool check_rate_limit(PeerInfo &pi) noexcept {
  RateLimitState state{pi.rate_limit_counter, pi.rate_limit_window_start};
  const bool allowed = check_rate_limit(state, get_current_timestamp_ms(),
                                        RATE_LIMIT_MSGS, RATE_LIMIT_WINDOW_MS);
  pi.rate_limit_counter = state.counter;
  pi.rate_limit_window_start = state.window_start_ms;
  return allowed;
}

void update_peer_info(PeerInfo &pi, PeerNameStr peer_name,
                      PeerFpHexStr peer_fp_hex,
                      std::unordered_set<std::string> &fps_set) {
  pi.username = std::string(peer_name.v);
  if (!peer_fp_hex.v.empty()) {
    fps_set.insert(std::string(peer_fp_hex.v));
    pi.peer_fp_hex = std::string(peer_fp_hex.v);
    std::cerr << "[" << get_current_timestamp_ms()
              << "] update_peer_info: set peer '" << std::string(peer_name.v)
              << "' fp="
              << std::string(peer_fp_hex.v)
                     .substr(0, std::min<size_t>(peer_fp_hex.v.size(), 12))
              << "\n";
  } else {
    const std::string peer_key = "uname:" + std::string(peer_name.v);
    fps_set.insert(peer_key);
    pi.peer_fp_hex = peer_key;
    std::cerr << "[" << get_current_timestamp_ms()
              << "] update_peer_info: set peer '" << std::string(peer_name.v)
              << "' uname-key=" << peer_key << "\n";
  }
}

// An encaps is only ever meaningful if it explicitly names the intended
// recipient's fingerprint -- the wire protocol broadcasts every MSG_HELLO to
// the whole session, so without this check a bystander (or a stale-but-still
// "ready" peer who was never told the sender disconnected/reconnected) has no
// principled way to tell whether a given ciphertext is theirs to decapsulate.
[[nodiscard]] inline bool encaps_targets_me(const Parsed &p) noexcept {
  if (p.encaps.empty() || p.target_fp.empty())
    return false;
  const auto my_fp_bytes = from_hex(peer_globals::my_fp_hex());
  return p.target_fp.size() == my_fp_bytes.size() &&
         std::equal(p.target_fp.begin(), p.target_fp.end(),
                    my_fp_bytes.begin());
}

bool detect_key_changes(const PeerInfo &pi, const Parsed &p, bool &pk_changed,
                        bool &has_new_encaps) {
  const bool had_eph_pk = !pi.eph_pk.empty();
  pk_changed = had_eph_pk && (pi.eph_pk.size() != p.eph_pk.size() ||
                              !std::equal(pi.eph_pk.begin(), pi.eph_pk.end(),
                                          p.eph_pk.begin()));
  has_new_encaps = had_eph_pk && encaps_targets_me(p);
  return !had_eph_pk || pk_changed || has_new_encaps;
}

void handle_rekey(PeerInfo &pi, PeerNameStr peer_name, MsU ms) {
  pi.reset_channel();
  pi.identity_verified = false;
  std::cout << "[" << ms.v << "] peer " << std::string(peer_name.v)
            << " rekeyed\n";
}

void update_keys_and_log_connect(PeerInfo &pi, const Parsed &p,
                                 PeerNameStr peer_name, MsU ms) {
  pi.eph_pk = secure_vector(p.eph_pk.begin(), p.eph_pk.end());
  pi.identity_pk = secure_vector(p.identity_pk.begin(), p.identity_pk.end());

  const std::string ts = format_hhmmss(ms.v);
  std::string shortpk = "(no pk)";
  if (!p.identity_pk.empty()) {
    const std::string hexpk =
        to_hex(p.identity_pk.data(), p.identity_pk.size());
    shortpk = (hexpk.size() > 20) ? hexpk.substr(0, 10) + "..." +
                                        hexpk.substr(hexpk.size() - 10)
                                  : hexpk;
  }
  std::cout << "[" << ts << "] connect " << std::string(peer_name.v)
            << " pubkey=" << shortpk << "\n";
}

#endif
