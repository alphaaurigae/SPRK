#ifndef SHARED_NET_REKEY_UTIL_H
#define SHARED_NET_REKEY_UTIL_H

#include <Poco/Timestamp.h>
#include <asio/basic_waitable_timer.hpp>
#include <asio/dispatch.hpp>
#include <asio/io_context.hpp>
#include <asio/steady_timer.hpp>
#include <asio/strand.hpp>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <limits>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

constexpr uint32_t DEFAULT_REKEY_INTERVAL = 1024;
constexpr uint32_t DEFAULT_MAX_SEQ_GAP = 100;
constexpr uint32_t DEFAULT_SEQ_JITTER_BUFFER = 3;
constexpr uint64_t DEFAULT_MESSAGE_TIMEOUT_MS = 60000;

[[nodiscard]] constexpr bool
should_rekey(uint32_t sequence_number,
             uint32_t rekey_interval = DEFAULT_REKEY_INTERVAL) noexcept {
  return sequence_number >= rekey_interval;
}

[[nodiscard]] constexpr bool is_sequence_gap_valid(
    uint32_t received_seq, uint32_t expected_seq,
    uint32_t max_gap = DEFAULT_MAX_SEQ_GAP,
    uint32_t jitter_buffer = DEFAULT_SEQ_JITTER_BUFFER) noexcept {
  return received_seq >= expected_seq &&
         (received_seq - expected_seq) <= (max_gap + jitter_buffer);
}

[[nodiscard]] constexpr bool is_replay_attack(uint32_t received_seq,
                                              uint32_t expected_seq) noexcept {
  return received_seq < expected_seq;
}

enum class RecvSeqVerdict : uint8_t {
  Accept,
  Duplicate,
  GapTooLarge,
  Exhausted
};

[[nodiscard]] constexpr RecvSeqVerdict
classify_recv_seq(uint32_t received_seq, uint32_t next_expected,
                  uint32_t max_gap = DEFAULT_MAX_SEQ_GAP,
                  uint32_t jitter_buffer = DEFAULT_SEQ_JITTER_BUFFER) noexcept {
  if (received_seq == std::numeric_limits<uint32_t>::max())
    return RecvSeqVerdict::Exhausted;
  if (is_replay_attack(received_seq, next_expected))
    return RecvSeqVerdict::Duplicate;
  return is_sequence_gap_valid(received_seq, next_expected, max_gap,
                               jitter_buffer)
             ? RecvSeqVerdict::Accept
             : RecvSeqVerdict::GapTooLarge;
}

[[nodiscard]] constexpr uint32_t
next_expected_after(uint32_t accepted_seq) noexcept {
  return accepted_seq + 1U;
}

[[nodiscard]] constexpr std::optional<uint32_t>
reserve_send_seq(uint32_t &next_send) noexcept {
  if (next_send == std::numeric_limits<uint32_t>::max())
    return std::nullopt;
  return next_send++;
}

[[nodiscard]] inline bool is_message_timeout_exceeded(
    uint64_t last_message_time_ms, uint64_t current_time_ms,
    uint64_t timeout_ms = DEFAULT_MESSAGE_TIMEOUT_MS) noexcept {
  return last_message_time_ms > 0 &&
         (current_time_ms - last_message_time_ms) > timeout_ms;
}

[[nodiscard]] inline std::string
build_key_derivation_context(std::string_view fp1,
                             std::string_view fp2) noexcept {
  return (fp1 < fp2) ? std::string(fp1) + "|" + std::string(fp2)
                     : std::string(fp2) + "|" + std::string(fp1);
}

[[nodiscard]] inline std::string
build_username_context(std::string_view username1,
                       std::string_view username2) noexcept {
  return (username1 < username2)
             ? std::string(username1) + "|" + std::string(username2)
             : std::string(username2) + "|" + std::string(username1);
}

[[nodiscard]] inline uint64_t get_current_timestamp_ms_poco() noexcept {
  return static_cast<uint64_t>(Poco::Timestamp().epochMicroseconds() / 1000);
}

[[nodiscard]] inline uint64_t get_current_timestamp_ms() noexcept {
  return get_current_timestamp_ms_poco();
}

struct RateLimitState {
  uint32_t counter = 0;
  uint64_t window_start_ms = 0;

  constexpr void reset(uint64_t current_ms) noexcept {
    counter = 0;
    window_start_ms = current_ms;
  }
};

[[nodiscard]] inline bool check_rate_limit(RateLimitState &state,
                                           uint64_t current_time_ms,
                                           uint32_t max_messages = 100,
                                           uint64_t window_ms = 1000) noexcept {
  if (current_time_ms - state.window_start_ms > window_ms) {
    state.counter = 0;
    state.window_start_ms = current_time_ms;
  }

  return ++state.counter <= max_messages;
}
class RekeyTimer {
public:
  using Callback = std::function<void(const std::error_code &)>;

  explicit RekeyTimer(asio::io_context &io,
                      std::chrono::milliseconds interval =
                          std::chrono::milliseconds{DEFAULT_MESSAGE_TIMEOUT_MS})
      : core_{std::make_shared<Core>(io, interval)} {}

  RekeyTimer(const RekeyTimer &) = delete;
  RekeyTimer &operator=(const RekeyTimer &) = delete;
  RekeyTimer(RekeyTimer &&) noexcept = default;
  RekeyTimer &operator=(RekeyTimer &&other) noexcept {
    if (this != &other) {
      stop();
      core_ = std::move(other.core_);
    }
    return *this;
  }
  ~RekeyTimer() { stop(); }

  void start(Callback callback) {
    if (!core_)
      return;
    const uint64_t gen =
        core_->generation.fetch_add(1, std::memory_order_acq_rel) + 1;
    core_->active.store(true, std::memory_order_release);
    asio::dispatch(core_->strand, [core = core_, cb = std::move(callback),
                                   gen]() mutable {
      if (core->generation.load(std::memory_order_acquire) != gen)
        return;
      core->callback = std::move(cb);
      arm(core, gen);
    });
  }

  void stop() noexcept {
    if (!core_)
      return;
    core_->generation.fetch_add(1, std::memory_order_acq_rel);
    core_->active.store(false, std::memory_order_release);
    asio::dispatch(core_->strand, [core = core_] {
      std::error_code ec;
      core->timer.cancel(ec);
    });
  }

  void reset() {
    if (!core_ || !core_->active.load(std::memory_order_acquire))
      return;
    const uint64_t gen =
        core_->generation.fetch_add(1, std::memory_order_acq_rel) + 1;
    asio::dispatch(core_->strand, [core = core_, gen] {
      if (core->generation.load(std::memory_order_acquire) != gen)
        return;
      arm(core, gen);
    });
  }

  [[nodiscard]] bool active() const noexcept {
    return core_ && core_->active.load(std::memory_order_acquire);
  }

  void set_interval(std::chrono::milliseconds interval) {
    if (!core_)
      return;
    core_->interval_ms.store(interval.count(), std::memory_order_release);
    if (active())
      reset();
  }

  [[nodiscard]] std::chrono::milliseconds interval() const noexcept {
    return core_ ? std::chrono::milliseconds{core_->interval_ms.load(
                       std::memory_order_acquire)}
                 : std::chrono::milliseconds{0};
  }

private:
  using Strand = asio::strand<asio::io_context::executor_type>;
  using StrandTimer =
      asio::basic_waitable_timer<std::chrono::steady_clock,
                                 asio::wait_traits<std::chrono::steady_clock>,
                                 Strand>;

  struct Core {
    Core(asio::io_context &io, std::chrono::milliseconds interval)
        : strand{asio::make_strand(io)}, timer{strand},
          interval_ms{interval.count()} {}

    Strand strand;
    StrandTimer timer;
    std::atomic<std::chrono::milliseconds::rep> interval_ms;
    std::atomic<uint64_t> generation{0};
    std::atomic<bool> active{false};
    Callback callback{};
  };

  static void arm(const std::shared_ptr<Core> &core, uint64_t gen) {
    core->timer.expires_after(std::chrono::milliseconds{
        core->interval_ms.load(std::memory_order_acquire)});
    core->timer.async_wait([core, gen](const std::error_code &ec) {
      if (ec || core->generation.load(std::memory_order_acquire) != gen)
        return;

      if (const Callback cb = core->callback; cb)
        cb(ec);

      if (core->generation.load(std::memory_order_acquire) == gen)
        arm(core, gen);
    });
  }

  std::shared_ptr<Core> core_;
};

class OneShotTimer {
public:
  using Callback = std::function<void(const std::error_code &)>;

  explicit OneShotTimer(asio::io_context &io)
      : core_{std::make_shared<Core>(io)} {}

  OneShotTimer(const OneShotTimer &) = delete;
  OneShotTimer &operator=(const OneShotTimer &) = delete;
  OneShotTimer(OneShotTimer &&) noexcept = default;
  OneShotTimer &operator=(OneShotTimer &&other) noexcept {
    if (this != &other) {
      cancel();
      core_ = std::move(other.core_);
    }
    return *this;
  }
  ~OneShotTimer() { cancel(); }

  void start(std::chrono::milliseconds delay, Callback callback) {
    if (!core_)
      return;
    const uint64_t gen =
        core_->generation.fetch_add(1, std::memory_order_acq_rel) + 1;
    core_->armed.store(true, std::memory_order_release);
    asio::dispatch(core_->strand, [core = core_, delay,
                                   cb = std::move(callback), gen]() mutable {
      if (core->generation.load(std::memory_order_acquire) != gen)
        return;
      core->timer.expires_after(delay);
      core->timer.async_wait(
          [core, gen, cb = std::move(cb)](const std::error_code &ec) {
            if (core->generation.load(std::memory_order_acquire) != gen)
              return;
            core->armed.store(false, std::memory_order_release);
            if (!ec && cb)
              cb(ec);
          });
    });
  }

  void cancel() noexcept {
    if (!core_)
      return;
    core_->generation.fetch_add(1, std::memory_order_acq_rel);
    core_->armed.store(false, std::memory_order_release);
    asio::dispatch(core_->strand, [core = core_] {
      std::error_code ec;
      core->timer.cancel(ec);
    });
  }

  [[nodiscard]] bool active() const noexcept {
    return core_ && core_->armed.load(std::memory_order_acquire);
  }

private:
  using Strand = asio::strand<asio::io_context::executor_type>;
  using StrandTimer =
      asio::basic_waitable_timer<std::chrono::steady_clock,
                                 asio::wait_traits<std::chrono::steady_clock>,
                                 Strand>;

  struct Core {
    explicit Core(asio::io_context &io)
        : strand{asio::make_strand(io)}, timer{strand} {}

    Strand strand;
    StrandTimer timer;
    std::atomic<uint64_t> generation{0};
    std::atomic<bool> armed{false};
  };

  std::shared_ptr<Core> core_;
};

class RekeyTimeoutManager {
public:
  explicit RekeyTimeoutManager(asio::io_context &io) : io_{io} {}

  RekeyTimeoutManager(const RekeyTimeoutManager &) = delete;
  RekeyTimeoutManager &operator=(const RekeyTimeoutManager &) = delete;
  RekeyTimeoutManager(RekeyTimeoutManager &&) noexcept = delete;
  RekeyTimeoutManager &operator=(RekeyTimeoutManager &&) noexcept = delete;

  [[nodiscard]] std::unique_ptr<RekeyTimer>
  create_timer(std::chrono::milliseconds interval) {
    return std::make_unique<RekeyTimer>(io_, interval);
  }

  [[nodiscard]] std::unique_ptr<OneShotTimer> create_oneshot() {
    return std::make_unique<OneShotTimer>(io_);
  }

  void schedule_rekey(std::chrono::milliseconds delay,
                      std::function<void()> callback) {
    auto timer = std::make_shared<asio::steady_timer>(io_, delay);
    timer->async_wait(
        [timer, cb = std::move(callback)](const std::error_code &ec) {
          if (!ec && cb)
            cb();
        });
  }

private:
  asio::io_context &io_;
};

#endif
