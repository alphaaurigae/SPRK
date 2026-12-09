#ifndef CLIENT_RUNTIME_H
#define CLIENT_RUNTIME_H

#include "shared_net_tls_frame_io.h"

#include <asio/post.hpp>
#include <asio/ssl.hpp>
#include <atomic>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <system_error>
#include <vector>

using ssl_socket = asio::ssl::stream<asio::ip::tcp::socket>;

namespace runtime_globals {

inline std::mutex &ssl_io_mtx() noexcept {
  static std::mutex obj;
  return obj;
}

inline std::shared_ptr<ssl_socket> &ssl_stream() noexcept {
  static std::shared_ptr<ssl_socket> obj;
  return obj;
}

inline std::shared_ptr<asio::ssl::context> &ssl_ctx() noexcept {
  static std::shared_ptr<asio::ssl::context> obj;
  return obj;
}

inline std::atomic_bool &is_connected() noexcept {
  static std::atomic_bool obj{false};
  return obj;
}

inline std::atomic_bool &should_reconnect() noexcept {
  static std::atomic_bool obj{true};
  return obj;
}

using FrameCallback = std::function<void(const std::error_code &)>;

struct OutboundFrame {
  std::shared_ptr<const std::vector<unsigned char>> frame{};
  FrameCallback on_complete{};
};

struct WriteQueueState {
  std::deque<OutboundFrame> pending{};
  bool active = false;
  uint64_t generation = 0;
};

inline WriteQueueState &write_queue() noexcept {
  static WriteQueueState obj;
  return obj;
}

inline void reset_write_queue_locked() noexcept {
  auto &q = write_queue();
  q.pending.clear();
  q.active = false;
  ++q.generation;
}

inline void drain_write_queue(uint64_t generation) {
  std::shared_ptr<ssl_socket> stream;
  OutboundFrame item;
  {
    const std::lock_guard<std::mutex> lk(ssl_io_mtx());
    auto &q = write_queue();
    if (q.generation != generation)
      return;
    if (q.pending.empty() || !ssl_stream()) {
      q.pending.clear();
      q.active = false;
      return;
    }
    stream = ssl_stream();
    item = std::move(q.pending.front());
    q.pending.pop_front();
  }

  async_write_frame(
      stream, item.frame,
      [generation, cb = std::move(item.on_complete)](const std::error_code &ec,
                                                     std::size_t) mutable {
        if (cb)
          cb(ec);
        bool more = false;
        {
          const std::lock_guard<std::mutex> lk(ssl_io_mtx());
          auto &q = write_queue();
          if (q.generation != generation)
            return;
          if (ec) {
            q.pending.clear();
            q.active = false;
            return;
          }
          more = !q.pending.empty();
          q.active = more;
        }
        if (more)
          drain_write_queue(generation);
      });
}

inline bool enqueue_frame_locked(
    std::shared_ptr<const std::vector<unsigned char>> frame,
    FrameCallback on_complete = {}) {
  const auto stream = ssl_stream();
  if (!stream)
    return false;
  auto &q = write_queue();
  q.pending.push_back(OutboundFrame{std::move(frame), std::move(on_complete)});
  if (q.active)
    return true;
  q.active = true;
  const uint64_t generation = q.generation;
  asio::post(stream->get_executor(),
             [generation] { drain_write_queue(generation); });
  return true;
}

} // namespace runtime_globals

#endif
