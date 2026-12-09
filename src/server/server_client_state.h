#ifndef SERVER_CLIENT_STATE_H
#define SERVER_CLIENT_STATE_H

#include "shared_net_socket_util.h"
#include "shared_net_tls_frame_io.h"

#include <asio/ssl.hpp>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <system_error>
#include <vector>

struct AsioSSLContextWrapper;

struct ClientState : std::enable_shared_from_this<ClientState> {
  using WriteDone = std::function<void(const std::error_code &)>;

  std::shared_ptr<ssl_socket> stream{};
  std::string session_id{};
  std::string username{};
  std::string fingerprint_hex{};

  explicit ClientState(std::shared_ptr<ssl_socket> s) : stream(std::move(s)) {}

  void send_frame(std::shared_ptr<const std::vector<unsigned char>> frame,
                  WriteDone done = {}) {
    {
      const std::lock_guard<std::mutex> lk(write_mtx_);
      pending_.push_back(PendingWrite{std::move(frame), std::move(done)});
      if (writing_)
        return;
      writing_ = true;
    }
    drain();
  }

private:
  struct PendingWrite {
    std::shared_ptr<const std::vector<unsigned char>> frame{};
    WriteDone done{};
  };

  void drain() {
    PendingWrite item;
    {
      const std::lock_guard<std::mutex> lk(write_mtx_);
      if (pending_.empty()) {
        writing_ = false;
        return;
      }
      item = std::move(pending_.front());
      pending_.pop_front();
    }
    async_write_frame(
        stream, item.frame,
        [self = shared_from_this(),
         done = std::move(item.done)](const std::error_code &ec,
                                      std::size_t) mutable {
          if (done)
            done(ec);
          if (ec) {
            const std::lock_guard<std::mutex> lk(self->write_mtx_);
            self->pending_.clear();
            self->writing_ = false;
            return;
          }
          self->drain();
        });
  }

  std::mutex write_mtx_{};
  std::deque<PendingWrite> pending_{};
  bool writing_ = false;
};

#endif
