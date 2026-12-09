#include "shared_net_rekey_util.h"

#include <asio/executor_work_guard.hpp>
#include <asio/io_context.hpp>

#include <atomic>
#include <chrono>
#include <iostream>
#include <memory>
#include <string>
#include <thread>
#include <utility>

namespace {

using namespace std::chrono_literals;

int g_failures = 0;
int g_checks = 0;

void check(bool ok, const std::string &what) {
  ++g_checks;
  if (!ok)
    ++g_failures;
  std::cerr << (ok ? "PASS: " : "FAIL: ") << what << "\n";
}

void pump(asio::io_context &io, std::chrono::milliseconds span) {
  io.restart();
  io.run_for(span);
}

void test_oneshot_destroyed_while_pending() {
  asio::io_context io;
  std::atomic<int> fired{0};
  {
    auto t = std::make_unique<OneShotTimer>(io);
    t->start(20ms, [&](const std::error_code &) { ++fired; });
  }
  pump(io, 120ms);
  check(fired.load() == 0,
        "oneshot destroyed while pending never fires and touches no freed memory");
}

void test_oneshot_fires_once() {
  asio::io_context io;
  std::atomic<int> fired{0};
  OneShotTimer t(io);
  t.start(10ms, [&](const std::error_code &) { ++fired; });
  pump(io, 150ms);
  check(fired.load() == 1 && !t.active(), "oneshot fires exactly once and disarms");
}

void test_oneshot_cancel() {
  asio::io_context io;
  std::atomic<int> fired{0};
  OneShotTimer t(io);
  t.start(40ms, [&](const std::error_code &) { ++fired; });
  t.cancel();
  pump(io, 150ms);
  check(fired.load() == 0 && !t.active(), "cancelled oneshot does not fire");
}

void test_rekey_periodic_and_stop() {
  asio::io_context io;
  std::atomic<int> ticks{0};
  RekeyTimer t(io, 10ms);
  t.start([&](const std::error_code &) { ++ticks; });
  pump(io, 120ms);
  check(ticks.load() >= 3, "periodic timer ticks repeatedly");
  t.stop();
  pump(io, 40ms);
  const int frozen = ticks.load();
  pump(io, 80ms);
  check(ticks.load() == frozen && !t.active(), "stopped timer stays stopped");
}

void test_rekey_moved_while_pending() {
  asio::io_context io;
  std::atomic<int> ticks{0};
  auto source = std::make_unique<RekeyTimer>(io, 10ms);
  source->start([&](const std::error_code &) { ++ticks; });
  RekeyTimer moved(std::move(*source));
  source.reset();
  pump(io, 120ms);
  check(ticks.load() >= 3,
        "timer moved while a wait is pending keeps ticking on the new owner");
  moved.stop();
}

void test_rekey_destroyed_while_pending() {
  asio::io_context io;
  std::atomic<int> ticks{0};
  {
    RekeyTimer t(io, 10ms);
    t.start([&](const std::error_code &) { ++ticks; });
  }
  pump(io, 100ms);
  check(ticks.load() == 0, "timer destroyed while pending never calls back");
}

void test_manager_schedule() {
  asio::io_context io;
  std::atomic<int> fired{0};
  RekeyTimeoutManager mgr(io);
  mgr.schedule_rekey(10ms, [&] { ++fired; });
  mgr.schedule_rekey(20ms, [&] { ++fired; });
  pump(io, 150ms);
  check(fired.load() == 2, "scheduled one-shot rekeys fire exactly once each");
}

void test_cross_thread_use() {
  asio::io_context io;
  auto guard = asio::make_work_guard(io);
  std::thread runner([&] { io.run(); });

  std::atomic<int> ticks{0};
  RekeyTimer t(io, 2ms);
  for (int i = 0; i < 300; ++i) {
    t.start([&](const std::error_code &) { ++ticks; });
    (void)t.active();
    t.set_interval(std::chrono::milliseconds{1 + (i % 3)});
    t.reset();
    if (i % 7 == 0)
      t.stop();
  }
  t.stop();

  OneShotTimer o(io);
  for (int i = 0; i < 300; ++i) {
    o.start(1ms, [&](const std::error_code &) { ++ticks; });
    (void)o.active();
    if (i % 3 == 0)
      o.cancel();
  }
  o.cancel();

  std::this_thread::sleep_for(60ms);
  guard.reset();
  io.stop();
  runner.join();
  check(true, "timers driven from a foreign thread while io runs completed");
}

} // namespace

int main() {
  test_oneshot_destroyed_while_pending();
  test_oneshot_fires_once();
  test_oneshot_cancel();
  test_rekey_periodic_and_stop();
  test_rekey_moved_while_pending();
  test_rekey_destroyed_while_pending();
  test_manager_schedule();
  test_cross_thread_use();
  std::cerr << "checks=" << g_checks << " failures=" << g_failures << "\n";
  return g_failures == 0 ? 0 : 1;
}
