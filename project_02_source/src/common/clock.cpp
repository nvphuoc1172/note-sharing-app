#include "noteshare/common/clock.hpp"

#include <chrono>

namespace noteshare::common {

std::int64_t SystemClock::now_unix_seconds() const noexcept {
    const auto now = std::chrono::system_clock::now();
    return std::chrono::duration_cast<std::chrono::seconds>(now.time_since_epoch()).count();
}

ManualClock::ManualClock(std::int64_t initial_unix_seconds) noexcept
    : current_seconds_(initial_unix_seconds) {}

std::int64_t ManualClock::now_unix_seconds() const noexcept {
    return current_seconds_.load(std::memory_order_relaxed);
}

void ManualClock::set_unix_seconds(std::int64_t value) noexcept {
    current_seconds_.store(value, std::memory_order_relaxed);
}

void ManualClock::advance_seconds(std::int64_t delta_seconds) noexcept {
    current_seconds_.fetch_add(delta_seconds, std::memory_order_relaxed);
}

std::shared_ptr<IClock> default_system_clock() {
    static const auto instance = std::make_shared<SystemClock>();
    return instance;
}

}  // namespace noteshare::common
