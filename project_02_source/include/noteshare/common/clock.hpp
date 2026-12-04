#pragma once

#include <atomic>
#include <cstdint>
#include <memory>

namespace noteshare::common {

/**
 * Abstract UTC clock returning Unix epoch timestamps in seconds (int64_t).
 * All protocol fields (issued_at, expires_at, created_at) use UTC Unix seconds.
 */
class IClock {
public:
    virtual ~IClock() = default;
    virtual std::int64_t now_unix_seconds() const noexcept = 0;
};

class SystemClock final : public IClock {
public:
    std::int64_t now_unix_seconds() const noexcept override;
};

/**
 * Deterministic controllable clock for testing JWT expiration and share link TTLs
 * without sleeping in tests.
 */
class ManualClock final : public IClock {
public:
    explicit ManualClock(std::int64_t initial_unix_seconds) noexcept;

    std::int64_t now_unix_seconds() const noexcept override;
    void set_unix_seconds(std::int64_t value) noexcept;
    void advance_seconds(std::int64_t delta_seconds) noexcept;

private:
    std::atomic<std::int64_t> current_seconds_;
};

std::shared_ptr<IClock> default_system_clock();

}  // namespace noteshare::common
