#pragma once

#include <functional>
#include <memory>
#include <mutex>
#include <string>

#include <sqlite3/sqlite3.h>

#include "noteshare/common/error.hpp"

namespace noteshare::storage {

/**
 * Thread-safe SQLite3 database handle with serialized transaction execution,
 * foreign-key enforcement, and schema bootstrap for the 4-module architecture.
 */
class Database {
public:
    Database() = default;
    ~Database();

    Database(const Database&) = delete;
    Database& operator=(const Database&) = delete;

    Database(Database&&) = delete;
    Database& operator=(Database&&) = delete;

    static common::Result<std::shared_ptr<Database>> open(const std::string& db_path);

    common::Result<void> exec_sql(const std::string& sql);

    template <typename Fn>
    auto with_connection(Fn&& fn) -> decltype(fn(static_cast<sqlite3*>(nullptr))) {
        std::lock_guard<std::mutex> lock(mutex_);
        return fn(db_);
    }

private:
    common::Result<void> initialize_pragmas_and_schema();

    sqlite3* db_ = nullptr;
    std::mutex mutex_;
};

}  // namespace noteshare::storage
