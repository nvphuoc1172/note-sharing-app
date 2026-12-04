#pragma once

#include <optional>
#include <string>
#include <utility>

namespace noteshare::common {

enum class ErrorCode {
    Ok = 0,
    InvalidInput,
    AlreadyExists,
    Unauthorized,
    TokenExpired,
    TokenRevoked,
    Forbidden,
    NotFound,
    LinkExpired,
    CryptoError,
    StorageError,
    NetworkError,
    InternalError
};

inline const char* error_code_to_string(ErrorCode code) noexcept {
    switch (code) {
        case ErrorCode::Ok:
            return "OK";
        case ErrorCode::InvalidInput:
            return "INVALID_INPUT";
        case ErrorCode::AlreadyExists:
            return "ALREADY_EXISTS";
        case ErrorCode::Unauthorized:
            return "UNAUTHORIZED";
        case ErrorCode::TokenExpired:
            return "TOKEN_EXPIRED";
        case ErrorCode::TokenRevoked:
            return "TOKEN_REVOKED";
        case ErrorCode::Forbidden:
            return "FORBIDDEN";
        case ErrorCode::NotFound:
            return "NOT_FOUND";
        case ErrorCode::LinkExpired:
            return "LINK_EXPIRED";
        case ErrorCode::CryptoError:
            return "CRYPTO_ERROR";
        case ErrorCode::StorageError:
            return "STORAGE_ERROR";
        case ErrorCode::NetworkError:
            return "NETWORK_ERROR";
        case ErrorCode::InternalError:
            return "INTERNAL_ERROR";
    }
    return "INTERNAL_ERROR";
}

inline ErrorCode error_code_from_string(const std::string& str) noexcept {
    if (str == "OK") return ErrorCode::Ok;
    if (str == "INVALID_INPUT") return ErrorCode::InvalidInput;
    if (str == "ALREADY_EXISTS") return ErrorCode::AlreadyExists;
    if (str == "UNAUTHORIZED") return ErrorCode::Unauthorized;
    if (str == "TOKEN_EXPIRED") return ErrorCode::TokenExpired;
    if (str == "TOKEN_REVOKED") return ErrorCode::TokenRevoked;
    if (str == "FORBIDDEN") return ErrorCode::Forbidden;
    if (str == "NOT_FOUND") return ErrorCode::NotFound;
    if (str == "LINK_EXPIRED") return ErrorCode::LinkExpired;
    if (str == "CRYPTO_ERROR") return ErrorCode::CryptoError;
    if (str == "STORAGE_ERROR") return ErrorCode::StorageError;
    if (str == "NETWORK_ERROR") return ErrorCode::NetworkError;
    return ErrorCode::InternalError;
}

inline int error_code_to_http_status(ErrorCode code) noexcept {
    switch (code) {
        case ErrorCode::Ok:
            return 200;
        case ErrorCode::InvalidInput:
            return 400;
        case ErrorCode::Unauthorized:
        case ErrorCode::TokenExpired:
        case ErrorCode::TokenRevoked:
            return 401;
        case ErrorCode::Forbidden:
            return 403;
        case ErrorCode::NotFound:
            return 404;
        case ErrorCode::AlreadyExists:
            return 409;
        case ErrorCode::LinkExpired:
            return 410;
        case ErrorCode::CryptoError:
            return 422;
        case ErrorCode::StorageError:
        case ErrorCode::NetworkError:
        case ErrorCode::InternalError:
            return 500;
    }
    return 500;
}

struct Error {
    ErrorCode code = ErrorCode::Ok;
    std::string message;
};

template <typename T>
class Result {
public:
    static Result<T> ok(T value) {
        Result<T> r;
        r.value_ = std::move(value);
        return r;
    }

    static Result<T> fail(ErrorCode code, std::string message) {
        Result<T> r;
        r.error_ = Error{code, std::move(message)};
        return r;
    }

    bool is_ok() const noexcept { return value_.has_value(); }
    explicit operator bool() const noexcept { return is_ok(); }

    const T& value() const { return value_.value(); }
    T& value() { return value_.value(); }

    const Error& error() const { return error_; }

private:
    std::optional<T> value_;
    Error error_{ErrorCode::Ok, ""};
};

template <>
class Result<void> {
public:
    static Result<void> ok() {
        return Result<void>{};
    }

    static Result<void> fail(ErrorCode code, std::string message) {
        Result<void> r;
        r.error_ = Error{code, std::move(message)};
        return r;
    }

    bool is_ok() const noexcept { return error_.code == ErrorCode::Ok; }
    explicit operator bool() const noexcept { return is_ok(); }

    const Error& error() const { return error_; }

private:
    Error error_{ErrorCode::Ok, ""};
};

}  // namespace noteshare::common
