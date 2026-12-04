#pragma once

namespace noteshare::common::protocol {

// All timestamps in JSON payloads are int64 UTC Unix epoch seconds.
inline constexpr const char* kApiPrefix = "/api/v1";

// Health check
inline constexpr const char* kHealthEndpoint = "/api/v1/health";

// Auth endpoints (Member 1 - Ha: AUTH-01 & AUTH-02)
inline constexpr const char* kAuthRegisterEndpoint = "/api/v1/auth/register";
inline constexpr const char* kAuthLoginEndpoint = "/api/v1/auth/login";
inline constexpr const char* kAuthLogoutEndpoint = "/api/v1/auth/logout";
inline constexpr const char* kAuthMeEndpoint = "/api/v1/auth/me";

// Reserved endpoint prefixes for team integration:
// - Member 3 (Phong - APP-02): /api/v1/notes
// - Member 4 (Phuoc - SHARE-01/02): /api/v1/shares and /share/<token>
inline constexpr const char* kNotesEndpointPrefix = "/api/v1/notes";
inline constexpr const char* kSharesEndpointPrefix = "/api/v1/shares";

inline constexpr const char* kAuthHeaderName = "Authorization";
inline constexpr const char* kBearerPrefix = "Bearer ";
inline constexpr const char* kJsonContentType = "application/json";

}  // namespace noteshare::common::protocol
