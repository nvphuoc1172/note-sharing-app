#pragma once

namespace noteshare::common::protocol {

// All timestamps in JSON payloads are int64 UTC Unix epoch seconds.
inline constexpr const char* kApiPrefix = "/api/v1";

// Health check
inline constexpr const char* kHealthEndpoint = "/api/v1/health";

// Auth endpoints (AUTH-01 & AUTH-02)
inline constexpr const char* kAuthKdfParamsEndpoint = "/api/v1/auth/kdf-params";
inline constexpr const char* kAuthRegisterEndpoint = "/api/v1/auth/register";
inline constexpr const char* kAuthLoginEndpoint = "/api/v1/auth/login";
inline constexpr const char* kAuthLogoutEndpoint = "/api/v1/auth/logout";
inline constexpr const char* kAuthMeEndpoint = "/api/v1/auth/me";

// Users, Notes (APP-02), and Shares (SHARE-01/02) endpoint prefixes
inline constexpr const char* kUsersEndpointPrefix = "/api/v1/users";
inline constexpr const char* kNotesEndpointPrefix = "/api/v1/notes";
inline constexpr const char* kNotesBinaryUploadEndpoint = "/api/v1/notes/binary";
inline constexpr const char* kSharesEndpointPrefix = "/api/v1/shares";
inline constexpr const char* kSharesReceivedEndpoint = "/api/v1/shares/received";
inline constexpr const char* kSharesPurgeEndpoint = "/api/v1/shares/purge";

inline constexpr const char* kAuthHeaderName = "Authorization";
inline constexpr const char* kBearerPrefix = "Bearer ";
inline constexpr const char* kJsonContentType = "application/json";
inline constexpr const char* kOctetStreamContentType = "application/octet-stream";

}  // namespace noteshare::common::protocol
