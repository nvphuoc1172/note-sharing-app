# Kiến trúc phân module & Đặc tả giao thức chung (Lab02)

Tài liệu này quy định ranh giới module trong `project_02_source/`, lược đồ cơ sở dữ liệu SQLite3, định dạng REST API, đơn vị thời gian và cách 3 thành viên còn lại ghép code với module Xác thực (`AUTH-01`, `AUTH-02`) mà không xung đột file.

Cập nhật phân công ngày **04/12/2026**: ghi nhận tác giả commit là người thực hiện theo xác nhận của người dùng. Commit `706d8de` của `chauvsnhat` được ghi cho Nhật, bao gồm AUTH, khung ứng dụng và bộ test ban đầu. Phân công tiếp theo: Nhật giữ AUTH/nền tảng; Hà làm CRYPT; Phong làm NOTES/CLI; Phước làm SHARING. Xem [hiện trạng](STATUS.md) và [kế hoạch mới](KE_HOACH_LAB02.md).

---

## 1. Phân rã thư mục cho nhóm 4 người

```text
project_02_source/
├── CMakeLists.txt
├── third_party/
│   ├── httplib/httplib.h          # HTTP client/server (cpp-httplib 0.18.3)
│   ├── nlohmann/json.hpp          # JSON parser/serializer (nlohmann/json 3.11.3)
│   └── sqlite3/                   # SQLite3 amalgamation (3.47.2)
├── include/noteshare/
│   ├── common/                    # Dùng chung: ErrorCode, Result<T>, IClock (UTC), Base64URL/Hex, hằng số endpoint
│   ├── storage/                   # Kết nối SQLite3 đa luồng (WAL + Foreign Keys + Mutex)
│   ├── auth/                      # [Nhật - AUTH-01/02] PasswordHasher, JwtManager, UserRepository, AuthService
│   ├── access_control/            # [Nhật - AUTH-02] AccessControl xác thực Bearer JWT & kiểm tra chủ sở hữu
│   ├── crypto/                    # [Hà - CRYPT-01/02] AES-256-GCM phía client & quản lý khóa từng ghi chú
│   ├── notes/                     # [Phong - APP-02] Lưu trữ bản mã/metadata ghi chú & CRUD
│   ├── sharing/                   # [Phước - SHARE-01/02] Diffie-Hellman khóa phiên & URL chia sẻ có thời hạn
│   ├── server/                    # HTTP Server (AppServer, auth_routes; chỗ cắm cho note_routes & share_routes)
│   └── client/                    # CLI Client (SessionStore đa profile, ApiClient, client_main)
└── src/                           # File .cpp tương ứng từng thư mục con ở trên
```

### Quy tắc tránh xung đột Git khi làm việc song song

- **Nhật (`auth/`, `access_control/`, `server/auth_routes.*`)**: Đã có source và test cho `AUTH-01`, `AUTH-02` trong commit `706d8de`; phụ trách sửa lỗi, bàn giao nền tảng và chạy lại test khi tích hợp. Kết quả 20/20 PASS hiện là ghi nhận trong tài liệu, chưa được chạy xác nhận lại trong đợt rà soát 04/12.
- **Hà (`crypto/`)**: Thêm file cài đặt vào `src/crypto/*.cpp` và khai báo trong biến `NOTESHARE_CRYPTO_SOURCES` tại `project_02_source/CMakeLists.txt`. Mọi thao tác mã hóa/giải mã AES và lưu khóa ghi chú chỉ chạy ở phía `client/`, tuyệt đối không gửi khóa giải mã ghi chú dạng rõ lên `server/`.
- **Phong (`notes/`, mở rộng `server/` & `client/`)**: Thêm file vào `src/notes/*.cpp` (biến `NOTESHARE_NOTES_SOURCES`), tạo `server/note_routes.*` rồi gọi đăng ký route tại `AppServer::configure_routes()`.
- **Phước (`sharing/`, mở rộng `server/` & `client/`)**: Thêm file vào `src/sharing/*.cpp` (biến `NOTESHARE_SHARING_SOURCES`), tạo `server/share_routes.*` rồi gọi đăng ký route tại `AppServer::configure_routes()`.

---

## 2. Quy ước đơn vị thời gian và mã hóa chuỗi

- **Đơn vị thời gian bắt buộc**: Mọi trường thời gian trong cơ sở dữ liệu, JWT và JSON API (`created_at`, `updated_at`, `issued_at`, `expires_at`, `revoked_at`, `iat`, `exp`) đều sử dụng **UTC Unix epoch tính bằng giây (`int64_t`)**, lấy thông qua `noteshare::common::IClock::now_unix_seconds()`.
- **Quy tắc hết hạn**: Tại thời điểm `now >= expires_at`, token phiên hoặc liên kết chia sẻ được xem là **đã hết hạn** và bị từ chối ngay tại server.
- **Định dạng nhị phân khi truyền qua JSON/URL**:
  - Dùng `noteshare::common::base64url_encode` / `base64url_decode` (RFC 4648 mục 5, không dùng dấu `=`) cho JWT và tham số an toàn trên URL chia sẻ.
  - Có sẵn `hex_encode` / `hex_decode` cho định danh ngẫu nhiên (`jti`, `note_id`, `share_id`).

---

## 3. Thiết kế bảo mật của module Xác thực (`AUTH-01` & `AUTH-02`)

1. **Bảo vệ mật khẩu trên Server (`PasswordHasher`)**:
   - **Salt ngẫu nhiên riêng từng tài khoản**: 16 byte (128 bit) sinh từ CSPRNG `RAND_bytes` của OpenSSL.
   - **Pepper phía Server**: Bí mật đọc từ biến môi trường `NOTESHARE_PASSWORD_PEPPER`, kết hợp với mật khẩu qua `HMAC-SHA256(pepper, password)` trước khi đưa vào hàm dẫn xuất khóa, sau đó xóa sạch bộ đệm tạm bằng `OPENSSL_cleanse`.
   - **Hàm dẫn xuất khóa**: `PBKDF2-HMAC-SHA256` (`PKCS5_PBKDF2_HMAC`) với mặc định `210,000` vòng lặp, đầu ra 32 byte (256 bit).
   - **Chống rò rỉ thời gian (Timing side-channel)**: So sánh bản băm bằng `CRYPTO_memcmp`; khi đăng nhập vào tài khoản không tồn tại, server vẫn chạy một lượt `PBKDF2` giả lập (`perform_dummy_verify`) và trả cùng thông báo lỗi chung.
   - **Giới hạn đăng nhập sai (Login Rate Limiting)**: `AuthService` theo dõi số lần đăng nhập sai theo `canonical_username` trong bộ nhớ (bảo vệ bằng `std::mutex`): đạt **5 lần sai liên tiếp** trong cửa sổ **300 giây** sẽ tạm khóa **60 giây** (`403 FORBIDDEN`), tự đặt lại khi hết khóa hoặc đăng nhập thành công.
2. **Quản lý phiên bằng JWT (`JwtManager`)**:
   - Thuật toán ký: `HS256` (`HMAC-SHA256`), yêu cầu khóa ký `NOTESHARE_JWT_SECRET` tối thiểu 32 byte.
   - Kiểm tra chữ ký bằng `CRYPTO_memcmp` **trước khi** giải mã JSON payload; chỉ chấp nhận `alg == "HS256"` và `typ == "JWT"` (chặn tấn công hạ cấp `alg: "none"`).
   - Các claim bắt buộc: `sub` (chuỗi `user_id`), `uid` (`int64_t`), `usr` (`username`), `iat`, `exp`, `jti` (128-bit hex ngẫu nhiên).
   - Thu hồi phiên (`logout`): Lưu `jti` vào bảng `revoked_tokens` trên SQLite3 và tự động dọn các bản ghi đã quá `expires_at`.
3. **Kiểm soát quyền truy cập & chủ sở hữu (`AccessControl`)**:
   - Các route cần đăng nhập ở module `notes` và `sharing` chỉ cần gọi:
     - `access_control->require_authenticated(auth_header)` để lấy `AuthenticatedPrincipal` (`user_id`, `username`).
     - Hoặc `access_control->authenticate_and_require_owner(auth_header, note.owner_user_id, "note")` để vừa xác thực token vừa chặn truy cập trái phép tài nguyên của người khác (`403 FORBIDDEN`).

---

## 4. Hợp đồng JSON Envelope và REST API Xác thực

### Cấu trúc phản hồi chuẩn

- **Thành công (`2xx`)**:
  ```json
  {
    "ok": true,
    "data": { }
  }
  ```
- **Thất bại (`4xx` / `5xx`)**:
  ```json
  {
    "ok": false,
    "error": {
      "code": "UNAUTHORIZED",
      "message": "Invalid username or password"
    }
  }
  ```

### Bảng ánh xạ mã lỗi (`noteshare::common::ErrorCode`)

| Mã lỗi chuỗi | HTTP Status | Ý nghĩa |
| --- | --- | --- |
| `INVALID_INPUT` | `400` | Dữ liệu đầu vào thiếu hoặc sai định dạng |
| `UNAUTHORIZED` | `401` | Sai thông tin đăng nhập, thiếu hoặc sai chữ ký token |
| `TOKEN_EXPIRED` | `401` | Token phiên đã hết hạn (`now >= exp`) |
| `TOKEN_REVOKED` | `401` | Token đã bị thu hồi qua `logout` |
| `FORBIDDEN` | `403` | Đã đăng nhập nhưng không phải chủ sở hữu tài nguyên |
| `NOT_FOUND` | `404` | Không tìm thấy tài nguyên hoặc endpoint |
| `ALREADY_EXISTS` | `409` | Trùng tên đăng nhập (không phân biệt hoa thường) |
| `LINK_EXPIRED` | `410` | Liên kết chia sẻ tạm thời đã hết hạn hoặc bị thu hồi (`SHARE-02`) |
| `CRYPTO_ERROR` | `422` | Lỗi mật mã hoặc xác thực toàn vẹn dữ liệu |
| `STORAGE_ERROR` | `500` | Lỗi đọc/ghi SQLite hoặc tệp cục bộ |

### Danh sách Endpoint đã triển khai

| Phương thức & Đường dẫn | Yêu cầu Header | Request Body | Response `data` (`2xx`) |
| --- | --- | --- | --- |
| `GET /api/v1/health` | Không | Không | `{"status": "healthy"}` (`200`) |
| `POST /api/v1/auth/kdf-params` | Không | `{"username": "..."}` | `{"kdf_salt": "<b64url>", "kdf_iterations": 210000}` (`200`; trả pseudo-salt cho username không tồn tại) |
| `POST /api/v1/auth/register` | Không | `{"username", "password", ["kdf_salt", "kdf_iterations", "dh_public_key", "encrypted_dh_private_key"]}` | `{"user_id": 1, "username": "...", "created_at": ...}` (`201`) |
| `POST /api/v1/auth/login` | Không | `{"username": "...", "password": "..."}` | `{"user": {...}, "access_token": "<jwt>", "issued_at": ..., "expires_at": ..., "key_bundle": {...}}` (`200`) |
| `POST /api/v1/auth/logout` | `Authorization: Bearer <jwt>` | `{}` | `{"revoked": true}` (`200`) |
| `GET /api/v1/auth/me` | `Authorization: Bearer <jwt>` | Không | `{"user_id": 1, "username": "...", "issued_at": ..., "expires_at": ...}` (`200`) |
| `GET /api/v1/users/{id}/account` | `Authorization: Bearer <jwt>` | Không | `{"user_id": 1, "username": "...", "expires_at": ...}` (`200` nếu đúng chủ sở hữu, `403` nếu khác user) |
| `GET /api/v1/users/{username}/public-key` | `Authorization: Bearer <jwt>` | Không | `{"user_id": 2, "username": "bob", "dh_public_key": "<b64url>"}` (`200`) |
| `POST /api/v1/notes` | `Authorization: Bearer <jwt>` | `{"note_id", "original_filename", "file_size", "owner_wrapped_key", "encrypted_blob", ["expires_at"]}` | `{"note_id", "owner_user_id", "original_filename", "file_size", "created_at", "updated_at", ["expires_at"]}` (`201`) |
| `POST /api/v1/notes/binary` | `Authorization: Bearer <jwt>` + `X-Note-*` headers (`Content-Type: application/octet-stream`) | Raw `NSEC` v1 binary blob (`33 + file_size` bytes, không qua Base64) | `{"note_id", "owner_user_id", "original_filename", "file_size", "created_at", "updated_at", ["expires_at"]}` (`201`) |
| `GET /api/v1/notes` | `Authorization: Bearer <jwt>` | Không | `{"notes": [...]}` (`200`; tự động dọn ghi chú quá hạn `expires_at`) |
| `GET /api/v1/notes/{note_id}` | `Authorization: Bearer <jwt>` | Không | Metadata ghi chú + `owner_wrapped_key` + `encrypted_blob` Base64URL (`200`, chỉ chủ sở hữu) |
| `GET /api/v1/notes/{note_id}/key` | `Authorization: Bearer <jwt>` | Không | Metadata ghi chú + `owner_wrapped_key` không kèm blob (`200`, chỉ chủ sở hữu; giảm `-99.98%` băng thông khi tạo link share) |
| `GET /api/v1/notes/{note_id}/binary` | `Authorization: Bearer <jwt>` | Không | Raw `NSEC` v1 binary stream + metadata trong `X-Note-*` headers (`200`, chỉ chủ sở hữu) |
| `DELETE /api/v1/notes/{note_id}` | `Authorization: Bearer <jwt>` | Không | `{"note_id": "...", "deleted": true}` (`200`, chỉ chủ sở hữu; xóa `.bin` và cascade `share_links`) |
| `POST /api/v1/shares` | `Authorization: Bearer <jwt>` | `{"note_id", "recipient_username", "eph_public_key", "share_salt", "wrapped_note_key", "expires_at", ["max_uses"]}` | `{"share_id", "share_path", "note_id", "recipient_username", "expires_at", "max_uses", "access_count", "status": "active", ...}` (`201`) |
| `GET /api/v1/shares` | `Authorization: Bearer <jwt>` | Không | `{"shares": [...]}` (`200`; danh sách link đã gửi gồm `max_uses`, `access_count` và `status`: `active`/`expired`/`exhausted`/`revoked`) |
| `GET /api/v1/shares/received` | `Authorization: Bearer <jwt>` | Không | `{"shares": [...]}` (`200`; hộp thư link được chia sẻ tới người dùng hiện tại, kèm `owner_username`) |
| `GET /api/v1/shares/{share_id}/logs` | `Authorization: Bearer <jwt>` | Không | `{"share_id": "...", "logs": [...]}` (`200`, chỉ chủ sở hữu; lịch sử `granted`/`denied_*` mới nhất trước; `403` nếu khác chủ sở hữu) |
| `GET /api/v1/shares/{share_id}` | `Authorization: Bearer <jwt>` | Không | Metadata chia sẻ + `eph_public_key`, `share_salt`, `wrapped_note_key`, `encrypted_blob`, `max_uses`, `access_count` (`200`, chỉ đúng người nhận; `403` sai người nhận; `410` hết hạn/thu hồi/hết lượt) |
| `GET /api/v1/shares/{share_id}/binary` | `Authorization: Bearer <jwt>` | Không | Raw `NSEC` v1 binary stream + gói khóa DH trong `X-Share-*` headers (`200`, kiểm tra lượt truy cập nguyên tử trước khi đọc đĩa) |
| `DELETE /api/v1/shares/{share_id}` | `Authorization: Bearer <jwt>` | Không | `{"share_id": "...", "revoked": true, "revoked_at": ...}` (`200`, chỉ chủ sở hữu) |
| `POST /api/v1/shares/purge` | `Authorization: Bearer <jwt>` | `{}` | `{"purged_count": N}` (`200`, xóa các link đã hết hạn/thu hồi/hết lượt của chính chủ sở hữu) |
