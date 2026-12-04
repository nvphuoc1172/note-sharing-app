# Hướng dẫn Kiểm thử & Kết quả Thực nghiệm (project_02_test)

Thư mục này chứa bộ kiểm thử tự động cho ứng dụng chia sẻ ghi chú bảo mật Lab02.

**Rà soát 04/12/2026:** xác nhận source có 14 unit test và 6 integration test. Ghi nhận PASS bên dưới là kết quả do tài liệu của commit `706d8de` báo cáo; phiên rà soát này chưa chạy lại vì môi trường hiện tại thiếu CMake/OpenSSL và toolchain MSYS2 UCRT64. Xem [STATUS.md](../docs/STATUS.md) để phân biệt phạm vi đã đọc source với kết quả chạy thực tế.

---

## 1. Cấu trúc tệp kiểm thử hiện tại

- `test_framework.hpp`: Bộ khung chạy test C++17 độc lập (`TEST_CASE`, `REQUIRE_TRUE`, `REQUIRE_FALSE`, `REQUIRE_EQ`, `REQUIRE_NE`), xuất kết quả từng ca kiểm thử và mã thoát chuẩn cho CTest.
- `auth_unit_tests.cpp`: 14 ca kiểm thử đơn vị cho mã hóa Base64URL/Hex, băm mật khẩu (`PBKDF2-HMAC-SHA256` + salt + server pepper), vòng đời JWT (`HS256`), thu hồi phiên và kiểm tra chủ sở hữu tài nguyên (`AccessControl`).
- `auth_integration_tests.cpp`: 6 ca kiểm thử tích hợp Client–Server thực tế qua giao thức HTTP loopback (`AppServer` + `ApiClient` + `SessionStore`), bao gồm kiểm tra lưu bền vững qua lần khởi động lại server.

---

## 2. Cách biên dịch và tái hiện kết quả

Từ thư mục gốc dự án (`d:\note-sharing-app`):

```powershell
$env:PATH = "C:\msys64\ucrt64\bin;" + $env:PATH
cmake -S project_02_source -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build -j4
ctest --test-dir build --output-on-failure -V
```

Môi trường đã chạy thực tế:
- Hệ điều hành: Windows x64 (MSYS2 UCRT64)
- Compiler: `g++.exe (Rev7, Built by MSYS2 project) 16.2.0`
- CMake `4.5.1`, Ninja `1.13.2`, OpenSSL `4.1.1`, SQLite `3.47.2`

---

## 3. Phân biệt Hành vi Đã Xác minh và Chưa Triển khai

### 3.1. Đã triển khai và xác minh (PASS: 20/20 test cases)

1. **`auth_unit_tests` (14/14 PASS)**:
   - `base64url_and_hex_roundtrip_preserves_bytes`: Mã hóa và giải mã Hex / Base64URL bảo toàn đúng chuỗi byte.
   - `password_hasher_generates_distinct_random_salts_and_verifies`: Cùng mật khẩu sinh salt ngẫu nhiên khác nhau và xác minh đúng.
   - `password_hasher_rejects_wrong_password_and_wrong_server_pepper`: Từ chối mật khẩu sai hoặc sai server pepper.
   - `password_is_never_stored_in_plaintext_in_database`: Cơ sở dữ liệu chỉ lưu bản băm 32 byte và salt 16 byte, không chứa mật khẩu rõ.
   - `register_valid_user_succeeds_and_persists_account`: Đăng ký tài khoản hợp lệ thành công.
   - `register_duplicate_username_case_insensitive_is_rejected`: Chặn đăng ký trùng tên đăng nhập không phân biệt hoa/thường (`ALREADY_EXISTS`).
   - `register_invalid_username_or_weak_password_is_rejected`: Từ chối username sai quy tắc hoặc mật khẩu ngắn/chứa ký tự điều khiển (`INVALID_INPUT`).
   - `login_valid_credentials_issues_verifiable_jwt`: Đăng nhập đúng cấp phát JWT HS256 hợp lệ.
   - `login_wrong_password_or_unknown_user_is_rejected_uniformly`: Sai mật khẩu hoặc tài khoản không tồn tại trả lỗi đồng nhất (`UNAUTHORIZED`).
   - `jwt_tampered_payload_or_signature_is_rejected`: Sửa chữ ký hoặc sửa payload nâng quyền trong JWT đều bị từ chối.
   - `jwt_none_algorithm_attack_is_rejected`: Chặn tấn công đổi header sang `"alg": "none"`.
   - `jwt_expired_at_or_after_boundary_is_rejected`: Chấp nhận token tại `exp - 1`, từ chối đúng tại `exp` và sau `exp` (`TOKEN_EXPIRED`).
   - `logout_revokes_token_immediately_before_expiry`: Thu hồi token ngay lập tức khi đăng xuất (`TOKEN_REVOKED`).
   - `access_control_rejects_missing_header_and_cross_user_ownership`: Chặn thiếu header Bearer (`401`) và chặn truy cập tài nguyên của người dùng khác (`403 FORBIDDEN`).

2. **`auth_integration_tests` (6/6 PASS)**:
   - `http_health_register_login_and_whoami_end_to_end`: Luồng HTTP đầy đủ từ `ping` -> `register` -> `login` -> `whoami`.
   - `http_duplicate_registration_and_invalid_credentials_are_rejected`: Kiểm tra mã lỗi HTTP `409`, `401`, `400` từ server thật.
   - `http_missing_tampered_expired_and_logged_out_tokens_are_rejected`: Kiểm tra vòng đời token qua HTTP.
   - `http_cross_account_resource_access_is_forbidden`: Kiểm tra User B bị trả `403 FORBIDDEN` khi truy cập tài nguyên của User A qua HTTP.
   - `session_store_isolates_multiple_cli_profiles_on_same_machine`: Đảm bảo các profile CLI độc lập trên cùng một máy.
   - `server_restart_preserves_registered_users_and_revoked_tokens`: Khởi động lại server trên cùng tệp SQLite giữ nguyên tài khoản và danh sách token đã thu hồi.

### 3.2. Các nhóm kiểm thử chưa triển khai (thuộc phần việc của các thành viên tiếp theo)

- **Mã hóa/giải mã AES & bảo vệ khóa ở client (`CRYPT-01`, `CRYPT-02` — Hà, phân công lại ngày 04/12)**: Chưa triển khai logic mã hóa file và lưu trữ khóa ghi chú.
- **Quản lý ghi chú upload/list/download/delete (`APP-02` — Phong)**: Đã có bảng `notes` trong SQLite và lớp `AccessControl`, chưa triển khai API và lệnh CLI ghi chú.
- **Trao đổi khóa Diffie–Hellman & URL chia sẻ có thời hạn (`SHARE-01`, `SHARE-02` — Phước)**: Đã có bảng `share_links` trong SQLite, chưa triển khai giao thức DH và kiểm thử hết hạn/thu hồi link chia sẻ.
