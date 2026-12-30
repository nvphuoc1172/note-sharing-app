# Hướng dẫn Kiểm thử & Kết quả Thực nghiệm (project_02_test)

Thư mục này chứa toàn bộ bộ kiểm thử tự động (unit & integration) cho ứng dụng chia sẻ ghi chú bảo mật Lab02, tích hợp trực tiếp với CTest.

---

## 1. Cấu trúc tệp kiểm thử

- `test_framework.hpp`: Bộ khung chạy test C++17 độc lập (`TEST_CASE`, `REQUIRE_TRUE`, `REQUIRE_FALSE`, `REQUIRE_EQ`, `REQUIRE_NE`), xuất kết quả từng ca kiểm thử và mã thoát chuẩn cho CTest.
- `auth_unit_tests.cpp` (**16 ca**): Kiểm thử Base64URL/Hex, kiểm tra chuỗi UTF-8 hợp lệ, băm mật khẩu (`PBKDF2-HMAC-SHA256` + salt + server pepper), vòng đời JWT (`HS256`), chống tấn công `alg: none`, thu hồi phiên, kiểm tra chủ sở hữu (`AccessControl`), và giới hạn đăng nhập sai (khóa tạm 60s sau 5 lần sai/300s).
- `auth_integration_tests.cpp` (**6 ca**): Kiểm thử tích hợp Client–Server AUTH qua HTTP loopback, cô lập profile session và bền vững tài khoản/token thu hồi qua restart.
- `crypto_unit_tests.cpp` (**14 ca**): Kiểm thử `AES-256-GCM` (văn bản, nhị phân, file 0 byte), định dạng nhị phân `NSEC` v1, phát hiện sửa đổi ciphertext/tag/nonce/AAD, từ chối sai khóa, tách khóa client `PBKDF2 + HKDF` (`master_key` vs `auth_password`), chặn số vòng KDF vượt biên `[10000, 2000000]` chống DoS phía client, bọc/mở `note_key` và `dh_private_key`, trao đổi khóa `X25519` ephemeral DH + Mutual `X25519` DH xác thực người gửi, từ chối khóa yếu toàn 0, từ chối sai người nhận/metadata, và tính/xác minh SHA-256 fingerprint khóa công khai `X25519`.
- `e2e_integration_tests.cpp` (**20 ca**): Kiểm thử tích hợp đầu-cuối HTTP loopback cho luồng ghi chú cá nhân (kèm kiểm tra zero-knowledge trên đĩa `blobs/*.bin`), sai mật khẩu không ghi file lỗi, chặn truy cập chéo ghi chú (`403`), chia sẻ hai client bất đồng bộ qua X25519 DH (Alice đăng xuất trước khi Bob mở URL), xác minh fingerprint chống server tráo khóa (`CRYPTO_ERROR`), giới hạn số lượt truy cập `--max-uses` (1 lần & nhiều lần, bền vững qua restart và tranh chấp đồng thời 12 luồng), dọn link hết hạn/thu hồi/hết lượt theo chủ sở hữu (`POST /api/v1/shares/purge`), nhật ký truy cập link `share_access_logs` chỉ chủ sở hữu xem được (`GET /api/v1/shares/<share_id>/logs`), tự hủy vật lý ghi chú hết hạn `--ttl` (xóa cả dòng SQLite và file `.bin`), hộp thư liên kết nhận được (`GET /api/v1/shares/received`), tương thích hai chiều giữa truyền tải nhị phân `application/octet-stream` và JSON+Base64URL kèm kiểm tra kích thước chặt chẽ + endpoint `/notes/<id>/key`, chặn sai người nhận (`403`), ranh giới hết hạn `now >= expires_at` (`410`), thu hồi link (`410`), xóa ghi chú cascade link + xóa file `.bin`, từ chối upload trùng `note_id` mà không đụng tới bản mã gốc, không gửi token tới server lạ ghi trong URL chia sẻ, từ chối tên file không phải UTF-8, từ chối bí mật mẫu công khai khi chưa cho phép hoặc khi nghe ngoài loopback, và giữ bền vững toàn bộ trạng thái qua khởi động lại server.
- `cli_integration_tests.cpp` (**2 ca**): Chạy chương trình `note_cli` thật qua dòng lệnh: upload, list, download file có tên tiếng Việt; file không tồn tại báo lỗi bình thường; mật khẩu có dấu đọc giống nhau từ `--password` và biến `NOTESHARE_PASSWORD`.
- `perf_benchmark.cpp` (**1 suite đo thực nghiệm**): Đo thông lượng mã hóa/giải mã `AES-256-GCM` trên tệp 1 MiB, độ trễ trao đổi khóa `X25519 + HKDF-SHA256 + AES-GCM`, mức giảm dung lượng truyền và độ trễ của `application/octet-stream` so với JSON+Base64URL, và mức tiết kiệm băng thông của `GET /api/v1/notes/<id>/key` khi chia sẻ ghi chú.
- `demo/demo_runner.ps1` & `demo/demo_ui_vi.json`: Kịch bản trình diễn tương tác bằng tiếng Việt trên Windows PowerShell, tự động chạy và thuyết minh trực quan 7 bước chức năng theo yêu cầu đề bài (khởi động server an toàn với khóa CSPRNG 256-bit, đăng ký/đăng nhập ẩn mật khẩu & JWT, mã hóa `AES-256-GCM` + soi bản mã `NSEC` v1 trên đĩa chứng minh zero-knowledge, chia sẻ đầu-cuối `X25519` + chặn MITM bằng SHA-256 fingerprint khi người gửi offline, kiểm soát quyền/số lượt & `share-logs`, hết hạn URL theo đồng hồ thực + ghi chú tự hủy `--ttl` + `unshare`/`purge-shares`/`delete`, chạy toàn bộ `6/6` CTest suites) cùng 3 kịch bản bổ sung tại chỗ (Login Rate Limiting, mã hóa/giải mã tệp PDF báo cáo 1,39 MB kiểm tra SHA-256, soi tệp session JSON không lưu `master_key`).

---

## 2. Cách biên dịch và tái hiện kết quả

Từ thư mục gốc dự án (`d:\note-sharing-app`):

```powershell
$env:PATH = "C:\msys64\ucrt64\bin;" + $env:PATH
cmake -S project_02_source -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build -j4
ctest --test-dir build --output-on-failure -V
```

Môi trường đã chạy xác minh thực tế:
- Hệ điều hành: Windows x64 (MSYS2 UCRT64)
- Compiler: `g++.exe (Rev7, Built by MSYS2 project) 16.2.0` (`-std=c++17 -Wall -Wextra -Wpedantic`, 0 warnings)
- CMake `4.5.2`, Ninja `1.13.2`, OpenSSL `4.1.1`, SQLite `3.47.2`

### Chạy kịch bản Demo tương tác (Windows PowerShell)

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\project_02_test\demo\demo_runner.ps1
```

Chọn `[A]` để chạy tuần tự trọn bộ Bước 1 → Bước 7, `[1]`–`[7]` để chạy từng bước riêng lẻ, `[8]` để thử thêm các kịch bản nâng cao tại chỗ, `[9]` để xóa sạch thư mục tạm `demo_data/` và `[0]` để đóng server thoát chương trình.

---

## 3. Kết quả sau bản sửa bảo mật ngày 27/12/2026 (**58/58 ca + `perf_benchmark` PASS — 6/6 CTest suites**)

Chạy trên Windows x64 MSYS2 UCRT64 (`g++ 16.2.0`, CMake `4.5.2`, Ninja `1.13.2`, OpenSSL `4.1.1`, build Release 0 cảnh báo). Bảy ca mới:

- `utf8_validation_accepts_vietnamese_and_rejects_malformed_sequences`
- `e2e_upload_with_existing_note_id_is_rejected_and_preserves_original_blob`
- `e2e_open_share_url_on_foreign_server_never_sends_session_token`
- `e2e_non_utf8_filename_is_rejected_and_never_breaks_listings`
- `server_refuses_public_dev_secrets_without_opt_in_or_off_loopback`
- `cli_uploads_lists_and_downloads_vietnamese_file_names`
- `cli_reads_the_same_non_ascii_password_from_argument_and_environment`

---

## 4. Kết quả trước bản sửa, trên Windows (**51/51 ca + `perf_benchmark` PASS — 5/5 CTest suites**)

Lần xác minh gần nhất ngày **26/12/2026** trên Windows x64 MSYS2 UCRT64 (`g++ 16.2.0`, CMake `4.5.1`, Ninja `1.13.2`, OpenSSL `4.1.1`, build Release 0 cảnh báo): **5/5 suite, 51/51 ca kiểm thử + `perf_benchmark` PASS (5.70s)**.

1. **`auth_unit_tests` (15/15 PASS — 0.26s):**
   - `base64url_and_hex_roundtrip_preserves_bytes`
   - `password_hasher_generates_distinct_random_salts_and_verifies`
   - `password_hasher_rejects_wrong_password_and_wrong_server_pepper`
   - `password_is_never_stored_in_plaintext_in_database`
   - `register_valid_user_succeeds_and_persists_account`
   - `register_duplicate_username_case_insensitive_is_rejected`
   - `register_invalid_username_or_weak_password_is_rejected`
   - `login_valid_credentials_issues_verifiable_jwt`
   - `login_wrong_password_or_unknown_user_is_rejected_uniformly`
   - `jwt_tampered_payload_or_signature_is_rejected`
   - `jwt_none_algorithm_attack_is_rejected`
   - `jwt_expired_at_or_after_boundary_is_rejected`
   - `logout_revokes_token_immediately_before_expiry`
   - `access_control_rejects_missing_header_and_cross_user_ownership`
   - `login_rate_limiting_locks_after_five_failures_and_resets_after_lockout`

2. **`auth_integration_tests` (6/6 PASS — 0.67s):**
   - `http_health_register_login_and_whoami_end_to_end`
   - `http_duplicate_registration_and_invalid_credentials_are_rejected`
   - `http_missing_tampered_expired_and_logged_out_tokens_are_rejected`
   - `http_cross_account_resource_access_is_forbidden`
   - `session_store_isolates_multiple_cli_profiles_on_same_machine`
   - `server_restart_preserves_registered_users_and_revoked_tokens`

3. **`crypto_unit_tests` (14/14 PASS — 0.14s):**
   - `aes_gcm_roundtrip_preserves_text_binary_and_empty_payloads`
   - `nsec_binary_blob_pack_and_unpack_validates_magic_and_version`
   - `aes_gcm_rejects_tampered_ciphertext_tag_nonce_and_aad`
   - `aes_gcm_rejects_wrong_note_key`
   - `client_kdf_splits_independent_master_key_and_auth_password`
   - `owner_note_key_wrap_and_unwrap_binds_note_id_aad`
   - `dh_private_key_wrap_and_unwrap_binds_username_and_rejects_wrong_master_key`
   - `x25519_ephemeral_dh_agrees_on_identical_shared_secret_and_unwraps_note_key`
   - `x25519_rejects_all_zero_low_order_public_key`
   - `dh_share_unwrap_rejects_wrong_recipient_or_tampered_metadata`
   - `x25519_public_key_fingerprint_is_deterministic_and_verifies_normalized_formats`
   - `x25519_public_key_fingerprint_rejects_invalid_key_length`
   - `kdf_iterations_out_of_bounds_is_rejected_to_prevent_client_dos`
   - `mutual_x25519_dh_authenticates_sender_and_rejects_impersonation`

4. **`e2e_integration_tests` (16/16 PASS — 3.01s):**
   - `e2e_personal_encrypted_note_upload_list_download_and_zero_knowledge_disk_check`
   - `e2e_wrong_password_cannot_unwrap_note_and_leaves_no_corrupt_output_file`
   - `e2e_cross_user_note_download_and_delete_are_forbidden`
   - `e2e_ephemeral_dh_share_between_alice_and_bob_decrypts_exact_bytes`
   - `e2e_wrong_recipient_is_rejected_with_forbidden`
   - `e2e_expired_share_is_rejected_at_boundary`
   - `e2e_revoked_share_and_deleted_note_reject_subsequent_access`
   - `e2e_server_restart_preserves_notes_shares_expiry_and_revocation`
   - `e2e_share_verifies_recipient_fingerprint_and_blocks_key_substitution`
   - `e2e_share_max_uses_enforces_one_time_and_counted_access`
   - `e2e_concurrent_share_access_never_exceeds_max_uses`
   - `e2e_purge_expired_shares_removes_only_inactive_links_of_owner`
   - `e2e_share_audit_log_records_granted_and_denied_attempts_for_owner_only`
   - `e2e_self_destructing_note_ttl_automatically_purges_sql_and_disk_blob`
   - `e2e_received_shares_lists_incoming_links_for_designated_recipient`
   - `e2e_binary_vs_json_transport_and_key_only_endpoint_interoperate_and_validate_size`

5. **`perf_benchmark` (PASS — 1.66s, tệp thử nghiệm 1 MiB):**
   - Thông lượng `AES-256-GCM`: mã hóa `1180.11 MiB/s`, giải mã `1250.93 MiB/s`.
   - Thỏa thuận khóa `X25519 + HKDF-SHA256 + AES-GCM` (gồm bọc & mở khóa): `0.36 ms/lượt`.
   - Truyền tải nhị phân `application/octet-stream` so với `JSON + Base64URL` (1 MiB upload + download): `1,048,609 B` so với `1,398,367 B` (**giảm `-25.01%` dung lượng trên đường truyền**), độ trễ `36.12 ms` so với `122.13 ms` (**giảm `-70.42%` thời gian vòng lặp**).
   - Endpoint `GET /api/v1/notes/<id>/key` so với tải toàn bộ ghi chú khi tạo link chia sẻ (1 MiB): `309 B` so với `1,398,475 B` (**giảm `-99.9779%` băng thông**).
