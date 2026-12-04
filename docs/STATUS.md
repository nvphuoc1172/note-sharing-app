# Hiện trạng triển khai Lab02

Ngày rà soát: **04/12/2026**, múi giờ Asia/Bangkok. Mốc source đối chiếu: `36e6cf0` trên nhánh `main`; chức năng ứng dụng chủ yếu được thêm trong `706d8de`.

Repo đã có nền tảng client–server và xác thực. Chưa có luồng mã hóa, quản lý và chia sẻ ghi chú hoàn chỉnh. Đánh giá bên dưới dựa trên Git, source và tài liệu; không quy đổi số task thành phần trăm hoàn thành.

## 1. Các thay đổi đã ghi nhận

| Commit | Tác giả Git | Phần thay đổi |
| --- | --- | --- |
| `c0ae847` | Nguyễn Văn Phước | Khởi tạo repository với README. |
| `4a4bc93` | Nguyễn Văn Phước | Thêm cấu trúc bài nộp, đề, hướng dẫn, kế hoạch và khung báo cáo. |
| `706d8de` | `chauvsnhat` | Thêm CMake C++17, thư viện nhúng, source AUTH, server/CLI, SQLite, bộ test và tài liệu tích hợp. |
| `36e6cf0` | Nguyễn Văn Phước | Cập nhật `.gitignore`, quy tắc cộng tác/nhật ký trong `AGENTS.md` và thêm `DESIGN.md`. |

Theo xác nhận trong phiên 04/12, lấy tác giả commit làm căn cứ ghi nhận người thực hiện. Phần AUTH và scaffold trong `706d8de` được ghi cho Nhật (`chauvsnhat`), thay cho phân công Hà ở tài liệu cũ. Xem [kế hoạch cập nhật](KE_HOACH_LAB02.md).

## 2. Đã có trong source

| Hạng mục | Hiện trạng | Bằng chứng |
| --- | --- | --- |
| Build | CMake, chuẩn C++17, kiểm tra OpenSSL >= 3.0; target `note_server`, `note_cli` và hai bộ test. | [CMakeLists.txt](../project_02_source/CMakeLists.txt) |
| Giao tiếp HTTP | Server, health endpoint, JSON envelope và API client; route AUTH đã được đăng ký. | [app_server.cpp](../project_02_source/src/server/app_server.cpp), [auth_routes.cpp](../project_02_source/src/server/auth_routes.cpp) |
| Đăng ký/đăng nhập | Kiểm tra đầu vào, chặn username trùng không phân biệt hoa thường, lưu tài khoản và xác minh mật khẩu. | [auth_service.cpp](../project_02_source/src/auth/auth_service.cpp), [user_repository.cpp](../project_02_source/src/auth/user_repository.cpp) |
| Bảo vệ mật khẩu | Salt ngẫu nhiên 16 byte; HMAC-SHA256 với server pepper, rồi PBKDF2-HMAC-SHA256; mặc định 210.000 vòng, hash 32 byte. | [password_hasher.cpp](../project_02_source/src/auth/password_hasher.cpp), [password_hasher.hpp](../project_02_source/include/noteshare/auth/password_hasher.hpp) |
| Phiên JWT | Ký/kiểm tra HS256, claim bắt buộc, thời hạn UTC; logout ghi `jti` vào danh sách thu hồi. | [jwt_manager.cpp](../project_02_source/src/auth/jwt_manager.cpp), [auth_service.cpp](../project_02_source/src/auth/auth_service.cpp) |
| Kiểm tra quyền | Xác thực Bearer token và so sánh chủ sở hữu; có endpoint tài khoản để kiểm tra truy cập chéo. Chưa đồng nghĩa đã bảo vệ API ghi chú vì API đó chưa có. | [access_control.cpp](../project_02_source/src/access_control/access_control.cpp) |
| CLI và session | Có `ping`, `register`, `login`, `whoami`, `logout`; lưu phiên JSON theo profile hoặc đường dẫn chỉ định. | [client_main.cpp](../project_02_source/src/client/client_main.cpp), [session_store.cpp](../project_02_source/src/client/session_store.cpp) |
| SQLite | Có bảng `users`, `revoked_tokens`, `notes`, `share_links`; bật foreign keys, WAL và busy timeout. | [database.cpp](../project_02_source/src/storage/database.cpp) |
| Kiểm thử | Có 14 unit case, 6 integration case; bộ chạy nội bộ và CTest. | [thư mục test](../project_02_test), [test_framework.hpp](../project_02_test/test_framework.hpp) |

## 3. Chưa triển khai đầy đủ

| Task | Phần đã có | Phần còn thiếu | Người phụ trách mới |
| --- | --- | --- | --- |
| CRYPT-01 | Interface `INoteCryptoEngine`, kiểu `EncryptedNotePayload`. | Triển khai AES-256-GCM, định dạng file, xử lý toàn vẹn và test file thật. | Hà |
| CRYPT-02 | Thiết kế khóa trong `DESIGN.md`. | Sinh/bọc/mở khóa ghi chú, `master_key`, metadata khóa, lưu và lấy lại khóa khi đăng nhập. | Hà |
| APP-02 | Bảng `notes`, `NoteSummary`, client/server và kiểm tra quyền nền. | Storage/service CRUD, route và CLI upload/list/download/delete; ghép crypto. | Phong |
| SHARE-01 | `ShareLinkMetadata` và luồng thiết kế. | Chọn DH theo xác nhận nhóm, trao đổi khóa, HKDF, bọc khóa ghi chú và kết thúc vòng đời khóa phiên. | Phước |
| SHARE-02 | Bảng `share_links`, mã lỗi và tiền tố endpoint. | Tạo/mở/liệt kê/thu hồi link, ràng buộc người nhận, kiểm tra hết hạn và test qua restart. | Phước |
| Tích hợp toàn bộ | Luồng AUTH có source và test HTTP. | Hai client truyền ghi chú mã hóa, người nhận giải mã, hết hạn/thu hồi/xóa có hiệu lực. | Cả nhóm |

Các biến `NOTESHARE_CRYPTO_SOURCES`, `NOTESHARE_NOTES_SOURCES`, `NOTESHARE_SHARING_SOURCES` trong CMake vẫn trống. Có schema hoặc interface không được đánh dấu là chức năng đã chạy.

## 4. Bằng chứng kiểm thử và giới hạn xác minh

- Đếm trực tiếp trong source: **14** `TEST_CASE` ở `auth_unit_tests.cpp`, **6** ở `auth_integration_tests.cpp`.
- [README kiểm thử](../project_02_test/README.md) của commit `706d8de` ghi **20/20 PASS**, gồm HTTP loopback, profile session và giữ tài khoản/token thu hồi qua restart.
- **Phiên này chưa build hoặc chạy lại các test.** Trên máy hiện tại chỉ tìm thấy GCC/MinGW 6.3.0 trong PATH; không tìm thấy CMake, Ninja, OpenSSL executable hoặc MSYS2 UCRT64 tại các đường dẫn chuẩn đã kiểm tra. WSL cũng chưa được cài.
- Chưa có log chạy mới để xác nhận các phiên bản công cụ hoặc kết quả PASS trong tài liệu. Không lấy kết quả cũ làm bằng chứng vừa chạy lại.
- Kiểm tra `git diff --check` trước và sau khi sửa tài liệu không báo lỗi whitespace. Đây không phải kiểm thử ứng dụng.

Lệnh tái hiện đã có trong [hướng dẫn build/test](README.md); Nhật phụ trách bàn giao và lưu log từ môi trường thực sự dùng để build.

## 5. Các điểm cần thống nhất trước khi ghép module

1. **API:** source dùng `/api/v1/...`, executable client là `note_cli`; `DESIGN.md` ban đầu dùng `/api/...` và `note_client`. Cần chốt hợp đồng mở rộng dựa trên phần đã có.
2. **Lưu dữ liệu:** source hiện lưu bản mã dự kiến ở `notes.ciphertext_blob`; thiết kế ban đầu mô tả thư mục `blobs/`. Chưa tự đổi storage trong lần rà soát này.
3. **Metadata khóa:** schema/request AUTH hiện chưa có `kdf_salt`, khóa DH công khai, khóa DH riêng đã bọc hoặc `owner_wrapped_key`. Schema share cũng chưa có người nhận và dữ liệu bọc khóa như thiết kế mục tiêu.
4. **Tách mật khẩu và khóa:** client hiện gửi `password` cho server khi đăng ký/đăng nhập. Cần làm rõ dữ liệu dẫn xuất khóa phía client trước khi cam kết server không thể tái tạo khóa. Không mặc định chỉ tách salt/ngữ cảnh là đủ.
5. **DH/KDF client:** chưa chốt thuật toán DH và KDF của `master_key`; AUTH server hiện đã dùng PBKDF2. Đây là hai phần khác nhau.
6. **Phiên bản công cụ:** baseline ghi OpenSSL 3.x; tài liệu build/test ghi OpenSSL 4.1.1 và các phiên bản GCC/CMake cụ thể. CMake chỉ kiểm tra tối thiểu 3.0. Cần log thực tế để đối chiếu, chưa tự thay baseline.
7. **Phân công:** comment cũ trong source vẫn có tên Hà ở AUTH và Nhật ở CRYPT. Dùng Git và kế hoạch ngày 04/12 để ghi nhận đóng góp; đồng bộ comment khi sửa module tương ứng.
8. **Cấu hình demo:** server có secret/pepper fallback cố định dành cho phát triển và phát cảnh báo. Cần xác nhận cấu hình thực tế trước khi nghiệm thu môi trường dùng chung.

## 6. Việc tiếp theo

- Nhật: tái chạy baseline AUTH/scaffold trên toolchain thật, bàn giao log và hỗ trợ hợp đồng API/schema.
- Hà, Phong, Phước: chốt các giao diện khóa, storage và chia sẻ trước khi làm các module còn thiếu; không tự chọn các phương án đang mở.
- Mục tiêu **08/12** có luồng ghi chú cá nhân; **10/12** có chia sẻ đầu cuối; **13/12** hoàn thành kiểm tra chéo; **14–16/12** hoàn thiện báo cáo, đóng gói và dự phòng.
- Chỉ cập nhật nội dung báo cáo trong `project_02_report/`; đợt rà soát này chưa sửa báo cáo hoặc mã nguồn ứng dụng.
