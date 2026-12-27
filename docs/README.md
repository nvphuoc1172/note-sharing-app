# Hướng dẫn Cài đặt, Build, Chạy và Phát triển (Lab02)

Tài liệu định hướng công cụ, biên dịch và quy trình làm việc nhóm 4 người cho ứng dụng chia sẻ ghi chú bảo mật bằng **C++17**.

Tham khảo [đề xuất DH và lưu trữ khóa](DH_KEY_STORAGE.md) khi thảo luận SHARE/CRYPT; các lựa chọn đang mở cần được nhóm xác nhận trước khi triển khai.

---

## 1. Hệ điều hành hỗ trợ và Phiên bản công cụ

Dự án sử dụng **CMake** và các thư viện chuẩn đa nền tảng, hỗ trợ phát triển và kiểm thử trên:

- **Windows 10/11 (x64)** — môi trường chuẩn của nhóm qua **MSYS2 UCRT64**.
- **Linux (Ubuntu 22.04/24.04, Debian,WSL2)** — qua `apt` (`g++`, `cmake`, `ninja-build`, `libssl-dev`).
- **macOS** — qua Homebrew (`cmake`, `ninja`, `openssl@3`).

### Bảng công cụ & thư viện đã xác minh trên môi trường phát triển

| Thành phần | Tên công cụ / Thư viện | Phiên bản đã xác minh | Vai trò trong dự án |
| --- | --- | --- | --- |
| Trình biên dịch C/C++ | GCC (`mingw-w64-ucrt-x86_64-gcc`) | `16.2.0` (chuẩn `-std=c++17`) | Biên dịch mã nguồn C11/C++17 |
| Công cụ cấu hình build | CMake (`mingw-w64-ucrt-x86_64-cmake`) | `4.5.2` (yêu cầu tối thiểu `>= 3.16`) | Quản lý target đa nền tảng và CTest |
| Trình điều phối build | Ninja (`mingw-w64-ucrt-x86_64-ninja`) | `1.13.2` | Tăng tốc biên dịch song song |
| Thư viện mật mã | OpenSSL (`libcrypto`) | `4.1.1` (tương thích `>= 3.0.0`) | CSPRNG, HMAC-SHA256, PBKDF2, AES-GCM, DH |
| Cơ sở dữ liệu nhúng | SQLite3 (C amalgamation nhúng sẵn) | `3.47.2` | Lưu trữ tài khoản, token thu hồi, ghi chú, link chia sẻ |
| Thư viện HTTP | `cpp-httplib` (single-header nhúng sẵn) | `0.18.3` | Giao tiếp HTTP REST Client–Server |
| Thư viện JSON | `nlohmann/json` (single-header nhúng sẵn) | `3.11.3` | Đóng gói/giải mã bản tin API và JWT claims |

> Ba thư viện `SQLite3`, `cpp-httplib` và `nlohmann/json` đã được đặt sẵn trong `project_02_source/third_party/`, nên các thành viên trong nhóm chỉ cần cài đặt trình biên dịch C++17, CMake và OpenSSL.

---

## 2. Cài đặt môi trường cho thành viên mới

### 2.1. Trên Windows (MSYS2 UCRT64 — Khuyến nghị cho cả nhóm)

1. Cài đặt MSYS2 qua `winget` trên PowerShell:
   ```powershell
   winget install -e --id MSYS2.MSYS2
   ```
2. Cài đặt bộ công cụ biên dịch UCRT64 và OpenSSL:
   ```powershell
   C:\msys64\usr\bin\pacman.exe -Sy --noconfirm --needed mingw-w64-ucrt-x86_64-gcc mingw-w64-ucrt-x86_64-cmake mingw-w64-ucrt-x86_64-ninja mingw-w64-ucrt-x86_64-openssl
   ```
3. *(Tùy chọn tiện lợi)* Thêm `C:\msys64\ucrt64\bin` lên đầu biến môi trường `Path` của User trên Windows. Lưu ý đặt **trước** các bản MinGW 32-bit cũ (như `C:\MinGW\bin`) nếu máy từng cài trước đó. Nếu chưa thêm vào `Path`, có thể chạy mọi lệnh qua `C:\msys64\msys2_shell.cmd -defterm -here -no-start -ucrt64 -c "<lệnh>"`.

### 2.2. Trên Ubuntu / Debian / WSL2

```bash
sudo apt update
sudo apt install -y build-essential cmake ninja-build libssl-dev
```

---

## 3. Lệnh Cấu hình và Biên dịch (Build)

Chạy tại thư mục gốc repository (`d:\note-sharing-app`):

### Cách 1: Khi đã có `C:\msys64\ucrt64\bin` trong `PATH` (hoặc trên Linux/WSL)

```powershell
cmake -S project_02_source -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build -j4
```

### Cách 2: Gọi trực tiếp qua MSYS2 UCRT64 Launcher trên PowerShell (không cần sửa `PATH` hệ thống)

```powershell
C:\msys64\msys2_shell.cmd -defterm -here -no-start -ucrt64 -c "cmake -S project_02_source -B build -G Ninja -DCMAKE_BUILD_TYPE=Release && cmake --build build -j4"
```

Sau khi biên dịch thành công, thư mục `build/` sinh ra các file thực thi:

- `build/note_server.exe` (hoặc `build/note_server` trên Linux): Máy chủ HTTP lưu trữ dữ liệu (`SQLite3` + `blobs/`) và xác thực.
- `build/note_cli.exe` (hoặc `build/note_cli` trên Linux): Giao diện dòng lệnh phía người dùng (AUTH, AES-256-GCM, Notes CRUD, X25519 DH sharing).
- `build/auth_unit_tests.exe`: Bộ kiểm thử đơn vị module xác thực, giới hạn đăng nhập sai và kiểm soát quyền (16 test cases).
- `build/auth_integration_tests.exe`: Bộ kiểm thử tích hợp xác thực Client–Server (6 test cases).
- `build/crypto_unit_tests.exe`: Bộ kiểm thử đơn vị AES-256-GCM, NSEC, tách khóa client & giới hạn KDF chống DoS, X25519 ephemeral + Mutual X25519 DH và SHA-256 fingerprint khóa công khai (14 test cases).
- `build/e2e_integration_tests.exe`: Bộ kiểm thử tích hợp đầu cuối ghi chú mã hóa, tự hủy ghi chú theo TTL, truyền tải nhị phân vs JSON + endpoint `/key`, chia sẻ DH, hộp thư `received`, xác minh fingerprint, giới hạn số lượt (`max_uses`) gồm kiểm tra truy cập đồng thời, hết hạn/thu hồi, dọn link, nhật ký truy cập link (`share-logs`) và khởi động lại server (20 test cases).
- `build/cli_integration_tests.exe`: Bộ kiểm thử chạy `note_cli` thật qua dòng lệnh với tên file và mật khẩu tiếng Việt (2 test cases).
- `build/perf_benchmark.exe`: Chương trình đo thực nghiệm thông lượng `AES-256-GCM`, độ trễ `X25519 + HKDF`, mức giảm băng thông/độ trễ của truyền tải nhị phân `application/octet-stream` so với JSON+Base64URL và endpoint `/notes/<id>/key`.

---

## 4. Lệnh Khởi động Server và Sử dụng CLI

### 4.1. Khởi động máy chủ (`note_server`)

Thiết lập khóa bí mật qua biến môi trường và chạy server (mặc định lắng nghe `127.0.0.1:8080`, dùng `--host 0.0.0.0` nếu demo qua mạng LAN):

```powershell
$env:PATH = "C:\msys64\ucrt64\bin;" + $env:PATH
$env:NOTESHARE_JWT_SECRET = "thay-bang-khoa-bi-mat-toi-thieu-32-ky-tu-2026"
$env:NOTESHARE_PASSWORD_PEPPER = "thay-bang-chuoi-pepper-bi-mat-phia-server"

.\build\note_server.exe --host 127.0.0.1 --port 8080 --db data/noteshare_server.db --token-ttl 3600
```

> Server **từ chối khởi động** nếu thiếu `NOTESHARE_JWT_SECRET` hoặc `NOTESHARE_PASSWORD_PEPPER`. Khi chỉ demo trên một máy, có thể thêm cờ `--insecure-dev-secrets` để dùng bí mật mẫu có sẵn trong mã nguồn; cờ này chỉ chạy với `127.0.0.1`, `localhost` hoặc `::1`, vì ai đọc mã nguồn cũng giả mạo được token.

### 4.2. Thao tác xác thực qua CLI (`note_cli`)

Mở cửa sổ PowerShell thứ hai. Sử dụng cờ `--profile <tên>` để giả lập nhiều người dùng độc lập (`alice`, `bob`) ngay trên cùng một máy mà không ghi đè token của nhau:

```powershell
$env:PATH = "C:\msys64\ucrt64\bin;" + $env:PATH

# Kiểm tra sức khỏe/kết nối tới server (hai tên lệnh tương đương)
.\build\note_cli.exe health
# hoặc: .\build\note_cli.exe ping

# Đăng ký và đăng nhập cho người dùng thứ nhất (profile: alice)
.\build\note_cli.exe --profile alice register --user alice --password MatKhauManh_2026!
.\build\note_cli.exe --profile alice login --user alice --password MatKhauManh_2026!
.\build\note_cli.exe --profile alice whoami

# Mã hóa AES-256-GCM phía client và tải ghi chú lên server (tùy chọn --ttl tự hủy trên server), liệt kê, tải về giải mã
.\build\note_cli.exe --profile alice upload --file note.txt --ttl 3600 --password MatKhauManh_2026!
.\build\note_cli.exe --profile alice list
.\build\note_cli.exe --profile alice download --note <note_id> --out decrypted.txt --password MatKhauManh_2026!

# Đăng ký và đăng nhập độc lập cho người dùng thứ hai (profile: bob)
.\build\note_cli.exe --profile bob register --user bob --password MatKhauKhac_2026!
.\build\note_cli.exe --profile bob login --user bob --password MatKhauKhac_2026!

# Xem SHA-256 fingerprint khóa công khai X25519 (đối chiếu ngoài băng chống tráo khóa)
.\build\note_cli.exe --profile bob fingerprint
.\build\note_cli.exe --profile alice fingerprint --user bob

# Chia sẻ đầu cuối bằng X25519 DH + URL tạm thời (tùy chọn --max-uses và --expect-fingerprint)
.\build\note_cli.exe --profile alice share --note <note_id> --to bob --ttl 300 --max-uses 1 --expect-fingerprint <bob_fp> --password MatKhauManh_2026!
.\build\note_cli.exe --profile alice shares
.\build\note_cli.exe --profile bob received
.\build\note_cli.exe --profile bob open --url http://127.0.0.1:8080/api/v1/shares/<share_id> --out bob_note.txt --password MatKhauKhac_2026!

# Xem nhật ký truy cập link chia sẻ (chỉ chủ sở hữu), thu hồi, dọn link, xóa ghi chú và đăng xuất
.\build\note_cli.exe --profile alice share-logs --share <share_id>
.\build\note_cli.exe --profile alice unshare --share <share_id>
.\build\note_cli.exe --profile alice purge-shares
.\build\note_cli.exe --profile alice delete --note <note_id>
.\build\note_cli.exe --profile alice logout
```

> Lệnh `open` chỉ gửi token tới server đã đăng nhập. Nếu URL trỏ tới địa chỉ khác (ví dụ người gửi dùng `127.0.0.1` còn người nhận dùng IP LAN của cùng server), hãy truyền riêng `<share_id>` thay cho cả URL.

> Lưu ý bảo mật CLI: Nếu bỏ qua cờ `--password` và không đặt biến `NOTESHARE_PASSWORD`, `note_cli` sẽ yêu cầu nhập mật khẩu tương tác ở chế độ **ẩn ký tự** (không hiển thị lên màn hình terminal).

---

## 5. Chạy Bộ Kiểm thử Tự động

```powershell
$env:PATH = "C:\msys64\ucrt64\bin;" + $env:PATH
ctest --test-dir build --output-on-failure -V
```

Chi tiết các ca kiểm thử, kết quả thực tế đã xác minh và phạm vi các phần chưa triển khai được ghi tại [project_02_test/README.md](../project_02_test/README.md).

---

## 6. Quy ước Mã nguồn, Định dạng và Phối hợp 4 Thành viên

- **Định dạng mã nguồn (Formatter)**: Sử dụng 4 dấu cách (không dùng tab), giới hạn độ dài dòng hợp lý ~100 ký tự, đặt tên `snake_case` cho hàm/biến (`expires_at`, `note_id`, `verify_token`) và `PascalCase` cho kiểu dữ liệu (`AuthService`, `AccessControl`). Khi cài `mingw-w64-ucrt-x86_64-clang-tools-extra`, có thể chạy:
  ```powershell
  clang-format -i -style="{BasedOnStyle: Google, IndentWidth: 4, ColumnLimit: 100}" project_02_source/include/noteshare/*/*.hpp project_02_source/src/*/*.cpp
  ```
- **Cảnh báo biên dịch**: Mọi mã nguồn mới của nhóm trong `project_02_source/` và `project_02_test/` phải biên dịch sạch với `-Wall -Wextra -Wpedantic` (trên GCC/Clang) hoặc `/W4` (trên MSVC).
- **Hợp đồng tích hợp giữa 4 thành viên**: Xem chi tiết bảng cơ sở dữ liệu, mã lỗi, đơn vị thời gian UTC Unix seconds và điểm gắn route tại [ARCHITECTURE_AND_API.md](ARCHITECTURE_AND_API.md).
