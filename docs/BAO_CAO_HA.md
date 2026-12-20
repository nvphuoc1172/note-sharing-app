# Báo cáo Lab 02

**Môn học:** Nhập môn Mã hóa - Mật mã

**Đề tài:** Ứng dụng chia sẻ ghi chú

**Thành viên:**
- Nguyễn Thanh Khánh Hà (23120037)
- Lê Nguyễn Minh Nhật (23120068)
- Nguyễn Văn Phước (23120074)
- Nguyễn Thanh Phong (23120154)

**Lớp:** 24_22

**Giảng viên:** Thầy Đặng Trần Minh Hậu

**Ngày ghi trên mẫu:** 11/2026


# 1. TỔNG QUAN ỨNG DỤNG


## 1.1. Mục tiêu và phạm vi

Ứng dụng Lab02 cho phép người dùng lưu và chia sẻ tệp ghi chú qua mô hình client-server. Phạm vi source gồm xác thực tài khoản, mã hóa tệp tại client, quản lý ghi chú, chia sẻ khóa cho người nhận và giới hạn truy cập theo thời hạn hoặc trạng thái thu hồi.

Client xử lý nội dung rõ và khóa; server cung cấp API, kiểm tra quyền, lưu metadata và bản mã. Báo cáo mô tả chức năng và kết quả đã xác minh trong source/test; các quyết định còn mở được nêu tại phần hạn chế.


## 1.2. Các chức năng cơ bản

Người dùng có thể đăng ký, đăng nhập, lưu phiên JWT, tải tệp lên, liệt kê, tải xuống và xóa ghi chú. Chủ sở hữu tạo, liệt kê và thu hồi link chia sẻ; người nhận đã xác thực mở link để lấy bản mã và giải mã tại client. Server kiểm tra quyền sở hữu, người nhận, thời hạn và trạng thái thu hồi.


## 1.3. Tính năng nâng cao

Nội dung dùng AES-256-GCM tại client. Mỗi ghi chú có khóa ngẫu nhiên riêng; khóa được bọc cho chủ sở hữu hoặc người nhận qua X25519 tạm thời và HKDF-SHA256. Định dạng NSEC v1 đóng gói nonce, tag và ciphertext. Chia sẻ hỗ trợ kiểm tra fingerprint X25519, giới hạn lượt mở và dọn link không còn hoạt động. E2E test kiểm tra tính toàn vẹn, quyền truy cập, server restart, tranh chấp đồng thời ở giới hạn lượt và trường hợp người gửi đã logout khi người nhận mở chia sẻ.


# 2. THIẾT KẾ VÀ KIẾN TRÚC


## 2.1. Mục đích thiết kế và kiến trúc client–server

Client đọc tệp, dẫn xuất khóa, mã hóa/giải mã, bọc khóa và gửi yêu cầu HTTP. Server xác thực token, kiểm tra quyền, lưu tài khoản, metadata ghi chú, bản mã và dữ liệu chia sẻ trong SQLite cùng thư mục blobs.

Mục tiêu là server không nhận plaintext ghi chú hoặc khóa ghi chú dạng rõ. Test kiểm tra blob trên đĩa hỗ trợ mục tiêu này; nó không tự chứng minh các rủi ro khác như bảo vệ thiết bị client hay xác minh độc lập public key.


## 2.2. Các thành phần chính của hệ thống

Mã nguồn C++17 chia thành auth, access_control, crypto, notes, sharing, storage, server và client. SecureNoteClient điều phối luồng file/khóa; AesGcmNoteCryptoEngine thực hiện AES-GCM và blob; KeyManager dẫn xuất/bọc khóa; DhSessionEngine tạo khóa phiên chia sẻ. Server nối route HTTP với service/repository và SQLite.

Các thư viện đóng gói gồm SQLite amalgamation, cpp-httplib và nlohmann/json. OpenSSL cung cấp primitive mật mã; CMake/CTest quản lý build và test.


## 2.3. Công nghệ, thư viện và phiên bản công cụ

Phiên xác minh chạy trên Windows x64 với GCC 13.1.0 từ MSYS2 UCRT64, CMake/CTest 3.31.6, GNU Make 4.4 và OpenSSL 3.1.0. Dự án yêu cầu C++17 và OpenSSL >=3.0. SQLite, cpp-httplib và nlohmann/json đóng gói trong project_02_source/third_party; docs/README.md ghi lần lượt phiên bản 3.47.2, 0.18.3 và 3.11.3.


## 2.4. Thiết kế dữ liệu và quản lý khóa

Mỗi tài khoản có salt KDF và cặp khóa DH công khai/riêng; private key được bọc trước khi gửi/lưu. Mỗi ghi chú lưu metadata, bản mã AES-GCM và owner_wrapped_key. Khóa ghi chú 32 byte được bọc bằng master_key với AAD gắn note_id; server lưu gói đã bọc.

Client dẫn xuất master_key và auth_password độc lập bằng PBKDF2-HMAC-SHA256 kết hợp HKDF-SHA256, mặc định 210.000 vòng và salt 16 byte. master_key không nằm trong session JSON; session chứa access token và key bundle (salt, public key, private key đã mã hóa). Một số buffer khóa được xóa sau khi dùng. ACL thực tế của file session trên Windows chưa được xác minh.

docs/DH_KEY_STORAGE.md đề xuất scrypt và mật khẩu mở kho riêng; đây là khác biệt thiết kế cần nhóm thống nhất trước khi đổi KDF hoặc schema.


## 2.5. Sơ đồ thiết kế và luồng hoạt động

Luồng cá nhân: client đọc bytes, sinh note_key, mã hóa AES-256-GCM với AAD chứa note_id, đóng gói NSEC, bọc note_key bằng master_key rồi gửi blob và metadata. Khi tải xuống, client dẫn xuất lại master_key, mở note_key, xác thực tag và chỉ sau đó ghi file đích.

Luồng chia sẻ: người gửi dùng ephemeral X25519 với public key người nhận, dẫn xuất session key qua HKDF, bọc note_key và gửi metadata cùng hạn dùng lên server. Người gửi có thể so fingerprint public key với giá trị đã xác minh ngoài băng trước khi tạo link. Khi mở link, server kiểm tra token, người nhận, thu hồi, hết hạn và giới hạn lượt; client người nhận mở note_key rồi giải mã. Thu hồi không lấy lại dữ liệu đã tải.


# 3. CHI TIẾT CÀI ĐẶT


## 3.1. Đăng ký, đăng nhập và bảo vệ mật khẩu

Đăng ký kiểm tra username/password, tạo salt KDF và key bundle; thông tin xác thực dẫn xuất được gửi để server băm với salt/pepper. Khi đăng nhập, client lấy tham số KDF, dẫn xuất credential và server xác minh trước khi cấp JWT. Test bao gồm đăng ký hợp lệ/trùng, password yếu, đăng nhập sai và kiểm tra password không lưu dạng rõ.


## 3.2. Quản lý phiên làm việc bằng token

JWT có thời gian phát hành/hết hạn và được kiểm tra chữ ký/trạng thái thu hồi. Logout thu hồi token; API bảo vệ tài nguyên bằng xác thực và kiểm tra quyền. File session theo profile lưu URL server, user id, username, bearer token, thời gian và key bundle; không chứa master_key. Token phiên vẫn là thông tin xác thực cần bảo vệ. CLI có `ping` và bí danh `health` để kiểm tra endpoint sức khỏe.


## 3.3. Mã hóa và giải mã AES ở client

Client mã hóa file bytes bằng AES-256-GCM với nonce ngẫu nhiên 12 byte, tag 16 byte và AAD gắn note_id. NSEC v1 lưu magic/version, nonce, tag, ciphertext. Sai khóa, sửa ciphertext/tag/nonce hoặc sai AAD đều bị từ chối. Unit test round-trip gồm văn bản, dữ liệu nhị phân và payload rỗng.


## 3.4. Quản lý và bảo vệ khóa của từng ghi chú

Client sinh khóa 32 byte riêng cho mỗi ghi chú. Khóa được bọc bằng master_key theo AAD gắn note_id và lưu cùng bản mã. Khi đăng nhập lại, client dẫn xuất lại master_key từ mật khẩu và salt để mở khóa; E2E test đăng nhập phiên mới, tải file và so sánh nội dung với nguồn.

Private key DH dài hạn cũng được bọc theo ngữ cảnh username. Mã nguồn xóa một số khóa tạm khỏi bộ nhớ; chưa có xác minh xóa mọi bản sao bộ nhớ hoặc quy trình khôi phục khi quên mật khẩu.


## 3.5. Trao đổi khóa Diffie–Hellman và khóa phiên

Chia sẻ dùng X25519 ephemeral-static: người gửi tạo cặp khóa tạm, kết hợp private tạm với public người nhận; người nhận kết hợp private của mình với public tạm. HKDF-SHA256 dẫn xuất session key từ shared secret, salt và context; AES-GCM bọc/mở note_key. Test xác nhận hai phía khôi phục cùng khóa và từ chối public key toàn 0, sai người nhận hoặc metadata sửa.

X25519 là trao đổi khóa dựa trên Diffie–Hellman đường cong elliptic; nhóm/giảng viên cần xác nhận thuật toán này đáp ứng đúng yêu cầu Lab02. Client tính SHA-256 fingerprint cho public key 32 byte, chuẩn hóa định dạng fingerprint và so sánh trước khi tạo share nếu có `--expect-fingerprint`. Cơ chế chỉ chống tráo khóa khi fingerprint kỳ vọng được xác minh qua kênh độc lập; lấy fingerprint từ cùng server không tự xác thực server. Chưa có pinning hoặc quy trình quản lý key rotation/key_id.


## 3.6. Liệt kê, hủy chia sẻ và xóa ghi chú

API ghi chú hỗ trợ upload/list/download/delete. Test tích hợp xác nhận người khác không thể tải/xóa ghi chú; xóa ghi chú xóa blob và link liên quan. Chủ sở hữu liệt kê, thu hồi và dọn link chia sẻ. Thu hồi chặn lần mở tiếp theo qua server nhưng không xóa dữ liệu người nhận đã tải trước.


## 3.7. URL tạm thời và kiểm soát thời gian truy cập

Link gắn share_id, chủ sở hữu, người nhận, ghi chú, expires_at, max_uses và access_count. Server chỉ trả nội dung cho đúng người nhận; hết hạn được áp dụng với điều kiện now >= expires_at. Bộ đếm lượt được tăng bằng cập nhật SQLite có điều kiện, từ chối khi chạm giới hạn. Lệnh `purge-shares` xóa link đã thu hồi, hết hạn hoặc hết lượt của chủ sở hữu gọi lệnh; việc dọn hiện là thao tác thủ công. Test kiểm tra link hoạt động trước hạn, từ chối tại ranh giới, giới hạn tuần tự/đồng thời, dọn đúng chủ sở hữu và giữ trạng thái qua restart.


## 3.8. Kỹ thuật cài đặt, tối ưu và kết quả thực tiễn

Dự án tách route, service và repository; file đọc/ghi ở chế độ nhị phân. File đầu ra chỉ được ghi sau khi giải mã thành công. Unit test kiểm tra trường hợp mật mã sai; E2E test chạy client-server loopback với dữ liệu tổng hợp. Kết quả build/test phiên này ở mục 6.


# 4. HƯỚNG DẪN BIÊN DỊCH VÀ CHẠY CHƯƠNG TRÌNH


## 4.1. Môi trường và cấu hình

Môi trường xác minh: Windows x64, MSYS2 UCRT64 GCC 13.1.0, OpenSSL 3.1.0, CMake 3.31.6, GNU Make 4.4. SQLite và thư viện HTTP/JSON được đóng gói trong source. Test dùng loopback, dữ liệu tổng hợp và thư mục tạm.


## 4.2. Cài đặt phụ thuộc và biên dịch

Cần C++17, CMake >=3.16 và OpenSSL >=3.0. Cấu hình Release rồi build tất cả target bằng generator phù hợp toolchain. Phiên xác minh dùng MinGW Makefiles, OPENSSL_ROOT_DIR=C:/msys64/ucrt64, include C:/msys64/ucrt64/include và libcrypto.dll.a; các target server, CLI và bốn suite test đều build thành công.


## 4.3. Khởi chạy server và client

Thiết lập NOTESHARE_JWT_SECRET và NOTESHARE_PASSWORD_PEPPER trong môi trường phát triển, chạy note_server với host, port và đường dẫn database, rồi kết nối note_cli tới server. Không đặt bí mật thật trong source/report/log; dùng giá trị thử nghiệm cục bộ và thay các giá trị minh họa trong docs/README.md.


## 4.4. Các thao tác sử dụng ứng dụng

Demo tối thiểu: note_cli ping; đăng ký/đăng nhập hai profile; upload --file, list và download --note ... --out ...; sau đó share --note ... --to ... --ttl ..., người nhận open --url ... --out ..., rồi chủ sở hữu unshare --share .... Cú pháp đầy đủ và cấu hình nằm trong docs/README.md.


# 5. THÁCH THỨC VÀ GIẢI PHÁP


## 5.1. Các vấn đề gặp phải

Các điểm kỹ thuật cần xử lý gồm bảo vệ tính toàn vẹn của file nhị phân, bọc note_key đúng ngữ cảnh, giới hạn link cho đúng người nhận và áp dụng hết hạn ở server. Rà soát cũng xác định các quyết định còn mở: PBKDF2/HKDF so với scrypt, xác minh public key và việc X25519 có đáp ứng yêu cầu môn học.


## 5.2. Giải pháp và kết quả xử lý

AES-GCM, AAD gắn note_id và kiểm tra người nhận/hết hạn/thu hồi được cài đặt và các ca tương ứng đã pass. Nhóm vẫn cần chốt KDF, xác minh danh tính public key và xác nhận yêu cầu DH; các nội dung này chưa được xem là nghiệm thu.


# 6. KIỂM THỬ VÀ KẾT QUẢ


## 6.1. Phương pháp, công cụ và môi trường kiểm thử

Đã cấu hình Release, build toàn bộ target và chạy CTest trên Windows x64 với GCC 13.1.0, CMake/CTest 3.31.6, GNU Make 4.4 và OpenSSL 3.1.0. Lệnh: ctest --test-dir build-han-full --output-on-failure. Sau đó chạy trực tiếp bốn executable để ghi số ca và tên test; fixture là dữ liệu tổng hợp cục bộ.


## 6.2. Kiểm thử đăng ký, đăng nhập và các trường hợp lỗi

Auth unit: 14/14 pass, gồm hash/password, salt/pepper, đăng ký trùng/yếu, đăng nhập sai, JWT sửa/hết hạn/alg:none, logout và quyền. Auth integration: 6/6 pass, gồm HTTP end-to-end, token thiếu/sai/hết hạn/đã logout, truy cập chéo, cô lập profile và bền vững sau restart.


## 6.3. Kiểm thử mã hóa, giải mã và bảo vệ khóa

Crypto unit: 12/12 pass. Gồm round-trip văn bản/nhị phân/rỗng; NSEC magic/version; từ chối ciphertext/tag/nonce/AAD/note_key sai; tách khóa; bọc/mở note_key và DH private key; X25519 và sai người nhận/metadata; fingerprint SHA-256 xác định, chuẩn hóa định dạng và từ chối key length sai. E2E xác nhận tải lại đúng bytes và sai mật khẩu không tạo file đầu ra hỏng.


## 6.4. Kiểm thử URL hết hạn và giới hạn truy cập

E2E xác nhận người khác không tải ghi chú, sai người nhận bị Forbidden, link thu hồi/hết hạn/hết lượt bị từ chối và trạng thái giữ qua restart. Test dùng đồng hồ giả lập để xác minh link trước hạn và từ chối tại now >= expires_at; test riêng kiểm tra số lượt tối đa và purge chỉ xóa link không hoạt động của đúng chủ sở hữu.


## 6.5. Kiểm thử trao đổi khóa và mã hóa đầu cuối

Unit test xác nhận X25519 hai phía tạo shared secret tương thích, bọc/mở note_key, từ chối sai người nhận và metadata sửa; fingerprint có tính xác định, hỗ trợ định dạng chuẩn hóa và từ chối khóa sai độ dài. E2E xác nhận fingerprint sai chặn tạo link, fingerprint đúng cho phép Bob mở và khôi phục bytes. Alice/Bob chạy qua server loopback; Alice logout trước khi Bob mở link, người nhận khác bị từ chối. Việc xác minh fingerprint vẫn cần kênh ngoài băng.


## 6.6. Kết quả kiểm thử

Sau bổ sung fingerprint, giới hạn lượt, purge và test concurrency, CTest đạt 4/4 suite, tổng 44/44 pass: auth_unit_tests 14/14, auth_integration_tests 6/6, crypto_unit_tests 12/12 và e2e_integration_tests 12/12. Release build hoàn tất cho note_server, note_cli và các target test. E2E suite được chạy lặp 5 lần liên tiếp, cả 5 lần đều pass. Kết quả này gắn với source tại commit 72134eb cộng các thay đổi worktree nêu trong nhật ký bên dưới; chưa đồng nghĩa mọi yêu cầu học phần đã được giảng viên nghiệm thu.


## 6.7. Hạn chế của kiểm thử

Test dùng loopback, dữ liệu nhỏ tổng hợp và đồng hồ giả lập; chưa thay thế demo trên hai máy hoặc kiểm tra tải hệ thống. Đã kiểm tra 12 yêu cầu đồng thời với giới hạn 3 lượt: đúng 3 lượt được cấp, 9 lượt bị từ chối; E2E suite lặp 5 lần đều pass. Nhóm vẫn cần xác nhận X25519 được giảng viên chấp nhận, thống nhất quy trình đổi khóa/chia sẻ cũ, rà ACL file session trên Windows, phục hồi khi quên mật khẩu và nghiệm thu gói sạch.


# 7. TỰ ĐÁNH GIÁ


## 7.1. Ưu điểm

Các luồng chính có phân lớp client/server và test tự động. AES-GCM từ chối dữ liệu sửa; khóa ghi chú/private DH được bọc; server kiểm tra quyền và trạng thái link; E2E xác nhận bản rõ không nằm trong blob và tải lại khôi phục đúng nội dung. Bốn suite đều pass trong phiên xác minh.


## 7.2. Hạn chế

KDF chưa thống nhất với phương án đề xuất; fingerprint không thay thế xác minh qua kênh độc lập; chưa có quy trình đầy đủ cho đổi khóa và chia sẻ cũ; chưa đánh giá bảo vệ session/token trên thiết bị thật. Thu hồi link không lấy lại bản đã tải. Test chưa bao phủ tải lớn hoặc rủi ro vận hành ngoài fixture.


# 8. CẢI TIẾN TƯƠNG LAI


## 8.1. Các cải tiến đề xuất

Thống nhất KDF và chính sách đổi tham số; hoàn thiện quy trình xác minh fingerprint, key rotation và xử lý share cũ; chuẩn hóa phiên bản key bundle/AAD; đánh giá bảo vệ session token bằng cơ chế lưu an toàn của hệ điều hành; bổ sung demo hai client và kiểm tra gói sạch. Thay đổi crypto cần kế hoạch tương thích dữ liệu cũ.


## 8.2. Các tính năng bổ sung

Có thể bổ sung quy trình khôi phục khóa có cảnh báo giới hạn, quản lý thiết bị/khóa, nhật ký không chứa bí mật, cấu hình HTTPS cho triển khai mạng và kiểm thử file lớn/tải cao. Đây là hướng phát triển, chưa được cài đặt hoặc nghiệm thu trong kết quả hiện tại.


# 9. TÀI LIỆU THAM KHẢO

1. README.md và docs/README.md, yêu cầu, cấu hình, build và hướng dẫn chạy.

2. docs/DESIGN.md và docs/ARCHITECTURE_AND_API.md, thiết kế, luồng khóa và API.

3. docs/DH_KEY_STORAGE.md, phương án đề xuất lưu khóa/KDF và các quyết định đang mở.

4. project_02_source/, mã nguồn và cấu hình CMake.

5. project_02_test/README.md cùng các tệp test trong project_02_test/, hướng dẫn và ca kiểm thử.


# 10. BẢNG ĐÁNH GIÁ THÀNH VIÊN


> Mục 10 (đánh giá thành viên) đang để trống trong bản nguồn vì chưa có số liệu đóng góp được xác nhận.


# 11. NHẬT KÝ THỰC HIỆN VÀ KIỂM TRA CHÉO CỦA HÀ

## 11.1. Kiểm tra fingerprint X25519

Đã đối chiếu `KeyManager::public_key_fingerprint`, luồng chia sẻ và test. Fingerprint là SHA-256 trên domain string cùng public key X25519 32 byte; đầu vào sai độ dài hoặc sai định dạng bị từ chối. Test E2E dùng fingerprint Charlie thay Bob và xác nhận share không được tạo; dùng fingerprint Bob thì Bob mở và giải mã đúng bytes. Giới hạn: người dùng phải xác minh fingerprint qua kênh độc lập; chưa có pinning hoặc quản lý rotation/key_id.

## 11.2. Kiểm tra `--max-uses`

CLI và service từ chối giới hạn không dương. SQLite tăng `access_count` qua một câu UPDATE có điều kiện link còn hiệu lực và `access_count < max_uses`; chỉ yêu cầu cập nhật đúng một dòng mới được cấp payload. Test tuần tự kiểm tra giới hạn 1 và 2, lần mở vượt giới hạn bị từ chối và trạng thái giữ sau restart. Test concurrency dùng 12 client cùng lúc với giới hạn 3: có đúng 3 lượt thành công, 9 lượt nhận lỗi hết hạn/hết lượt, bộ đếm cuối bằng 3. Ca mới: `e2e_concurrent_share_access_never_exceeds_max_uses`.

## 11.3. Kiểm tra `purge-shares`

Route `POST /api/v1/shares/purge` yêu cầu JWT. Repository chỉ xóa link của chủ sở hữu gọi lệnh nếu link bị thu hồi, hết hạn hoặc hết lượt. E2E xác nhận Alice purge đúng 3 link không hoạt động của Alice, link hoạt động và link của Bob không bị xóa; Bob purge link của mình riêng. Đây là dọn metadata/link phía server, không xóa dữ liệu người nhận đã tải.

## 11.4. Bổ sung CLI `health` và kết quả build/test

API health và lệnh CLI `ping` đã tồn tại; bổ sung `health` làm bí danh để dễ nhận biết, dùng cùng endpoint và logic. Đã chạy `health` và `ping` với server cục bộ; cả hai báo kết nối thành công.

Build Release và CTest chạy trên Windows x64 MSYS2 UCRT64: GCC 13.1.0, CMake/CTest 3.31.6, OpenSSL 3.1.0, generator MinGW Makefiles. Kết quả: 4/4 suite, 44/44 test pass trong 4.79 giây; E2E suite lặp 5 lần, cả 5 lần pass. Build tạm ngoài repository đã được dọn sau kiểm tra.

Các ca kiểm thử trực tiếp liên quan: `x25519_public_key_fingerprint_is_deterministic_and_verifies_normalized_formats`, `x25519_public_key_fingerprint_rejects_invalid_key_length`, `e2e_share_verifies_recipient_fingerprint_and_blocks_key_substitution`, `e2e_share_max_uses_enforces_one_time_and_counted_access`, `e2e_concurrent_share_access_never_exceeds_max_uses` và `e2e_purge_expired_shares_removes_only_inactive_links_of_owner`. Source được rà ở `project_02_source/src/crypto/key_manager.cpp`, `project_02_source/src/client/secure_note_client.cpp`, `project_02_source/src/sharing/share_service.cpp`, `project_02_source/src/sharing/share_repository.cpp` và `project_02_source/src/server/share_routes.cpp`.

## 11.5. Đối chiếu phạm vi đề và phân công

Theo bảng yêu cầu trong `docs/STATUS.md` và nội dung đề được dẫn ở README, các nhóm chức năng cơ bản đã có: xác thực, AES phía client và bảo vệ khóa, DH/chia sẻ đầu-cuối, CRUD ghi chú, URL tạm với kiểm tra người nhận/hạn dùng và các nhóm test. Giới hạn lượt và xác thực là phần mở rộng đã có. Đề còn nêu tự động xóa dữ liệu hết hạn như khả năng mở rộng; hiện có lệnh purge thủ công, chưa có tác vụ nền.

Các việc còn lại là hoàn thiện báo cáo PDF/ZIP và xác nhận X25519 được chấp nhận cho yêu cầu DH. Theo phân công Hà đã xác nhận, DOCX/PDF tổng thể do Phước (leader) phụ trách; file Markdown này lưu báo cáo và kết quả kiểm tra chéo của Hà. Không đưa mã nguồn vào báo cáo nộp.


