# Kế hoạch Lab02 theo yêu cầu bài tập

Giai đoạn nhóm thống nhất: **18–29/12/2026**. Phước là lead; nhóm gồm bốn thành viên. Ngày **26–27/12** dành cho debug và kiểm tra, **28–29/12** dự phòng kiểm tra bài nộp. Phân công dưới đây là đề xuất, chờ Phước cung cấp thêm thông tin về năng lực và thời gian của từng người; 29/12 chưa được xác nhận là hạn nộp chính thức.

Các nhóm yêu cầu được sắp theo [bản tổng hợp đề trong README](../README.md#2-chức-năng-cần-triển-khai). Phiên này chưa trích xuất được [đề gốc Lab02](Lab02.pdf) bằng công cụ hiện có; cần đối chiếu lại bản tổng hợp với đề trước khi chốt checklist bài nộp. Những nội dung được ghi là “việc còn lại” là đề xuất rà soát, không khẳng định đã tìm thấy lỗi.

## Hiện trạng và cách ghi nhận

- Nhánh `main` tại `ec21e32` đã merge `5ed7056`. Nhật (`chauvsnhat`) là tác giả commit `706d8de` (AUTH và scaffold) và `5ed7056` (mã crypto, CRUD, chia sẻ, CLI và test). Đóng góp đã có của Nhật không được ghi thành công việc đã làm của người khác.
- Bộ test hiện có 14 unit và 6 integration AUTH, 10 unit crypto và 8 integration đầu cuối. Tài liệu của commit mới báo **38/38 pass**; chưa chạy lại trong phiên này. Có mã/test không đồng nghĩa nhóm đã nghiệm thu.
- [STATUS.md](STATUS.md) và [kế hoạch cũ](KE_HOACH_LAB02.md) mô tả mốc trước `5ed7056`; không dùng các dòng “chưa triển khai” trong đó để kết luận về source hiện tại.
- Mỗi hạng mục chỉ được đánh dấu hoàn thành sau khi có commit, môi trường, lệnh/test, kết quả thực tế và người kiểm tra; ghi rõ lỗi hoặc giới hạn còn lại. Các phần chưa được kiểm tra phải giữ trạng thái **chờ xác minh**.

## 1. Xác thực người dùng và quản lý phiên

**Yêu cầu:**

Đăng ký, đăng nhập; bảo vệ mật khẩu phía server bằng băm và kỹ thuật hỗ trợ; quản lý phiên bằng token bảo mật. Đối chiếu [README §2.1](../README.md#21-xác-thực-người-dùng).

**Đã có:**

Nhật đã đưa vào source AUTH, password hashing, JWT, logout/thu hồi và các test AUTH trong `706d8de`; `5ed7056` mở rộng AUTH phục vụ gói khóa. Bằng chứng: [auth](../project_02_source/src/auth/), [auth_routes.cpp](../project_02_source/src/server/auth_routes.cpp), [test AUTH](../project_02_test/README.md).

**Phụ trách đề xuất:**

Nhật; Phong kiểm tra chéo.

**Việc còn lại:**

- [ ] Chạy lại đăng ký, đăng nhập, sai thông tin, token hết hạn/sửa/thu hồi; lưu lệnh, phiên bản và kết quả.
- [ ] Kiểm tra xác thực và quyền trên API ghi chú/chia sẻ thực tế; sửa lỗi được xác định và chạy lại test liên quan.
- [ ] Rà tương thích tài khoản/dữ liệu cũ sau thay đổi AUTH và schema; ghi rõ kết quả hoặc giới hạn.

**Tiêu chí hoàn thành:**

Luồng đúng chạy được, ca lỗi bị từ chối đúng như thiết kế đã thống nhất; có bằng chứng test và không còn lỗi chặn yêu cầu.

## 2. Mã hóa, giải mã và bảo vệ khóa ghi chú

**Yêu cầu:**

Dùng AES mã hóa tại client trước khi gửi, bảo vệ tính bí mật và toàn vẹn, giải mã ghi chú cá nhân/chia sẻ; đề định hướng mỗi ghi chú có khóa riêng. Đối chiếu [README §2.2](../README.md#22-mã-hóa-và-giải-mã-ghi-chú).

**Đã có:**

Nhật bổ sung AES-256-GCM/NSEC, bọc khóa và dẫn xuất khóa phía client trong `5ed7056`; có test crypto. Bằng chứng: [src/crypto](../project_02_source/src/crypto/), [crypto_unit_tests.cpp](../project_02_test/crypto_unit_tests.cpp).

**Phụ trách đề xuất:**

Hà; Phước kiểm tra chéo; Nhật hỗ trợ giải thích mã đã viết.

**Việc còn lại:**

- [ ] Chạy lại mã hóa/giải mã file tổng hợp, file nhị phân và file rỗng; so sánh file sau giải mã với bản gốc.
- [ ] Kiểm tra sai khóa và sửa bản mã, tag, nonce hoặc metadata; xác nhận xử lý file đầu ra khi giải mã thất bại.
- [ ] Rà đường đi và lưu trữ khóa, vòng đời khóa và khả năng mở lại ghi chú; ghi bằng chứng và giới hạn.
- [ ] Cùng Nhật và Phước đối chiếu cách PBKDF2/HKDF hiện tại với [đề xuất mật khẩu mở kho riêng và scrypt](DH_KEY_STORAGE.md); trình nhóm quyết định trước khi sửa thiết kế.

**Tiêu chí hoàn thành:**

File hợp lệ khôi phục đúng byte, sai khóa/dữ liệu bị sửa bị từ chối; có bằng chứng bảo vệ khóa theo phương án đã chốt và kết quả kiểm tra thực tế.

## 3. Mã hóa đầu cuối và trao đổi khóa

**Yêu cầu:**

Dùng Diffie–Hellman tạo khóa phiên cho ghi chú chia sẻ, hủy khóa phiên sau sử dụng và kiểm thử quá trình trao đổi/sử dụng khóa. Đối chiếu [README §2.3](../README.md#23-mã-hóa-đầu-cuối-và-trao-đổi-khóa).

**Đã có:**

Nhật thêm X25519 tạm thời, HKDF, bọc khóa và test trong `5ed7056`. Bằng chứng: [dh_session.cpp](../project_02_source/src/sharing/dh_session.cpp), [test crypto và đầu cuối](../project_02_test/README.md).

**Phụ trách đề xuất:**

Phước; Hà kiểm tra chéo; Nhật bàn giao cách triển khai.

**Việc còn lại:**

- [ ] Xác nhận với nhóm/giảng viên nếu cần rằng X25519 đáp ứng yêu cầu DH; ghi quyết định.
- [ ] Chạy lại test hai phía tạo khóa và bọc/mở khóa; kiểm tra sai người nhận/metadata và vòng đời dữ liệu khóa.
- [ ] Demo hai client, người gửi có thể offline khi người nhận mở và giải mã; so sánh nội dung sau giải mã.
- [ ] Rà xác minh danh tính public key, xử lý đổi khóa và chia sẻ cũ; trình các phương án chưa chốt.

**Tiêu chí hoàn thành:**

Phương án DH được xác nhận phù hợp; hai phía trao đổi và sử dụng khóa theo thiết kế, giải mã đúng và ca sai bị từ chối; có kết quả kiểm tra và giới hạn thực tế.

## 4. Quản lý ghi chú

**Yêu cầu:**

Có thao tác liệt kê ghi chú, hủy chia sẻ và xóa ghi chú. Upload/download và CLI là phần dự án dùng để vận hành luồng đã chọn. Đối chiếu [README §2.4](../README.md#24-quản-lý-ghi-chú).

**Đã có:**

Nhật thêm service/repository, route và CLI cho CRUD trong `5ed7056`. Bằng chứng: [src/notes](../project_02_source/src/notes/), [client_main.cpp](../project_02_source/src/client/client_main.cpp).

**Phụ trách đề xuất:**

Phong; Nhật kiểm tra chéo.

**Việc còn lại:**

- [ ] Thử upload/list/download/delete và hủy chia sẻ theo hướng dẫn trên dữ liệu tổng hợp; ghi lệnh/kết quả.
- [ ] Kiểm tra truy cập chéo, ID không tồn tại, restart và tác động của xóa ghi chú lên link.
- [ ] Rà đường dẫn lưu SQLite/blobs và khả năng dùng dữ liệu cũ; cập nhật hướng dẫn theo kết quả thực tế.

**Tiêu chí hoàn thành:**

Người dùng thực hiện được các thao tác bắt buộc, quyền và trạng thái sau restart/xóa được kiểm tra; có lệnh demo và kết quả.

## 5. Chia sẻ qua URL tạm thời

**Yêu cầu:**

Tạo URL duy nhất có thời hạn; server kiểm tra tính hợp lệ và từ chối truy cập khi hết hạn. Đối chiếu [README §2.5](../README.md#25-chia-sẻ-qua-url-tạm-thời).

**Đã có:**

Nhật thêm route/service/repository chia sẻ, thời hạn và thu hồi trong `5ed7056`. Bằng chứng: [share_service.cpp](../project_02_source/src/sharing/share_service.cpp), [share_routes.cpp](../project_02_source/src/server/share_routes.cpp).

**Phụ trách đề xuất:**

Phước; Hà kiểm tra chéo; Phong hỗ trợ CLI và lưu trữ.

**Việc còn lại:**

- [ ] Tạo/mở/liệt kê/thu hồi link; kiểm tra người nhận đúng/sai, link sai và quyền sở hữu.
- [ ] Kiểm tra trước, đúng và sau thời điểm hết hạn; kiểm tra thu hồi và restart bằng test hoặc demo có log.
- [ ] Kiểm tra tác động của xóa ghi chú và mô tả rõ quyền truy cập theo metadata của thiết kế nhóm.

**Tiêu chí hoàn thành:**

Link hợp lệ truy cập được theo thiết kế, link hết hạn/thu hồi hoặc truy cập sai bị từ chối; server thực thi kiểm tra, có bằng chứng. Thu hồi không lấy lại dữ liệu người nhận đã tải.

## 6. Kiểm thử và nghiệm thu toàn bộ

**Yêu cầu:**

Kiểm tra xác thực, mã hóa/giải mã và bảo vệ khóa, giới hạn thời gian, trao đổi khóa và mã hóa đầu cuối. Đối chiếu [README §4](../README.md#4-yêu-cầu-kiểm-thử).

**Đã có:**

4 bộ test trong [project_02_test](../project_02_test/); kết quả 38/38 là báo cáo từ commit của Nhật, chưa được xác nhận lại trong phiên này.

**Phụ trách đề xuất:**

Cả nhóm; Phong tổng hợp log, Phước theo dõi nghiệm thu.

**Việc còn lại:**

- [ ] Build trên môi trường thật, ghi phiên bản compiler, CMake, OpenSSL và các thư viện; chạy CTest và lưu kết quả cùng commit.
- [ ] Lập bảng đối chiếu từng yêu cầu với ca test, kết quả, người kiểm tra và lỗi; bổ sung kiểm tra những chỗ còn thiếu theo kết quả rà soát.
- [ ] Kiểm tra thủ công luồng hai client và làm lại từ gói giải nén sạch; dùng fixture nhỏ, tổng hợp.
- [ ] Ngày 26–27/12 tập trung debug, kiểm tra chéo và chạy lại test liên quan sau mỗi sửa.

**Tiêu chí hoàn thành:**

Có kết quả thực tế tái hiện được cho các nhóm trong đề; lỗi còn lại được ghi rõ và không bị trình bày thành kết quả đạt.

## 7. Báo cáo và đóng gói bài nộp

**Yêu cầu:**

Báo cáo PDF về tổng quan, thiết kế/kiến trúc, cài đặt, thách thức, kiểm thử và hướng cải tiến; ZIP chứa source, report và test theo bố cục đề. Đối chiếu [README §5 và §7](../README.md#5-yêu-cầu-báo-cáo).

**Đã có:**

[DOCX báo cáo](../project_02_report/23120037-23120068-23120074-23120154.docx) là bản editable; chưa suy ra nội dung hoàn chỉnh hoặc kết quả nghiệm thu từ sự tồn tại của tệp.

**Phụ trách đề xuất:**

Hà tổng hợp báo cáo; mỗi thành viên cung cấp bằng chứng phần mình; Phong chuẩn bị gói, Phước kiểm tra chéo và điều phối.

**Việc còn lại:**

- [ ] Điền và rà nội dung theo khung, mẫu Lab01 và bằng chứng thực tế; liệt kê phiên bản công cụ/thư viện thực sự dùng. Không chèn code/ảnh code hoặc bịa số liệu, đóng góp, kết quả, nguồn.
- [ ] Xuất PDF trong `project_02_report/`, kiểm tra bố cục, mục lục, số trang và nội dung khớp source/test.
- [ ] Tạo ZIP có `project_02_source/`, `project_02_report/`, `project_02_test/`; giải nén, build và demo lại; kiểm tra dữ liệu nhạy cảm và tên gói.
- [ ] Ngày 28–29/12 dự phòng kiểm tra bài nộp; xác nhận hạn chính thức, người nộp, đúng file và trạng thái nộp với nhóm.

**Tiêu chí hoàn thành:**

PDF và gói bài nộp đúng yêu cầu đã đối chiếu, người khác tái hiện được theo hướng dẫn; chỉ ghi đã nộp khi có xác nhận thực tế.

## Ưu tiên chung

Trước 26/12 ưu tiên xác nhận thiết kế còn mở, chạy lại baseline, kiểm tra lần lượt từng yêu cầu và chuẩn bị gói thử. Nếu một yêu cầu chưa đạt, Phước phân người hỗ trợ theo lỗi và điều chỉnh phạm vi công việc; không tự đánh dấu hoàn thành. Hai ngày debug và hai ngày dự phòng vẫn giữ nguyên, không thay thế việc kiểm tra trong lúc triển khai.
