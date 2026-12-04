# Kế hoạch thực hiện Lab02 trong 2 tuần

Cập nhật ngày **04/12/2026** sau khi đối chiếu Git và mã nguồn. Khung thực hiện nội bộ giữ nguyên **02–16/12/2026**; mốc 16/12 chưa được coi là hạn nộp môn học. Lịch còn lại được phân bổ theo ngày cụ thể từ 05–16/12.

## 1. Hiện trạng và nguyên tắc ghi nhận

- Commit **706d8de**, tác giả **chauvsnhat**, đã thêm AUTH-01/AUTH-02, nền tảng APP-01, thư viện nhúng và bộ test ban đầu. Theo xác nhận của người dùng, ghi phần này cho **Nhật**, không ghi cho Hà hoặc Phong theo phân công dự kiến trước đây.
- Commit **36e6cf0** của **Phước** cập nhật quy tắc, gitignore và thiết kế.
- Source có **14 unit test + 6 integration test**. Tài liệu ghi 20/20 PASS; phiên rà soát 04/12 chưa chạy lại do thiếu toolchain trên máy hiện tại.
- CRYPT-01/02, APP-02 và SHARE-01/02 mới có interface, schema hoặc thiết kế; chưa có luồng ghi chú mã hóa/chia sẻ hoàn chỉnh.
- Các việc ghi trong lịch phía dưới là **đầu ra cần đạt**, không phải thành tích đã hoàn thành. Xem [STATUS.md](STATUS.md) để tra bằng chứng.

Baseline: **C++17, CLI, Windows/MSYS2 UCRT64, CMake, OpenSSL**, HTTP/JSON và SQLite. Source hiện dùng bộ chạy test nội bộ với CTest. Không tự mang giới hạn C++14 hoặc số học 512 bit của Lab01 sang Lab02.

## 2. Phân công điều chỉnh

| Thành viên | MSSV | Phụ trách hiện tại | Phần đã có bằng chứng | Người dự phòng |
| --- | --- | --- | --- | --- |
| Lê Nguyễn Minh Nhật | 23120068 | AUTH, access control; bàn giao scaffold/build/API; hỗ trợ tích hợp và regression. | AUTH, scaffold, storage nền và test trong commit 706d8de. | Phong |
| Nguyễn Thanh Khánh Hà | 23120037 | CRYPT-01/02: AES phía client, khóa từng ghi chú, bọc/mở khóa, vòng đời khóa; tổng hợp báo cáo. | Chưa ghi nhận commit của Hà trong ngày 04/12; các việc CRYPT là phân công mới. | Phước |
| Nguyễn Thanh Phong | 23120154 | APP-02: lưu và quản lý ghi chú, route HTTP, CLI; điều phối ghép ứng dụng, hướng dẫn và đóng gói. | Nền tảng APP-01 đã có trong commit của Nhật; không tính lại là phần Phong đã thực hiện. | Nhật |
| Nguyễn Văn Phước | 23120074 | SHARE-01/02: DH, khóa phiên, chia sẻ đích danh, URL có hạn và thu hồi; rà soát thiết kế chung. | Commit 36e6cf0 và các quyết định/đầu ra đã xác minh trong phiên với Agent. | Hà |

Mỗi người bàn giao **code + test + lệnh chạy/log + nội dung báo cáo tương ứng**. Người điều phối không nhận thay đóng góp của tác giả. Bảng đóng góp cuối chỉ ghi việc thực tế và commit/bằng chứng, không chép nguyên kế hoạch.

Nhật–Phong kiểm tra chéo nền tảng/AUTH/CRUD; Hà–Phước kiểm tra chéo mã hóa/khóa/chia sẻ. Người dự phòng phải đọc và tự chạy được phần bàn giao.

## 3. Task, phụ thuộc và hạn bàn giao

| Task | Người chính | Hiện trạng ngày 04/12 | Việc còn lại và tiêu chí nghiệm thu | Mốc |
| --- | --- | --- | --- | --- |
| APP-01 | Nhật | Có CMake, server, API client, SQLite, CLI AUTH và hợp đồng lỗi. | Chạy lại trên toolchain thật; bàn giao log/version và điểm cắm module cho Phong/Hà/Phước. | 05/12 |
| AUTH-01 | Nhật | Có đăng ký/đăng nhập, hash/salt/pepper và test. | Tái xác nhận baseline; sửa lỗi nếu phát hiện; không tự ghi 100% chỉ từ tài liệu PASS. | Baseline 05/12; bảo trì đến 13/12 |
| AUTH-02 | Nhật | Có JWT, logout/thu hồi, kiểm tra chủ sở hữu và test. | Ghép quyền vào note/share API thật, kiểm tra truy cập chéo và regression. | Baseline 05/12; tích hợp 10/12 |
| CRYPT-01 | Hà | Mới có interface INoteCryptoEngine. | AES-256-GCM và định dạng dữ liệu; giải mã đúng byte; sai khóa/bản mã sửa phải thất bại, không xuất file rõ lỗi. | 07/12 |
| CRYPT-02 | Hà | Thiết kế, chưa có cài đặt. | Sau khi xác nhận giao thức: sinh/bọc/mở note key, bảo vệ khóa cá nhân; đăng nhập lại lấy khóa theo phạm vi đã chốt. | 08/12 |
| APP-02 | Phong | Có schema/kiểu metadata, chưa có CRUD/CLI ghi chú. | Upload/list/download/delete; đúng quyền sở hữu; dữ liệu qua restart; ghép CRYPT-01/02. | 08/12 |
| SHARE-01 | Phước | Có kiểu dữ liệu, chưa có DH/HKDF. | Sau khi chốt DH: hai phía độc lập tạo/sử dụng khóa phiên, bọc note key, xử lý lỗi và kết thúc vòng đời khóa. | 08/12 |
| SHARE-02 | Phước | Có bảng share_links, chưa có nghiệp vụ. | Ghép SHARE-01, APP-02, AUTH-02, CRYPT-02; link đúng người nhận, hết hạn/thu hồi/xóa/restart hoạt động đúng. | 10/12 |
| INTEGRATION | Phong điều phối | Mới có test tích hợp AUTH. | Hai client chạy đủ từ đăng ký đến chia sẻ/giải mã; không dùng dữ liệu giả lập thay module thật ở bản nghiệm thu. | 10/12 |
| VALIDATION | Cả nhóm | Chưa có test crypto/note/share. | Chạy bộ bắt buộc, kiểm tra chéo, log lỗi/cách tái hiện; xác nhận bản giải nén sạch. | 13/12 |
| REPORT | Hà tổng hợp | Có DOCX khung báo cáo. | Mỗi người viết đúng phần mình; đủ mục theo đề; PDF giữ format, mục lục/số trang đúng, không chèn code. | 14/12 |
| PACKAGE | Phong; Phước kiểm tra chéo | Có cấu trúc thư mục nộp. | ZIP gồm source/report/test; người khác giải nén, build và demo theo tài liệu. | 15/12; dự phòng 16/12 |

CRYPT-01 có thể phát triển độc lập theo interface đã thống nhất. CRYPT-02 và SHARE-01 không được triển khai trên các lựa chọn thuật toán/giao thức chưa xác nhận. APP-02 có thể dựng CRUD với fixture bản mã khi chờ Hà, nhưng chỉ nghiệm thu sau khi ghép mã hóa thật.

## 4. Các điểm phải làm rõ trước khi ghép module

Đối chiếu [DESIGN.md](DESIGN.md) với [API/source hiện tại](ARCHITECTURE_AND_API.md), hoàn thành quyết định hoặc nêu câu hỏi cụ thể trong **05/12**:

| Điểm cần chốt | Người chuẩn bị | Đầu ra |
| --- | --- | --- |
| Hợp đồng endpoint/executable | Nhật + Phong | Đối chiếu source /api/v1 và note_cli với tên trong thiết kế; ghi một hợp đồng dùng chung trước khi mở rộng. |
| Lưu bản mã | Phong + Hà | Source có BLOB trong SQLite, thiết kế mô tả thư mục blobs; cần xác nhận cách dùng trước khi viết storage. |
| Metadata bọc khóa | Hà + Nhật + Phong | Schema/API cho kdf_salt, note key đã bọc, khóa DH công khai/khóa riêng đã bọc; xác định ai tạo và ai đọc. |
| Tách xác thực và master key | Hà + Nhật | Làm rõ dữ liệu server nhận và cách bảo vệ khóa client; không coi salt/ngữ cảnh khác nhau là đủ để chứng minh server không tái tạo được khóa. |
| DH và KDF phía client | Phước + Hà | Đề xuất cụ thể để người dùng/nhóm xác nhận; AUTH server dùng PBKDF2 không tự quyết định KDF master key. |
| Metadata chia sẻ đích danh | Phước + Phong | Người nhận, public key tạm thời, salt, wrapped note key, thời hạn và thu hồi; schema hiện tại chưa đủ. |
| Môi trường nghiệm thu | Nhật + Phước | Log thật của compiler, CMake, OpenSSL; đối chiếu số phiên bản trong tài liệu. |

Kịch bản mục tiêu trong thiết kế: người nhận có tài khoản, không cần người gửi online cùng lúc; thời gian dùng UTC Unix epoch giây, hết hạn tại now >= expires_at. Chưa coi kịch bản này là chức năng đã chạy.

Khi thiếu thông tin hoặc có mâu thuẫn, hỏi lại ngay trước khi cài/viết phần liên quan. Không tự sửa thiết kế bằng cách chọn ngầm một phương án.

## 5. Lịch còn lại từ 05 đến 10 tháng 12

| Ngày | Nhật | Hà | Phong | Phước | Đầu ra chung |
| --- | --- | --- | --- | --- | --- |
| 05/12 | Chạy lại AUTH/scaffold, lưu log; bàn giao API/schema và build. | Đọc interface crypto; chuẩn bị câu hỏi KDF/master key và metadata khóa. | Đối chiếu storage/API; đề xuất migration và CLI ghi chú. | Chuẩn bị lựa chọn DH, hợp đồng share; cùng nhóm chốt các điểm mở. | Baseline tái kiểm tra và quyết định tích hợp rõ ràng; phần chưa chốt có câu hỏi cụ thể. |
| 06/12 | Hỗ trợ schema/kiểm tra quyền, sửa lỗi baseline nếu có. | Cài AES-GCM và test roundtrip/tamper độc lập. | Dựng repository/service ghi chú và route upload/list với fixture. | Cài DH/HKDF sau xác nhận; test hai phía độc lập. | Các module có source đầu tiên và test riêng; không đổi giao thức âm thầm. |
| 07/12 | Rà AUTH trên note routes, kiểm tra access control. | Nghiệm thu CRYPT-01; cài bọc/mở note key theo thiết kế đã xác nhận. | Hoàn thiện download/delete, CLI và ghép API crypto. | Hoàn thiện bọc khóa chia sẻ, metadata và test lỗi khóa/thông điệp. | AES đạt; CRUD và luồng chia sẻ độc lập có thể ghép. |
| 08/12 | Chạy regression AUTH và hỗ trợ lỗi ghép client. | Hoàn thiện CRYPT-02; kiểm tra lấy lại khóa khi mở lại client. | Hoàn thiện APP-02, demo luồng ghi chú cá nhân. | Nghiệm thu SHARE-01; dựng route tạo/mở/thu hồi link. | M1: ghi chú cá nhân chạy đủ; khóa và DH có test theo phạm vi đã chốt. |
| 09/12 | Kiểm tra đúng người nhận/chủ sở hữu ở share routes. | Ghép mở wrapped note key ở client nhận, kiểm tra giải mã file. | Ghép CLI chia sẻ; xử lý xóa ghi chú có link và restart. | Hoàn thiện kiểm tra hết hạn/thu hồi; ghép toàn bộ SHARE-02. | Hai client dùng module thật; lỗi tích hợp có người nhận sửa. |
| 10/12 | Regression token, tài khoản và truy cập chéo. | Rà dữ liệu rõ/khóa không xuất hiện ở server, sửa lỗi crypto. | Điều phối demo đầy đủ, ghi lệnh và đầu ra thực tế. | Nghiệm thu SHARE-02; test đúng/sau hạn, thu hồi và người nhận sai. | M2: đủ luồng bắt buộc; khóa phạm vi tính năng. |

## 6. Lịch kiểm thử và bàn giao từ 11 đến 16 tháng 12

| Ngày | Nhật | Hà | Phong | Phước | Đầu ra chung |
| --- | --- | --- | --- | --- | --- |
| 11/12 | Test AUTH sau tích hợp, kiểm tra chéo CRUD của Phong. | Test file rỗng/theo chính sách, file nhị phân, sai khóa và bản mã bị sửa. | Test storage/restart, đường dẫn lỗi, thao tác CLI và quyền sở hữu. | Test URL sửa đổi, ranh giới hết hạn, thu hồi và vòng đời khóa phiên. | Có ma trận test, log và lỗi cần sửa; bắt đầu hoàn thiện nội dung báo cáo. |
| 12/12 | Sửa lỗi auth/nền tảng; gửi phần báo cáo và lệnh thực tế. | Sửa lỗi crypto; tổng hợp DOCX và yêu cầu minh chứng còn thiếu. | Sửa lỗi CRUD/tích hợp, cập nhật hướng dẫn build/run/test. | Sửa lỗi chia sẻ; gửi sơ đồ và kết quả kiểm thử. | Mỗi người có nội dung kỹ thuật và bằng chứng đúng module. |
| 13/12 | Tự build/chạy từ bản sạch, kiểm tra chéo hướng dẫn/CLI. | Tự kiểm tra DH/link của Phước; rà nội dung mật mã. | Tự kiểm tra AUTH của Nhật; thử đóng gói trên thư mục mới. | Tự kiểm tra AES/khóa của Hà; đối chiếu checklist yêu cầu. | M3: kiểm tra chéo xong; không còn lỗi chặn luồng bắt buộc. |
| 14/12 | Rà mô tả AUTH, cấu hình, kết quả test và giới hạn. | Ghép bản cuối, rà format, cập nhật mục lục và xuất PDF. | Rà lệnh build/run và môi trường; xác nhận cấu trúc ZIP. | Rà DH/URL, sơ đồ, tính đúng của kết quả và bảng đóng góp. | M4: PDF đầy đủ, đúng format và khớp source/test. |
| 15/12 | Chạy regression trên source đóng gói. | Rà PDF cuối; xác nhận không có code/số liệu thiếu căn cứ. | Tạo ZIP thử, giải nén và làm lại đúng hướng dẫn. | Demo hai client, hết hạn/thu hồi; kiểm tra chéo ZIP. | M5: bản sẵn sàng nộp; nhóm chốt người nộp và người kiểm tra. |
| 16/12 | Hỗ trợ sửa lỗi đã xác định và chạy lại test liên quan. | Chỉnh báo cáo nếu có sửa cuối có bằng chứng. | Đóng gói bản cuối, bàn giao cho người nộp được chọn. | Kiểm tra bản cuối, đối chiếu hạn và trạng thái nộp cùng người được chọn. | Dự phòng sự cố; nếu nộp, lưu xác nhận thực tế. |

Nếu đến hết 08/12 chưa đạt M1 hoặc đến 10/12 chưa có M2, ưu tiên luồng bắt buộc và người dự phòng hỗ trợ ngay. Không làm thêm giao diện đẹp, link một lần, giới hạn lượt tải hay tự xóa dữ liệu trong lúc luồng cơ bản còn lỗi.

## 7. Phân công kiểm thử

| Nhóm test | Người chính | Kiểm tra chéo | Ca nghiệm thu chính |
| --- | --- | --- | --- |
| Tài khoản, JWT, quyền | Nhật | Phong | Đăng ký trùng/sai đầu vào; đăng nhập sai; token sửa/hết hạn/thu hồi; truy cập chéo ghi chú và share thật. |
| AES và khóa cá nhân | Hà | Phước | File khôi phục trùng byte; sai khóa/tamper/AAD bị từ chối; vòng đời khóa; mở lại client theo thiết kế. |
| CRUD, storage, CLI | Phong | Nhật | Upload/list/download/delete; ID sai; quyền sở hữu; restart; xóa ghi chú ảnh hưởng link. |
| DH và link tạm thời | Phước | Hà | Hai client; đúng người nhận; trước/đúng/sau hạn; thu hồi; restart; xử lý metadata sai. |
| Luồng tổng thể/ZIP | Phong điều phối | Cả nhóm | Làm lại từ thư mục giải nén sạch với cấu hình, source, test và tài liệu được giao. |

Test mới đặt trong project_02_test/ và tích hợp CTest. Ghi lệnh, môi trường/phiên bản, kết quả mong đợi/thực tế, mã thoát và commit đang kiểm tra. Không coi cùng bí mật DH là bằng chứng toàn bộ luồng chia sẻ đúng; phải kiểm tra file nhận và các trường hợp bị từ chối.

Hết hạn/thu hồi ngăn lần truy cập tiếp từ server; không thu lại được bản rõ người nhận đã tải và giải mã.

## 8. Phân công nội dung báo cáo

Chỉ sửa [DOCX trong project_02_report/](../project_02_report/23120037-23120068-23120074-23120154.docx). Kế hoạch này chưa sửa báo cáo.

| Người | Nội dung theo khung báo cáo | Hạn |
| --- | --- | --- |
| Nhật | 3.1–3.2, 6.2; AUTH, scaffold/build đã làm; cung cấp kiến trúc nền, test và phiên bản thực tế cho Phong/Hà. | Nháp 11/12; hoàn thiện 12/12. |
| Hà | 2.4, 3.3–3.4, 6.3; quản lý khóa/AES; tổng hợp mục 1 và biên tập DOCX/PDF. | Nháp 11/12; nội dung 12/12; PDF 14/12. |
| Phong | 2.1–2.3, sơ đồ 2.5, 3.6, mục 4, 6.1; phân biệt scaffold của Nhật với CRUD/tích hợp mình làm. | Nháp 11/12; hoàn thiện 12/12. |
| Phước | Sơ đồ chia sẻ 2.5; 3.5, 3.7, 6.4–6.5; mô tả DH, vòng đời link và các giới hạn thực tế. | Nháp 11/12; hoàn thiện 12/12. |
| Cả nhóm | 3.8 nếu có tối ưu đã đo; mục 5, 6.6–6.7, 7–10; Hà tổng hợp, từng tác giả xác nhận. | Xác nhận nội dung 13/12; bản cuối 15/12. |

Không chèn code/ảnh code. Không bịa chức năng, kết quả, số đo, phiên bản, đóng góp hoặc nguồn. Thiếu/sai thông tin thì hỏi ngay trước khi viết phần liên quan. Không chuyển kế hoạch hoặc kết quả Lab01 thành thành tích Lab02.

## 9. Phối hợp hằng ngày

- Cập nhật docs/logs/YYYY-MM-DD.md, đủ bốn thành viên; người khác chỉ ghi hoạt động có commit đã xác minh. Phước được ghi thêm quyết định và đầu ra phiên với Agent.
- Mỗi task bàn giao kèm commit, test/log, điểm cần người khác ghép và lỗi còn mở. Việc chưa commit ghi riêng là thay đổi đang chuẩn bị.
- Nhật bàn giao nền tảng; Phong điều phối thay đổi CMake, schema, server routing và CLI chung. Không để bốn người sửa các điểm ghép mà không trao đổi.
- Không chọn ngầm thuật toán hoặc thay đổi API/schema còn mâu thuẫn; hỏi lại trước phần phụ thuộc.
- Sau 10/12 tập trung sửa lỗi, kiểm thử, báo cáo và đóng gói. Chỉ đổi thiết kế khi cần giải quyết lỗi đã xác định và có xác nhận.

## 10. Checklist bài nộp

- [ ] Hạn thực tế trên trang môn học được kiểm tra; nhóm chọn người nộp và người kiểm tra.
- [ ] Source C++17 build được với cấu hình và phiên bản đã ghi; không kèm binary/build tạm.
- [ ] Đủ xác thực, mã hóa client, CRUD, DH và URL tạm thời; các giới hạn được mô tả đúng.
- [ ] Chạy lại test và luồng hai client trên source đóng gói; có log thực tế.
- [ ] Báo cáo PDF đúng format mẫu, đủ mục, không chứa code hoặc kết quả không có căn cứ.
- [ ] Thư mục project_02_report/ chỉ chứa báo cáo/tài liệu nộp phù hợp; tránh nhầm bản mẫu Lab01 là báo cáo cuối.
- [ ] Không đưa mật khẩu, token, private key, dữ liệu thật hoặc session thử nghiệm vào bài nộp.
- [ ] ZIP tên 23120037-23120068-23120074-23120154.zip; xác nhận thứ tự MSSV theo danh sách lớp.
- [ ] ZIP có project_02_source/, project_02_report/, project_02_test/; người khác giải nén và chạy lại được.
- [ ] Khi nộp, người nộp lưu xác nhận; người kiểm tra xác nhận đúng file và trạng thái.

Nguồn: [đề Lab02](Lab02.pdf), [hiện trạng source](STATUS.md) và xác nhận phân công trong phiên ngày 04/12/2026.
