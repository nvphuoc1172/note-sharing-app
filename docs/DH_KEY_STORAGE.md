# Đề xuất Diffie–Hellman và lưu trữ khóa

Ngày ghi nhận: **04/12/2026**. Phạm vi: SHARE-01/02 của Phước, phối hợp với CRYPT-01/02 của Hà, AUTH của Nhật và storage/API của Phong.

Tài liệu lưu phương án đã trao đổi và được người dùng yêu cầu ghi lại. Đây là **đề xuất để nhóm thống nhất**, chưa phải xác nhận tất cả lựa chọn kỹ thuật hoặc bằng chứng chức năng đã được cài đặt. Xem [hiện trạng](STATUS.md) và [thiết kế mục tiêu](DESIGN.md).

## 1. Mục tiêu và thuật toán đề xuất

DH là **Diffie–Hellman**: hai bên dùng khóa riêng của mình và khóa công khai của bên kia để tính cùng một bí mật chung, không truyền trực tiếp bí mật đó.

Đề xuất dùng **X25519**, một dạng Diffie–Hellman trên đường cong elliptic, được OpenSSL 3.x hỗ trợ. Cần xác nhận nhóm/giảng viên chấp nhận ECDH cho yêu cầu DH trong đề; chưa tự coi X25519 là lựa chọn cuối cùng. [OpenSSL X25519](https://docs.openssl.org/3.0/man7/EVP_PKEY-X25519/), [RFC 7748](https://www.rfc-editor.org/rfc/rfc7748.html).

Kịch bản cần hỗ trợ: người nhận có tài khoản; người gửi và người nhận không bắt buộc online cùng lúc. Vì vậy, người nhận cần một cặp khóa dài hạn có thể dùng để mở những chia sẻ được gửi khi họ offline.

## 2. Nơi lưu và vòng đời từng loại khóa

| Dữ liệu | Nơi lưu đề xuất | Quy tắc |
| --- | --- | --- |
| Khóa công khai dài hạn | Server, gắn với `user_id`, `key_id` và thuật toán. | Cho người gửi lấy khi chia sẻ; cần xác minh đúng chủ sở hữu. |
| Khóa riêng dài hạn | Server chỉ lưu bản đã mã hóa bằng AES-256-GCM tại client. | Client sinh khóa; không gửi hoặc ghi khóa riêng dạng rõ lên server. |
| `master_key` | Bộ nhớ client khi kho khóa đang được mở. | Không gửi server, không ghi vào session JSON hoặc log; xóa khỏi bộ nhớ khi kết thúc sử dụng. |
| Khóa riêng DH tạm thời của người gửi | Bộ nhớ client, sinh mới cho mỗi lần chia sẻ. | Xóa sau khi tính khóa phiên và bọc khóa ghi chú. |
| Khóa công khai DH tạm thời | Metadata chia sẻ trên server. | Người nhận cần dữ liệu này để tính lại bí mật chung. |
| Bí mật chung DH và khóa phiên | Bộ nhớ client của mỗi bên. | Không lưu database/file/log; xóa sau sử dụng. |
| Khóa từng ghi chú | Khi lưu bền vững, chỉ giữ dạng đã bọc. | Chủ sở hữu dùng khóa bảo vệ cá nhân; bản chia sẻ được bọc bằng khóa phiên. |

Việc xóa bộ nhớ phải bao gồm các bản sao do chương trình tạo ra; không diễn đạt là bảo đảm tuyệt đối mọi dấu vết đã biến mất khỏi hệ điều hành.

## 3. Bảo vệ khóa riêng và mật khẩu mở kho khóa

AUTH hiện gửi mật khẩu đăng nhập tới server. Nếu dùng chính mật khẩu đó để dẫn xuất `master_key`, server có thể dẫn xuất lại khóa khi có salt và tham số KDF. Chỉ đổi salt hoặc nhãn ngữ cảnh không giải quyết được vấn đề này.

Đề xuất giữ AUTH hiện có và bổ sung **mật khẩu mở kho khóa**, độc lập với mật khẩu đăng nhập:

1. Người dùng nhập mật khẩu mở kho khóa tại client; mật khẩu này không được gửi server.
2. Client dùng **scrypt**, salt ngẫu nhiên và các tham số đã thống nhất để dẫn xuất `master_key`.
3. Client dùng `master_key` mã hóa khóa riêng dài hạn bằng AES-256-GCM.
4. Server giữ bản mã, nonce, tag, salt và tham số KDF; không giữ mật khẩu mở kho hoặc `master_key`.
5. Khi đăng nhập lại hoặc dùng máy khác, client tải gói khóa đã mã hóa, nhận mật khẩu mở kho từ người dùng và mở khóa tại client.

Tham số chi phí scrypt cần đo trên máy demo trước khi chốt; tài liệu này không đặt giá trị mặc định chưa kiểm chứng. HKDF cho bí mật DH và scrypt cho mật khẩu có vai trò khác nhau. [OpenSSL scrypt](https://docs.openssl.org/3.0/man7/EVP_KDF-SCRYPT/), [OpenSSL HKDF](https://docs.openssl.org/3.0/man7/EVP_KDF-HKDF/).

**Đánh đổi:** người dùng phải nhớ thêm mật khẩu mở kho. Nếu quên mật khẩu này và không có bản sao phục hồi phù hợp, không thể mở các khóa đã mã hóa. Đặt lại mật khẩu đăng nhập không tự khôi phục khóa.

## 4. Metadata cần thống nhất với nhóm

Đây là danh sách dữ liệu đề xuất, chưa phải schema/API đã cài đặt:

- **Gói khóa người dùng:** `user_id`, `key_id`, thuật toán, phiên bản định dạng, khóa công khai, khóa riêng đã mã hóa, nonce, tag, tên KDF, salt và tham số KDF.
- **Gói chia sẻ:** ID ghi chú, người gửi/người nhận, `key_id` của người nhận, khóa công khai tạm thời của người gửi, salt HKDF, khóa ghi chú đã bọc, nonce/tag, phiên bản và thời hạn.
- Ràng buộc định danh và phiên bản vào ngữ cảnh dẫn xuất khóa/AAD theo một định dạng chung để phát hiện tráo đổi metadata. Chi tiết mã hóa trường và endpoint cần Hà, Phước, Nhật, Phong thống nhất trước khi triển khai.

## 5. Luồng chia sẻ đề xuất

1. Alice mở khóa ghi chú cá nhân tại client và lấy khóa công khai đã xác minh của Bob.
2. Alice tạo cặp khóa X25519 tạm thời, tính bí mật chung bằng khóa riêng tạm thời và khóa công khai của Bob.
3. Alice dùng HKDF-SHA256 với salt/ngữ cảnh chia sẻ để dẫn xuất khóa phiên, rồi dùng AES-256-GCM bọc khóa ghi chú.
4. Alice xóa khóa riêng tạm thời, bí mật chung, khóa phiên và các bản sao khóa ghi chú không còn cần thiết; gửi metadata cùng khóa đã bọc lên server.
5. Khi Bob mở link hợp lệ, server kiểm tra xác thực, người nhận, hết hạn và thu hồi trước khi trả bản mã/metadata.
6. Bob mở khóa riêng dài hạn tại client, kết hợp với khóa công khai tạm thời của Alice để tính cùng bí mật chung và dẫn xuất khóa phiên.
7. Bob mở khóa ghi chú, giải mã file, rồi xóa bí mật chung, khóa phiên và khóa ghi chú khỏi bộ nhớ khi kết thúc.

Luồng này bọc khóa ghi chú để chia sẻ; file vẫn dùng khóa AES riêng của ghi chú. Không gửi khóa giải mã dạng rõ trong URL.

## 6. Giới hạn và việc cần xác nhận

- **Danh tính khóa công khai:** server có thể cung cấp khóa thay thế nếu bị kiểm soát. Cần thống nhất cách xác minh, chẳng hạn so sánh fingerprint qua kênh riêng; chỉ nhận khóa từ server chưa chứng minh đó là khóa thật của Bob.
- **Khóa dài hạn bị lộ:** người có khóa riêng của Bob có thể giải mã các gói chia sẻ cũ mà họ đã lưu được. Xóa khóa tạm thời của Alice không đem lại khả năng bảo vệ toàn bộ lịch sử khi khóa dài hạn của Bob bị lộ.
- **Hết hạn/thu hồi:** chặn các lần tải tiếp theo từ server; không thu lại được bản rõ hoặc gói dữ liệu người nhận đã tải trước đó.
- **Cần nhóm chốt:** X25519 hay DH cổ điển; mật khẩu mở kho riêng; tham số scrypt; định dạng gói khóa/AAD; xác minh fingerprint; xử lý đổi khóa và các chia sẻ đang tồn tại.

Chưa thay đổi `DESIGN.md` thành thiết kế đã chốt, chưa sửa source/schema và chưa có kết quả kiểm thử cho phương án này.
