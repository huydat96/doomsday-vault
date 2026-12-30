# Phiếu diễn tập Doomsday Vault v0.1.1 — Windows sạch, ngoại tuyến

**Trạng thái ban đầu của toàn bộ ca dưới đây: CHƯA CHẠY.**
Người thực hiện: chủ dự án hoặc người được ủy quyền. Dùng duy nhất dữ liệu giả.
Điền phiên bản Windows: __________  Ngày giờ: __________  Người thử: __________
SHA-256 EXE GUI/CLI đã đối chiếu độc lập: __________
ID gói thử: __________  Kết quả tổng: __________

## Chuẩn bị (không cần cài Go, Git, rclone hoặc SOPS)

- Dùng máy/VM Windows x64 sạch, ổ NTFS cục bộ, thư mục riêng tư với đủ dung lượng.
- Nhận bản thử nghiệm, SHA256SUMS qua kênh độc lập đã xác thực; kiểm tra bằng
  `Get-FileHash -Algorithm SHA256 -LiteralPath .\DoomsdayVault.exe` và
  `Get-FileHash -Algorithm SHA256 -LiteralPath .\dv-windows-amd64.exe`.
  Không bỏ qua lỗi hash; EXE chưa Authenticode nên không tắt bảo vệ Windows.
- Sao chép thư mục `vault/testdata/v010` nguyên vẹn từ bản bàn giao. Đây là
  gói giả đã tạo bằng binary v0.1.0 chính thức. File `pin.txt` có khóa công
  khai ký thử; đối chiếu với bản đã xác minh độc lập từ gói bàn giao, không
  lấy pin từ thư mục package trong trường hợp thật.
- Ngắt Ethernet, Wi‑Fi, VPN, không điều khiển từ xa. Xác minh máy không có
  kết nối mạng, giữ nguyên trạng thái đến hết diễn tập.

## Ca thử thao tác

| ID | Thao tác | Kết quả mong đợi | Trạng thái |
|---|---|---|---|
| W01 | Verify SHA-256, cold-launch hai EXE khi offline | Cả hai chạy không cần mạng, đăng nhập hay runtime bổ sung. CLI `version` = 0.1.1. | CHƯA CHẠY |
| W02 | GUI Tạo khóa, chọn lần lượt A, B, C, D; dùng các mật khẩu giả ASCII khác nhau ≥24 ký tự; chọn thư mục qua nút Chọn tệp… | Tạo đúng 4 tệp, hiển thị role + fingerprint + SHA-256; hai ô mật khẩu được xóa. | CHƯA CHẠY |
| W02a | Mở Tạo khóa, không chọn vai trò; nhập hai mật khẩu giả hợp lệ và đường dẫn A.wrap.json; thử Chọn tệp và Tạo khóa. Chọn C rồi quay về khôi phục và mở Tạo khóa lại. | Không chọn mặc định A; không mở hộp lưu hay tạo wrap khi chưa chọn. Khi mở lại, ô vai trò trở về lời nhắc, không giữ C. | CHƯA CHẠY |
| W03 | Tạo GUI với Unicode, ngắn dưới 12, 2 mật khẩu khác nhau, và đầu vào quá 1024 ký tự | Từ chối; không tạo tệp. | CHƯA CHẠY |
| W04 | Nhập mật khẩu giả ngắn 12–23 ký tự/lặp và chọn Không ở hộp cảnh báo | Có cảnh báo và không tạo tệp. | CHƯA CHẠY |
| W05 | Tạo lại cùng path; so SHA-256 tệp trước/sau | Không ghi đè, hash không đổi. | CHƯA CHẠY |
| W06 | `dv-windows-amd64.exe check-wrap --wrap "C:\Vault\A.wrap.json"` với từng khóa GUI, rồi mật khẩu sai | 4 lần thành công và khớp role, hai mã hash; mật khẩu sai bị từ chối. | CHƯA CHẠY |
| W07 | CLI enroll khóa giả mới tại thư mục khác; chạy lại với ký tự có dấu, đổi code page, thử stdin không tương tác | ASCII được nhận, ký tự ngoài ASCII và stdin không tương tác bị từ chối, không tạo tệp. | CHƯA CHẠY |
| W08 | CLI check-wrap từng wrap cố định v0.1.0 bằng mật khẩu thử trong README fixture (U+2022 bullet) | Cả 4 mở được; fingerprint/hash chính xác. | CHƯA CHẠY |
| W09 | GUI khôi phục gói v0.1.0 theo A, BC, CB, BD, DB, CD, DC, mỗi ca đích mới | Cả bảy đích có đúng 2 file và khớp SHA-256 với expected. | CHƯA CHẠY |
| W10 | Chỉ B/C/D, nhập trùng vai trò, sai mật khẩu, làm lại phiên | Không khôi phục khi chưa đủ hai vai trò khác nhau; phiên làm lại xóa trạng thái. | CHƯA CHẠY |
| W11 | Bản sao thử: đổi pin, thiếu/hỏng manifest, signature, COMPLETE, payload/wrap | Không cho khôi phục; không xuất đích hợp lệ. | CHƯA CHẠY |
| W12 | Khôi phục vào đích đã tồn tại, kể cả thư mục trống | Từ chối, đích không thay đổi. | CHƯA CHẠY |
| W13 | Bản gói thử lớn được duyệt riêng: hủy giữa chừng rồi thử lại | Không còn staging khi hủy bình thường; lần thử lại khớp hash. Trường hợp tắt máy cứng ghi riêng, không thử trên dữ liệu thật. | CHƯA CHẠY |

### Kiểm tra file đã khôi phục

Fixture có 2 file. Dùng PowerShell `Get-ChildItem -File -Force -Recurse`
để kiểm số file và `Get-FileHash -LiteralPath <đường dẫn> -Algorithm SHA256`
để so từng file với các dòng `expected/` của `SHA256SUMS` trong fixture.
Đường dẫn có Unicode: dùng `-LiteralPath` và kiểm tra đúng tên.
Mật khẩu thử: chỉ dùng mẫu công khai trong fixture hoặc mật khẩu giả khác
dành riêng cho diễn tập. Không lưu/log mật khẩu thật.

Ghi mỗi ca: ID, phiên bản EXE/hash, thời gian, bằng chứng hash hoặc thông báo
lỗi đã che thông tin cá nhân, ĐẠT / KHÔNG ĐẠT / CHƯA CHẠY / BLOCKED.
Không đánh dấu ĐẠT chỉ vì có file EXE hoặc vì cross-compile thành công.
