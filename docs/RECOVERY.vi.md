# Khôi phục ngoại tuyến trên Windows sạch

Dùng tài liệu này được ngay cả khi máy backup Linux, mạng nội bộ và các dịch vụ công ty đều không còn. **Chỉ dùng bản này với dữ liệu giả cho đến khi hoàn thành bài diễn tập Windows và Drive trong báo cáo nghiệm thu.**

## Cất sẵn ở hai nơi độc lập

1. Bản portable `DoomsdayVault.exe`, SHA-256 của chính tệp EXE nhận qua kênh tin cậy khác với thư mục backup, và hướng dẫn này. Đừng chỉ cất cả ba trong Drive.
2. Khóa công khai Ed25519 dùng xác minh gói: 64 ký tự hex, lấy từ lần đăng ký signer hoặc bản lưu tin cậy; không lấy từ cạnh gói tải.
3. Danh mục backup gồm ID, thời điểm và vị trí. Bố trí bốn người giữ bốn mật khẩu mạnh riêng biệt; không ghi mật khẩu vào danh mục, Drive, chat hay ảnh chụp. Đảm bảo còn đủ người và có phương án truy cập Drive (bao gồm MFA/recovery của Google) khi mất hạ tầng.

## Khi cần khôi phục

1. Trên máy tải được Drive, đăng nhập tài khoản đã cấp quyền, hoàn tất Google Authenticator nếu được yêu cầu. Tải **trọn thư mục gói**: manifest, chữ ký, bốn `*.wrap.json`, `recovery.sops.json`, `payload.tar.gz.age`, và `COMPLETE`. Nếu Drive tạo ZIP, giải nén ZIP vận chuyển để lấy thư mục trên. Không giải nén `payload.tar.gz.age` bằng công cụ khác.
2. Chép thư mục gói, EXE và khóa công khai tin cậy vào máy Windows x64 sạch. Dùng ổ NTFS nội bộ được bảo vệ, đủ dung lượng cho cả gói và dữ liệu đã giải nén. Ví dụ dùng `D:\Vault\pkg`, đích `D:\Vault\restored`. `D:\Vault` phải có sẵn; `restored` **chưa được tồn tại**. Dùng đường dẫn ngắn cho bản 0.1.0.
3. Kiểm tra tệp EXE trong PowerShell:

   ```powershell
   Get-FileHash -Algorithm SHA256 -LiteralPath 'D:\Vault\DoomsdayVault.exe'
   ```

   So sánh **toàn bộ 64 ký tự** với hash đã nhận qua kênh tin cậy. Không chạy khi chưa đối chiếu hoặc không khớp. Đây không phải chữ ký Authenticode.
4. Khi diễn tập ngoại tuyến, ngắt Wi-Fi và Ethernet trước khi mở ứng dụng. Nếu hai người ở xa nhau, có thể dùng UltraViewer trên cùng máy phục hồi đáng tin cậy. Xác minh người tham gia và máy đích, lần lượt gõ vào ô mật khẩu, không gửi qua chat hay clipboard. Người kiểm soát máy đích có thể ghi lại dữ liệu nhập. Đóng phiên điều khiển sau khi nhập. Ghi nhận ca từ xa riêng với ca ngoại tuyến.
5. Mở EXE, nhập đường dẫn gói và khóa công khai. Nhấn **Xác minh**. Chờ ứng dụng xác minh chữ ký, kết thúc gói và toàn bộ SHA-256. Đối chiếu ID ứng dụng hiển thị với danh mục tin cậy. CLI `verify` cũng có thể kiểm tra ID trên máy Linux sạch. Không nhập mật khẩu cho gói lỗi hoặc gói ngoài danh mục.
6. Chọn **A** và nhập mật khẩu A, hoặc chọn một trong **B/C/D** rồi để người thứ hai chọn đúng vai trò khác và nhập mật khẩu của họ trên cùng máy. Không nhập lặp, không nói mật khẩu qua cuộc gọi. Đợi trạng thái cho phép khôi phục.
7. Nhập đích mới và nhấn **Khôi phục**. Chỉ sử dụng dữ liệu sau thông báo thành công. So sánh các SHA-256 của bộ mẫu với bản tham chiếu độc lập và thực hiện kiểm tra nghiệp vụ. Với Git chạy `git fsck --full` trên môi trường riêng có Git; Git không cần cài cho việc giải mã.
8. Nếu hủy, lỗi hoặc tắt máy: không dùng dữ liệu dở dang. Sau khi chắc chắn ứng dụng đã tắt, kiểm tra thư mục cha, cách ly hoặc dọn `.dv-restore-*` có thể còn plaintext. Không tự tạo marker. Tải lại cả gói vào thư mục sạch và thử với đường dẫn đích khác.

Nếu A không còn, cần **hai** trong B/C/D. Nếu không đủ, lấy bản dự phòng quản lý độc lập; không có luồng bypass. Xem [SECURITY.md](../SECURITY.md) để thay khóa và xử lý sự cố.

## Nghiệm thu trên Windows sạch

- Chỉ chuyển file giả. Xác minh đúng SHA-256 EXE, sau đó ngắt mạng, xác nhận không có adapter online và không cài runtime hay CLI phụ trợ.
- Thử A, BC/CB, BD/DB, CD/DC. Mỗi lượt dùng đích mới, đối chiếu toàn bộ cây file bằng SHA-256. Thử từng người đơn, nhập lặp, sai mật khẩu, gói thiếu/hỏng/tráo và đích đã tồn tại; không ca nào được ghi đè hay cho dữ liệu thành công.
- Hủy giữa lượt lớn rồi khôi phục lại. Ghi phiên bản Windows, hash EXE, ID gói, trạng thái mạng, kết quả và người đối chiếu; không ghi mật khẩu, token hoặc ảnh chụp lúc nhập.
