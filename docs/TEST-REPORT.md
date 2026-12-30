# Biên bản kỹ thuật Doomsday Vault v0.1.0

## Kiểm thử bổ sung trên Windows x64

Kiểm tra mã nguồn từ gói ZIP của Dot có SHA-256 `8df87d92572957f351921ae16b6ea7b30d92b2f546ef2c3941b5335f9e931b5c`. Biên dịch từ nguồn bằng Go 1.26.12 với `CGO_ENABLED=0`. Chỉ dùng dữ liệu giả.

| Hạng mục | Kết quả |
|---|---|
| Mã nguồn | `go mod verify`, `go vet -mod=readonly ./...` và `go test -count=1 -mod=readonly ./...` đạt. Biên dịch thành công GUI Windows x64 và CLI Linux amd64. SHA-256 của CLI Linux trùng bản Dot. |
| Khôi phục | A, BC/CB, BD/DB và CD/DC đều phục hồi đúng. Một người trong B/C/D, lặp vai trò hoặc sai mật khẩu đều không mở được. |
| Giao diện Windows | `TestWindowsRecovery` chạy với các ô nhập Win32 trong cửa sổ ẩn. Thử A và C rồi B, kiểm tra mật khẩu Unicode, xóa ô mật khẩu, nội dung tệp và đặt lại phiên. |
| Tương thích | `TestOfficialSOPSInterop` với SOPS CLI 3.13.0 đã từ chối B đơn lẻ và khôi phục bằng B+D. |
| Chép và đọc lại | Dùng rclone 1.76.0 với hai cấu hình local và mẫu có tệp 128 MiB. Xác minh bản đọc lại trước khi chép `COMPLETE`, sau đó xác minh lại cả gói. |
| Hủy và thử lại | Chạy riêng `TestOfflineFixture` trên bản đọc lại. Hủy giữa chừng đã dọn thư mục tạm và không tạo đích. Thử lại với C rồi B, SHA-256 của mọi tệp đều khớp. |

**Còn cần kiểm thử** bằng hai tài khoản Google Drive thật và thao tác thủ công với EXE trên máy Windows sạch đã ngắt mạng. Chưa thử trên N100, NAS hoặc với dữ liệu thật. Việc đọc lại qua rclone local chưa xác nhận quyền OAuth hay quyền Viewer.

## Biên bản gốc của Dot trên Linux

**Phạm vi:** cloud riêng của Dot, Linux amd64, chỉ dữ liệu giả. Nhánh cục bộ `dot/v0.1.0` dựa trên `bc5b8e0`; giấy phép MIT giữ nguyên. Không push, merge, tag, GitHub Release, sử dụng máy cá nhân hay hệ thống sản xuất.

## Bằng chứng đã chạy

| Ca nghiệm thu | Môi trường và bằng chứng |
|---|---|
| Pilot **32 MiB** với age + rclone | Chạy thật với hai cấu hình local tách biệt. SHA-256 trước/sau tải khớp, dữ liệu giải mã đúng, marker đặt sau readback. Đây là **mô phỏng vận chuyển Drive**, không phải kiểm thử quyền Google. Hash gốc và log trong [PILOT.md](PILOT.md). |
| Lõi khôi phục | Chạy thật trên Linux: A, BC/CB, BD/DB, CD/DC đều phục hồi cây file đúng SHA-256. B/C/D đơn lẻ, lặp vai trò, mật khẩu sai, pin sai, nhóm trùng người, phiên reset và khóa SOPS ngoài môi trường không mở được gói. |
| Tính toàn vẹn | Kiểm tra file mất/hỏng/tráo gói; thiếu/sai marker; ký sai; đường dẫn traversal, symlink, hardlink, FIFO, xung đột hoa-thường; không ghi đè thư mục đã có. |
| Tương thích SOPS | CLI SOPS upstream 3.13.0 chạy độc lập với JSON escrow của app: B đơn bị từ chối; B+D phục hồi T; age đọc được toàn bộ tar và khớp SHA-256. Binary CLI dùng cho test được kiểm SHA-256 theo manifest upstream. |
| Đầu-cuối qua CLI | Nhập passphrase qua PTY, đóng gói Git giả có commit thật, file Unicode và file 32 MiB, publish/reread qua rclone local, giải mã D→B. Tất cả file khớp SHA-256; Git HEAD khớp và `git fsck --full` PASS. Đã chạy cả bên trong namespace không có mạng. Hai cấu hình và hai đường dẫn reader/writer dùng cùng kho local, không chứng minh ACL độc lập. |
| Mất mạng thật | Linux network namespace chỉ có loopback; không route. Gói 128 MiB cùng thư mục/tệp Unicode và bộ .git giả. Hủy sau khi tệp lớn đã ghi một phần: không còn staging và không có đích. Thử lại C→B: mọi SHA-256 và kích thước khớp. |
| Build và kiểm tra phụ thuộc | Go 1.26.12 (checksum toolchain khớp danh mục Go), `go mod verify`, Go vet Linux/Windows đều đạt. Đã cập nhật các thư viện bị cảnh báo ở lần quét đầu. `govulncheck` ở bản cuối báo 0 theo đường gọi trên cả hai đích; còn 5 cảnh báo cấp package được import nhưng công cụ không thấy đường gọi. Đây không phải kiểm toán bảo mật độc lập. |
| Build Linux/Windows | Linux ELF x86-64 tĩnh; Windows PE32+ x86-64, Windows GUI subsystem. Cross-build/Windows go vet không tương đương chạy EXE trên Windows. Gói demo trong ZIP Windows đã được CLI bản cuối xác minh; chưa qua GUI. |

## Cổng chưa đạt

| Cổng | Trạng thái và bước tiếp theo |
|---|---|
| Drive thật: hai tài khoản, Google Authenticator/OAuth, Viewer đọc độc lập | **BLOCKED.** Cần thư mục Drive thử được duyệt, hai tài khoản và hai cấu hình OAuth cấp quyền riêng. Chạy pilot 32 MiB trước rồi thử publish gói có chữ ký. Không gửi mật khẩu/token qua chat. |
| Khôi phục trên Windows x64 sạch, thực sự offline | **CHƯA CHẠY.** Môi trường được cấp là Linux; không dùng máy cá nhân. Wine/Xvfb không khởi động do môi trường cloud chặn Unix socket. Có gói demo giả và bộ kiểm hash trong Windows ZIP để chạy các ca trong [runbook](RECOVERY.vi.md). |
| NAS, hiệu năng trên N100 8 GB / 256 GB, thử mất điện cứng | **CHƯA CHẠY.** Không truy cập phần cứng/sản xuất. Kết quả hủy giữa luồng trên Linux không phải kiểm thử mất điện. |
| Sẵn sàng sản xuất | **CHƯA.** Cần chốt hai cổng chính Drive/Windows, xác minh hiệu năng dung lượng thực và luyện quy trình với bản sao độc lập; không dùng làm bản backup duy nhất. |

## Bàn giao và tích hợp

- Source ZIP giữ đầy đủ mã, tests, tài liệu Việt/Anh và bản vá `.patch` áp trên `bc5b8e0`.
- Windows ZIP: `DoomsdayVault.exe`, SHA-256, giấy phép/thông báo bên thứ ba, runbook, và thư mục demo giả.
- Linux ZIP: `dv-linux-amd64`, SHA-256, giấy phép/thông báo bên thứ ba, script rclone, runbook. Có thể cần `chmod +x dv-linux-amd64` nếu công cụ giải nén không giữ quyền chạy.

```bash
git fetch origin
git switch -c review/doomsday-vault-v0.1.0 bc5b8e0
git am /path/to/doomsday-vault-v0.1.0.patch
git diff bc5b8e0 --stat
```

Bản vá gốc dành cho nhánh kiểm thử. Các thay đổi sau khi nhận bản vá được ghi trong lịch sử Git.

---

## Bổ sung 30/12/2026 — Đợt 0 và Đợt 1 (v0.1.1 candidate)

**Phạm vi thực hiện:** Cloud Linux amd64 riêng, kernel 6.18.64, Go 1.26.12,
CGO_ENABLED=0, GOAMD64=v1. Chỉ dùng dữ liệu và khóa giả. Base commit
`e368f9f7f9168d0e17aa1aff3ede9c3e5e0e6c45` được xác nhận trùng
`origin/main` và `v0.1.0^{}` khi clone. Không push, merge, tag, phát hành,
truy cập máy cá nhân, N100 hoặc Drive thật. Không đổi go.mod/go.sum,
`doomsday-vault/1`, tham số và cơ chế mật mã; `docs/FORMAT.md` giữ nguyên.

**Thông tin bổ sung từ chủ dự án (không phải kết quả do Dot chạy):**
Thử Google Drive thật ngày **17/12/2026** trên máy đóng gói mini Linux;
đẩy gói lên Drive, tải về bằng tài khoản chỉ xem, khôi phục đúng bằng A,
B+C, B+D, C+D, **do chủ dự án báo cáo, dữ liệu giả**.
Các mục lịch sử ở trên được giữ nguyên; Dot không lặp lại kiểm thử Drive
thật, không có thông tin biên nhận thực tế để xác minh độc lập ngày thử.

### Đợt 0 — baseline và fixture cố định

| Ca | Môi trường / bằng chứng | Trạng thái |
|---|---|---|
| Base commit, tag đã peel và main trùng | Git checkout cục bộ, đọc toàn bộ tài liệu, cmd, vault và scripts được yêu cầu. | ĐẠT |
| Go toolchain và binary gốc | SHA-256 Go 1.26.12 tải từ go.dev kiểm theo danh mục phát hành; binary Linux v0.1.0 khớp chính xác `35d836fafa6a2b0aaa1ceae57a99b4e53377d58a87db2f317729804e7df203e5`, lệnh version trả 0.1.0. | ĐẠT |
| Baseline go mod verify, go vet, go test | Linux: 5 nhóm test mặc định không skip, các ca quorum, lỗi dữ liệu, an toàn đường dẫn, khóa môi trường đều qua; 3 test tùy chọn chạy riêng dưới đây. Go test 6.078s. | ĐẠT |
| Baseline Windows vet và biên dịch test | Linux cross-target Windows amd64, không chạy EXE. | ĐẠT (chỉ vet/build) |
| Baseline SOPS độc lập | SOPS CLI upstream v3.13.0 kiểm checksum; B đơn bị từ chối, B+D phục hồi T và cây file khớp. | ĐẠT |
| Baseline pilot 32 MiB | age v1.3.1 và rclone 1.60.1-DEV local, hash trước/sau và marker khớp. Không phải OAuth/Viewer thật. | ĐẠT |
| Baseline CLI end-to-end | Binary phát hành v0.1.0 qua PTY; Git giả, Unicode, 32 MiB, rclone local, D→B, hash và git fsck. | ĐẠT |
| Baseline ngoại tuyến | Network namespace chỉ loopback, fixture 128 MiB; hủy giữa lúc ghi, dọn staging, chạy lại C→B; hash khớp. | ĐẠT |
| Tạo fixture bằng binary phát hành | Bốn wrap giả có mật khẩu Unicode; ID `a7bf8248f87fec3b62b1992f01938abc`; A/BC/CB/BD/DB/CD/DC đều khôi phục đúng hai file; giữ nguyên bytes, không lưu seed. | ĐẠT |
| Fixture cố định chạy với source Đợt 0 | `TestCompatibilityV010` chạy 15 ca, gồm 7 đường mở đúng, B/C/D đơn, BB/CC/DD, sai mật khẩu/pin; tất cả qua. Go test Đợt 0 8.910s. | ĐẠT |
| CI GitHub Actions | Workflow Linux/Windows quyền contents:read, không lưu credentials checkout, actions ghim SHA. Chưa push hoặc chạy runner GitHub. | CHƯA CHẠY |

### Đợt 1 — phần mềm v0.1.1 candidate

| Ca | Môi trường / bằng chứng | Trạng thái |
|---|---|---|
| Kiểm tra phụ thuộc và mã | Linux go mod verify, go vet, go test -count=1; 12 nhóm không skip, 2 nhóm tùy chọn chạy riêng. Go test 16.649s. | ĐẠT |
| Chính sách tạo khóa | TestNewPassphrasePolicy: ASCII 12/1024, 0x20/0x7e, từ chối ngắn/dài, dấu, Unicode tổ hợp, emoji, tab, LF, NUL, DEL; cảnh báo dưới 24 hoặc lặp. | ĐẠT |
| Tạo và tự kiểm tra wrap | TestCreateAndCheckWrap A/B/C/D, 4 recipient khác nhau; hash và fingerprint, sai mật khẩu, role tráo, không ghi đè, tranh chấp 2 lượt tạo chỉ 1 thắng, không dư tệp tạm bình thường. | ĐẠT |
| Wrap hỏng/thiếu | TestCheckWrapMalformed: trống, JSON hỏng, quá giới hạn, thư mục, thiếu. | ĐẠT |
| Wrap v0.1.0 | TestLegacyStandaloneWrap cả 4 vai trò, không chuẩn hóa/thay thế Unicode. | ĐẠT |
| Registry v0.1.0 dùng tạo gói mới | TestPackWithLegacyRegistry: 4 wrap cũ nguyên bytes, pack v1 không cần mật khẩu; A, BD mở đúng. | ĐẠT |
| Gói v0.1.0 qua CLI v0.1.1 thật | scripts/smoke-enrollment.py qua PTY, 7 tổ hợp A, BC/CB, BD/DB, CD/DC khởi động riêng, hash cây file khớp. | ĐẠT |
| CLI enroll/check-wrap thật | Cả 4 vai trò, role/fingerprint/SHA-256 khớp; sai mật khẩu, không ghi đè, non-ASCII, quá ngắn, nhập lại sai, cảnh báo yếu, 4 wrap Unicode cũ, từ chối stdin không tương tác. Không thấy mật khẩu giả trong output. | ĐẠT |
| Hồi quy mới | TestRecoveryMatrix, TestIntegrityAndInterruption, TestUnsafeArchives, TestDuplicateRecipientAndTamperedEnvelope, TestSOPSHasNoAmbientKeyAccess, SOPS CLI liên vận. | ĐẠT |
| CLI pack/publish/restore | Bản dựng mới, PTY, Git giả, file Unicode và 32 MiB, rclone local, D→B, hash và git fsck. Từ “independently” trong log script cũ chỉ là đường dẫn local tách biệt, không phải tài khoản độc lập. | ĐẠT |
| Hủy/khôi phục ngoại tuyến | scripts/offline-test.sh: fixture 128 MiB, Linux network namespace chỉ loopback; hủy giữa lúc ghi không tạo đích, C→B thử lại khớp hash. | ĐẠT |
| Build Linux amd64 | ELF x86-64 tĩnh, version 0.1.1. SHA-256 `6ca218a1291124f196a5705908546508a5bfb3c6b7c358ae5e1891f661c8ebb4`. | ĐẠT |
| Build GUI Windows amd64 | Cross-vet, PE32+ GUI; SHA-256 `3e8ac28041ee9c571ed9684fa7e236be4a398ee158132a8e2fa75494d15fd97a`. | ĐẠT (chỉ build/vet) |
| Build CLI Windows amd64 | Cross-vet, PE32+ console; SHA-256 `f4cc53980b9c64d7d9ab7eee9c246f31b9ae9c6f906273a07fb13cca083ccd0f`. | ĐẠT (chỉ build/vet) |
| Windows automated test | TestWindowsRecovery và TestWindowsEnrollment đã biên dịch thành test EXE; chưa thực thi trên Windows. Console Unicode/code page chưa thử runtime. | CHƯA CHẠY |
| Windows sạch đã ngắt mạng | Phiếu riêng [WINDOWS-OFFLINE-DRILL.vi.md](WINDOWS-OFFLINE-DRILL.vi.md); chủ dự án thực hiện. | CHƯA CHẠY |
| Google Drive thật, tài khoản hai phía | Dot không được cấp quyền truy cập trong đợt này; xem báo cáo chủ dự án 17/12 ở trên. | CHƯA CHẠY (Dot) |
| Bốn người thật, dữ liệu thật, hiệu năng N100, mất điện cứng | Ngoài phạm vi Đợt 0/1; không sử dụng dữ liệu thật. | CHƯA CHẠY |
| Chứng thực nguồn gốc, kiểm tra build tái lập, govulncheck mới | Hoãn Đợt 4, chưa chạy cho bản v0.1.1. | CHƯA CHẠY |

Không chuyển trạng thái build Windows thành nghiệm thu chạy thực tế.
Bản v0.1.1 chưa được phát hành và không nên dùng làm bản sao duy nhất.
Đợt 2–4 chưa thực hiện. Script publish cũ còn nguyên; tuyệt đối không đặt
OAuth Viewer trên máy đóng gói. Mức WRITER_READBACK và VIEWER_VERIFIED
sẽ được triển khai tách máy ở Đợt 2 sau khi duyệt.

### Lệnh kiểm thử và dựng

```bash
export GOTOOLCHAIN=local CGO_ENABLED=0 GOAMD64=v1 GOTELEMETRY=off
go mod download
go mod verify
go vet -mod=readonly ./...
go test -mod=readonly -count=1 -v ./...
DV_SOPS_CLI=/path/to/verified/sops go test -mod=readonly -count=1 -v -run '^TestOfficialSOPSInterop$' ./vault
GOOS=windows GOARCH=amd64 go vet -mod=readonly ./...
GOOS=windows GOARCH=amd64 go test -mod=readonly -c -o /tmp/dv-gui.test.exe ./cmd/DoomsdayVault
GOOS=windows GOARCH=amd64 go test -mod=readonly -c -o /tmp/dv-vault.test.exe ./vault
bash scripts/build.sh dist
python3 scripts/notices.py dist/THIRD-PARTY-NOTICES.txt
python3 scripts/smoke-enrollment.py dist/dv-linux-amd64
python3 scripts/smoke-cli.py dist/dv-linux-amd64
bash scripts/offline-test.sh
(cd dist && sha256sum -c SHA256SUMS)
```

Log đầy đủ và hai bản vá được bàn giao riêng; xác minh đúng commit nền
và áp Đợt 0 trước, Đợt 1 sau. Không dùng binary có hash sai.

## 30/12/2026 — Explicit enrollment role selection (candidate)

- Previous main commit `935be608ac25f7cd787b465a1ebf976dcfdf0e16`:
  [GitHub Actions run 52673187212](https://github.com/huydat96/doomsday-vault/actions/runs/52673187212)
  completed successfully on Ubuntu 24.04 and Windows Server 2025, including
  `go vet` and `go test`; Linux CLI enrollment smoke also passed.
  This is not the clean offline Windows drill.
- The updated enrollment view uses an invalid prompt at index zero; A/B/C/D
  must be explicitly selected. Reopening enrollment resets the prompt.
  A typed A output path is not sufficient to create a master key.
  No changes to the cryptographic format, recovery policy or dependencies.

| Case | Result | Status |
|---|---|---|
| Linux Go 1.26.12 | mod verify, vet, test (11 test groups; optional offline/export/SOPS tests skipped), all 15 fixed compatibility cases | ĐẠT |
| Linux CLI smoke | All four roles, invalid inputs, seven historical package recovery orders | ĐẠT |
| Windows amd64 | Cross-vet, GUI test compiled, GUI and console binaries built; all output SHA-256 checked | ĐẠT (build/vet only) |
| New GUI regression | No selected role / typed A output blocked, mismatched path rejected, explicit role mapping and reset: compiled, not executed on Windows for this candidate | CHƯA CHẠY |
| Windows clean offline, W02a | Manual acceptance required; see updated drill sheet | CHƯA CHẠY |

The prior published tag remains unchanged. No new release or real data was used.
