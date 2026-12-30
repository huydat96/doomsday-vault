//go:build windows

// DoomsdayVault is a native offline Windows front end. All I/O and
// cryptographic operations are implemented by the same core as the CLI.
package main

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"syscall"
	"unicode/utf16"
	"unicode/utf8"
	"unsafe"

	"github.com/huydat96/doomsday-vault/vault"
	"golang.org/x/sys/windows"
)

const (
	wmCommand = 0x0111
	wmClose   = 0x0010
	wmDestroy = 0x0002
	wmSetFont = 0x0030
	wmResult  = 0x8001

	wsChild           = 0x40000000
	wsVisible         = 0x10000000
	wsTabStop         = 0x00010000
	wsVScroll         = 0x00200000
	wsMain            = 0x00ca0000 // caption, system menu, minimize; fixed-size
	wsExClient        = 0x00000200
	esPassword        = 0x20
	esAutoHScroll     = 0x80
	emLimitText       = 0x00c5
	emEmptyUndoBuffer = 0x00cd
	cbAddString       = 0x0143
	cbGetCurSel       = 0x0147
	cbSetCurSel       = 0x014e

	idVerify      = 100
	idUnlock      = 101
	idRestore     = 102
	idReset       = 103
	idPackage     = 110
	idTrust       = 111
	idRole        = 112
	idPassword    = 113
	idDestination = 114
	idStatus      = 115
)

var (
	u32        = windows.NewLazySystemDLL("user32.dll")
	k32        = windows.NewLazySystemDLL("kernel32.dll")
	gdi32      = windows.NewLazySystemDLL("gdi32.dll")
	regCls     = u32.NewProc("RegisterClassExW")
	create     = u32.NewProc("CreateWindowExW")
	defWnd     = u32.NewProc("DefWindowProcW")
	show       = u32.NewProc("ShowWindow")
	getMsg     = u32.NewProc("GetMessageW")
	dlgMsg     = u32.NewProc("IsDialogMessageW")
	trans      = u32.NewProc("TranslateMessage")
	disp       = u32.NewProc("DispatchMessageW")
	post       = u32.NewProc("PostMessageW")
	quit       = u32.NewProc("PostQuitMessage")
	kill       = u32.NewProc("DestroyWindow")
	send       = u32.NewProc("SendMessageW")
	enable     = u32.NewProc("EnableWindow")
	setTxt     = u32.NewProc("SetWindowTextW")
	getTxt     = u32.NewProc("GetWindowTextW")
	focus      = u32.NewProc("SetFocus")
	loadC      = u32.NewProc("LoadCursorW")
	msgBox     = u32.NewProc("MessageBoxW")
	rect       = u32.NewProc("AdjustWindowRectEx")
	dpiOn      = u32.NewProc("SetProcessDPIAware")
	getDPI     = u32.NewProc("GetDpiForSystem")
	mod        = k32.NewProc("GetModuleHandleW")
	driveType  = k32.NewProc("GetDriveTypeW")
	createFont = gdi32.NewProc("CreateFontW")
	delObject  = gdi32.NewProc("DeleteObject")
)

type windowClass struct {
	size, style                              uint32
	callback                                 uintptr
	clsExtra, wndExtra                       int32
	instance, icon, cursor, background, menu uintptr
	name                                     *uint16
	smallIcon                                uintptr
}

type point struct{ x, y int32 }
type bounds struct{ left, top, right, bottom int32 }
type message struct {
	hwnd           uintptr
	msg            uint32
	wparam, lparam uintptr
	time           uint32
	pt             point
	private        uint32
}

type jobKind uint8

const (
	jobOpen jobKind = iota + 1
	jobUnlock
	jobRestore
	jobEnroll
)

type result struct {
	kind  jobKind
	v     *vault.Verified
	role  string
	ready bool
	err   error
	wrap  vault.WrapInfo
}

// The UI thread owns all app state. The worker temporarily borrows the
// verified session; commands that could touch it are disabled while busy.
// Only a job result crosses back to the UI thread.
type app struct {
	h, instance, font                                                                                                        uintptr
	dpi                                                                                                                      int
	pkg, trust, verify, role, pass, unlock, dest, restore, reset, status                                                     uintptr
	verified                                                                                                                 *vault.Verified
	accepted                                                                                                                 map[string]bool
	ready, busy, closing                                                                                                     bool
	cancel                                                                                                                   context.CancelFunc
	operation                                                                                                                jobKind
	result                                                                                                                   chan result
	controls                                                                                                                 []uintptr
	enrollmentControls                                                                                                       []uintptr
	enrollMode                                                                                                               bool
	enrollModeButton, enrollRole, enrollPass, enrollRepeat, enrollPath, enrollBrowse, enrollCreate, enrollBack, enrollStatus uintptr
}

var ui app

// Keep Go pointers passed through Win32 uintptr argument slots on the heap
// and alive for the duration of the call, including when lazy lookup allocates.
//
//go:uintptrescapes
func native(p *windows.LazyProc, args ...uintptr) (uintptr, uintptr, error) {
	return p.Call(args...)
}

func wide(s string) *uint16 {
	p, _ := syscall.UTF16PtrFromString(s)
	if p == nil {
		p, _ = syscall.UTF16PtrFromString(strings.ReplaceAll(s, "\x00", "\uFFFD"))
	}
	return p
}

func labelText(w uintptr, s string) {
	p := wide(s)
	native(setTxt, w, uintptr(unsafe.Pointer(p)))
}

func enabled(w uintptr, on bool) {
	if on {
		enable.Call(w, 1)
	} else {
		enable.Call(w, 0)
	}
}

func setFocus(w uintptr) { focus.Call(w) }

func getText(w uintptr, buf []uint16) int {
	n, _, _ := native(getTxt, w, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	runtime.KeepAlive(buf)
	if n >= uintptr(len(buf)) {
		return 0
	}
	return int(n)
}

func ordinaryText(w uintptr, max int) string {
	buf := make([]uint16, max+1)
	n := getText(w, buf)
	return syscall.UTF16ToString(buf[:n])
}

// Do not convert the password to an immutable Go string. Wipe the visible
// field and buffers we control; Windows/Go still cannot promise memory erasure.
func clearPassword(w uintptr) {
	labelText(w, "")
	native(send, w, emEmptyUndoBuffer, 0, 0)
}

func consumePassword(w uintptr) []byte {
	buf := make([]uint16, 1025)
	n := getText(w, buf)
	clearPassword(w)
	defer clear(buf)
	out := make([]byte, 0, n*3)
	for i := 0; i < n; i++ {
		r := rune(buf[i])
		if utf16.IsSurrogate(r) && i+1 < n {
			if decoded := utf16.DecodeRune(r, rune(buf[i+1])); decoded != unicodeReplacement {
				r = decoded
				i++
			}
		}
		out = utf8.AppendRune(out, r)
	}
	return out
}

const unicodeReplacement = '\uFFFD'

func (a *app) px(n int) int { return (n*a.dpi + 48) / 96 }

func (a *app) control(class, name string, style, ex uintptr, x, y, w, h int, id uintptr) uintptr {
	c, t := wide(class), wide(name)
	ctl, _, _ := native(create, ex, uintptr(unsafe.Pointer(c)), uintptr(unsafe.Pointer(t)),
		style|wsChild|wsVisible, uintptr(a.px(x)), uintptr(a.px(y)), uintptr(a.px(w)), uintptr(a.px(h)),
		a.h, id, a.instance, 0)
	if ctl == 0 {
		panic("Không tạo được bộ điều khiển Windows")
	}
	native(send, ctl, wmSetFont, a.font, 1)
	a.controls = append(a.controls, ctl)
	return ctl
}

func (a *app) initControls() {
	fontName := wide("Segoe UI")
	a.font, _, _ = native(createFont, uintptr(-a.px(16)), 0, 0, 0, 400, 0, 0, 0, 1, 0, 0, 5, 0,
		uintptr(unsafe.Pointer(fontName)))
	if a.font == 0 {
		obj := gdi32.NewProc("GetStockObject")
		stock, _, _ := obj.Call(17)
		a.font = stock
	}
	a.control("STATIC", "1. Xác minh gói với khóa công khai đã lưu độc lập.", 0, 0, 22, 17, 672, 24, 0)
	a.control("STATIC", "Thư mục gói", 0, 0, 22, 51, 128, 24, 0)
	a.pkg = a.control("EDIT", "", wsTabStop|esAutoHScroll, wsExClient, 150, 48, 540, 29, idPackage)
	a.control("STATIC", "Khóa tin cậy", 0, 0, 22, 88, 128, 24, 0)
	a.trust = a.control("EDIT", "", wsTabStop|esAutoHScroll, wsExClient, 150, 85, 540, 29, idTrust)
	a.control("STATIC", "Ed25519: 64 ký tự hex. Không dùng khóa lấy từ chính gói.", 0, 0, 150, 121, 440, 24, 0)
	a.verify = a.control("BUTTON", "Xác minh", wsTabStop, 0, 563, 117, 127, 33, idVerify)

	a.control("STATIC", "2. A nhập một lần, hoặc hai người khác nhau trong B/C/D nhập lần lượt.", 0, 0, 22, 170, 668, 26, 0)
	a.control("STATIC", "Nếu nhập từ xa, chỉ dùng máy và phiên điều khiển mà cả hai tin cậy.", 0, 0, 22, 197, 668, 25, 0)
	a.control("STATIC", "Vai trò / mật khẩu", 0, 0, 22, 238, 128, 26, 0)
	a.role = a.control("COMBOBOX", "", wsTabStop|wsVScroll|0x0003, 0, 150, 232, 77, 170, idRole)
	for _, role := range []string{"A", "B", "C", "D"} {
		p := wide(role)
		native(send, a.role, cbAddString, 0, uintptr(unsafe.Pointer(p)))
	}
	native(send, a.role, cbSetCurSel, 0, 0)
	a.pass = a.control("EDIT", "", wsTabStop|esAutoHScroll|esPassword, wsExClient, 240, 233, 310, 29, idPassword)
	a.unlock = a.control("BUTTON", "Mở khóa", wsTabStop, 0, 563, 232, 127, 33, idUnlock)

	a.control("STATIC", "3. Chọn một đường dẫn đích chưa tồn tại (thư mục cha phải có sẵn).", 0, 0, 22, 286, 668, 25, 0)
	a.control("STATIC", "Đường dẫn đích", 0, 0, 22, 323, 128, 25, 0)
	a.dest = a.control("EDIT", "", wsTabStop|esAutoHScroll, wsExClient, 150, 320, 540, 29, idDestination)
	a.restore = a.control("BUTTON", "Khôi phục", wsTabStop, 0, 563, 366, 127, 33, idRestore)
	a.enrollModeButton = a.control("BUTTON", "Tạo khóa", wsTabStop, 0, 22, 366, 127, 33, idEnrollMode)
	a.reset = a.control("BUTTON", "Làm lại", wsTabStop, 0, 426, 366, 127, 33, idReset)
	a.status = a.control("STATIC", "", 0, 0, 22, 420, 668, 76, idStatus)

	for _, ctl := range []uintptr{a.pkg, a.dest} {
		native(send, ctl, emLimitText, 32760, 0)
	}
	native(send, a.trust, emLimitText, 256, 0)
	native(send, a.pass, emLimitText, 1024, 0)
	a.initEnrollmentControls()
	a.update()
	a.setStatus("Chưa xác minh gói. Không cần mạng, OTP hay tài khoản sau khi tải gói.")
}

func (a *app) update() {
	ok := !a.busy && !a.closing
	opened := a.verified != nil
	enabled(a.enrollModeButton, ok && !opened && !a.enrollMode)
	a.updateEnrollment(ok)
	ok = ok && !a.enrollMode
	enabled(a.pkg, ok && !opened)
	enabled(a.trust, ok && !opened)
	enabled(a.verify, ok && !opened)
	enabled(a.role, ok && opened && !a.ready)
	enabled(a.pass, ok && opened && !a.ready)
	enabled(a.unlock, ok && opened && !a.ready)
	enabled(a.dest, ok && a.ready)
	enabled(a.restore, ok && a.ready)
	enabled(a.reset, ok || (a.cancel != nil && !a.closing))
	if a.cancel != nil {
		if a.operation == jobOpen {
			labelText(a.reset, "Hủy xác minh")
		} else {
			labelText(a.reset, "Hủy khôi phục")
		}
	} else {
		labelText(a.reset, "Làm lại")
	}
}

func (a *app) setStatus(s string) {
	// Win32 STATIC treats & as an accelerator, so escape it in errors/paths.
	if a.enrollMode {
		labelText(a.enrollStatus, s)
		return
	}
	labelText(a.status, strings.ReplaceAll(s, "&", "&&"))
}

func (a *app) start(kind jobKind, status string, work func() result) {
	a.operation = kind
	a.busy = true
	a.setStatus(status)
	a.update()
	h := a.h
	go func() {
		a.result <- work()
		post.Call(h, wmResult, 0, 0)
	}()
}

func localPath(text string) (string, bool) {
	s := strings.TrimSpace(text)
	// Explorer's Copy as path may include quotes.
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		s = s[1 : len(s)-1]
	}
	isLetter := len(s) > 0 && (s[0] >= 'A' && s[0] <= 'Z' || s[0] >= 'a' && s[0] <= 'z')
	if !isLetter || len(s) < 3 || s[1] != ':' || (s[2] != '\\' && s[2] != '/') {
		return "", false
	}
	root := wide(s[:2] + "\\")
	kind, _, _ := native(driveType, uintptr(unsafe.Pointer(root)))
	switch kind {
	case 2, 3, 5, 6: // removable, fixed, optical, RAM disk; not remote
		return s, true
	}
	return "", false
}

func (a *app) verifyPackage() {
	dir, local := localPath(ordinaryText(a.pkg, 32760))
	if !local {
		a.setStatus("Nhập đường dẫn tuyệt đối trên ổ cục bộ, ví dụ C:\\Downloads\\Goi.")
		return
	}
	pin := strings.TrimSpace(ordinaryText(a.trust, 256))
	if decoded, err := hex.DecodeString(pin); err != nil || len(decoded) != 32 {
		a.setStatus("Nhập thư mục gói và khóa Ed25519 tin cậy gồm đúng 64 ký tự hex.")
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	a.cancel = cancel
	a.start(jobOpen, "Đang xác minh chữ ký và SHA-256 của gói…", func() result {
		v, err := vault.Open(dir, pin)
		if err == nil {
			err = v.Check(ctx)
		}
		if err == nil {
			err = ctx.Err()
		}
		return result{kind: jobOpen, v: v, err: err}
	})
}

func (a *app) unlockRole() {
	i, _, _ := native(send, a.role, cbGetCurSel, 0, 0)
	if i > 3 {
		clearPassword(a.pass)
		a.setStatus("Chọn vai trò A, B, C hoặc D.")
		return
	}
	role := string("ABCD"[i])
	if a.accepted[role] {
		clearPassword(a.pass)
		a.setStatus("Vai trò " + role + " đã được chấp nhận. Chọn một người khác.")
		setFocus(a.role)
		return
	}
	pass := consumePassword(a.pass)
	if len(pass) < 12 || len(pass) > 1024 {
		clear(pass)
		a.setStatus("Mật khẩu vai trò " + role + " phải dài 12–1024 byte UTF-8.")
		setFocus(a.pass)
		return
	}
	v := a.verified
	a.start(jobUnlock, "Đang kiểm tra mật khẩu cho vai trò "+role+"…", func() result {
		defer clear(pass)
		err := v.Unlock(role, pass)
		return result{kind: jobUnlock, role: role, ready: v.Ready(), err: err}
	})
}

func (a *app) restorePackage() {
	dst, local := localPath(ordinaryText(a.dest, 32760))
	if !local {
		a.setStatus("Nhập đường dẫn đích mới trên ổ cục bộ, ví dụ C:\\KhoiPhuc.")
		setFocus(a.dest)
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	a.cancel = cancel
	v := a.verified
	a.start(jobRestore, "Đang giải mã và khôi phục. Không tắt máy khi đang ghi dữ liệu…", func() result {
		err := v.Restore(ctx, dst)
		return result{kind: jobRestore, err: err}
	})
}

func (a *app) resetSession() {
	if a.verified != nil {
		_ = a.verified.Close()
	}
	a.verified = nil
	a.accepted = nil
	a.ready = false
	clearPassword(a.pass)
	if a.enrollPass != 0 {
		clearPassword(a.enrollPass)
		clearPassword(a.enrollRepeat)
	}
	labelText(a.dest, "")
	native(send, a.role, cbSetCurSel, 0, 0)
	a.update()
}

func (a *app) finish() {
	var r result
	select {
	case r = <-a.result:
	default:
		return
	}
	a.busy = false
	if a.cancel != nil {
		a.cancel()
		a.cancel = nil
	}
	if a.closing {
		if r.v != nil {
			_ = r.v.Close()
		}
		a.resetSession()
		kill.Call(a.h)
		return
	}

	switch r.kind {
	case jobEnroll:
		a.update()
		if r.err != nil {
			a.setStatus("Không tạo được khóa. " + r.err.Error())
			setFocus(a.enrollPass)
		} else {
			a.setStatus("Đã lưu và mở lại khóa thành công.\r\nVai trò: " + r.wrap.Role +
				"\r\nFingerprint khóa công khai (SHA-256):\r\n" + r.wrap.RecipientFingerprint +
				"\r\nSHA-256 tệp wrap:\r\n" + r.wrap.SHA256)
			setFocus(a.enrollStatus)
		}
	case jobOpen:
		if r.err != nil {
			if r.v != nil {
				_ = r.v.Close()
			}
			if errors.Is(r.err, context.Canceled) {
				a.setStatus("Đã hủy xác minh. Chưa có mật khẩu nào được yêu cầu.")
			} else {
				a.setStatus("Không xác minh được gói: " + r.err.Error())
			}
			a.update()
			setFocus(a.pkg)
			return
		}
		a.verified = r.v
		a.accepted = make(map[string]bool)
		a.setStatus("Gói đã được xác minh: " + r.v.ID() + "\r\nĐối chiếu ID rồi chọn vai trò và nhập mật khẩu.")
		a.update()
		setFocus(a.role)
	case jobUnlock:
		a.ready = r.ready
		if r.err != nil {
			if !errors.Is(r.err, vault.ErrPassword) && !errors.Is(r.err, vault.ErrDuplicate) {
				a.resetSession()
				a.setStatus("Không thể hoàn thành mở khóa. Phiên đã đóng, hãy kiểm tra lại gói.")
				setFocus(a.pkg)
				return
			}
			// Password or decrypted material never appears in status/errors/logs.
			a.setStatus("Không mở khóa được vai trò " + r.role + ". Kiểm tra mật khẩu và vai trò.")
		} else {
			a.accepted[r.role] = true
			if a.ready {
				a.setStatus("Đủ điều kiện khôi phục. Nhập đường dẫn đích mới.")
			} else {
				a.setStatus("Đã chấp nhận vai trò " + r.role + ". Mời một người khác trong B/C/D.")
				for i := 1; i < 4; i++ {
					if !a.accepted[string("ABCD"[i])] {
						native(send, a.role, cbSetCurSel, uintptr(i), 0)
						break
					}
				}
			}
		}
		a.update()
		if a.ready {
			setFocus(a.dest)
		} else {
			setFocus(a.pass)
		}
	case jobRestore:
		a.update()
		if r.err == nil {
			// Close the unlocked session immediately after a successful restore.
			a.resetSession()
			a.setStatus("Đã khôi phục thành công. Phiên mở khóa đã đóng.")
			setFocus(a.pkg)
		} else if errors.Is(r.err, context.Canceled) {
			a.resetSession()
			a.setStatus("Đã hủy khôi phục và đóng phiên mở khóa.")
			setFocus(a.pkg)
		} else {
			a.setStatus("Không khôi phục được: " + r.err.Error())
			setFocus(a.dest)
		}
	}
}

func wndProc(h, msg, wp, lp uintptr) uintptr {
	a := &ui
	switch msg {
	case wmCommand:
		if (wp>>16)&0xffff != 0 {
			break
		}
		switch wp & 0xffff {
		case idEnrollMode:
			if !a.busy && a.verified == nil && !a.enrollMode {
				a.switchEnrollment(true)
			}
		case idEnrollBack:
			if !a.busy && a.enrollMode {
				a.switchEnrollment(false)
			}
		case idEnrollBrowse:
			if !a.busy && a.enrollMode {
				a.browseWrap()
			}
		case idEnrollCreate:
			if !a.busy && a.enrollMode {
				a.enrollKey()
			}
		case idVerify:
			if !a.enrollMode && !a.busy && a.verified == nil {
				a.verifyPackage()
			}
		case idUnlock:
			if !a.enrollMode && !a.busy && a.verified != nil && !a.ready {
				a.unlockRole()
			}
		case idRestore:
			if !a.enrollMode && !a.busy && a.ready {
				a.restorePackage()
			}
		case idReset:
			if a.enrollMode {
				return 0
			}
			if a.cancel != nil {
				a.cancel()
				a.setStatus("Đã yêu cầu hủy. Đang chờ thao tác kết thúc…")
				enabled(a.reset, false)
			} else if !a.busy {
				a.resetSession()
				a.setStatus("Đã xóa phiên mở khóa. Xác minh lại gói để bắt đầu.")
				setFocus(a.pkg)
			}
		}
		return 0
	case wmResult:
		a.finish()
		return 0
	case wmClose:
		if a.busy {
			a.closing = true
			if a.cancel != nil {
				a.cancel()
			}
			a.setStatus("Đang chờ thao tác kết thúc trước khi đóng…")
			a.update()
		} else {
			a.resetSession()
			kill.Call(h)
		}
		return 0
	case wmDestroy:
		quit.Call(0)
		return 0
	}
	v, _, _ := defWnd.Call(h, msg, wp, lp)
	return v
}

func winError(s string) {
	p, title := wide(s), wide("Doomsday Vault")
	native(msgBox, 0, uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(title)), 0x10)
}

func run() error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if dpiOn.Find() == nil {
		dpiOn.Call()
	}
	ui.dpi = 96
	if getDPI.Find() == nil {
		if d, _, _ := getDPI.Call(); d > 0 {
			ui.dpi = int(d)
		}
	}
	ui.instance, _, _ = mod.Call(0)
	arrow, _, _ := loadC.Call(0, 32512)
	class := wide("DoomsdayVaultMain")
	wc := windowClass{
		size: uint32(unsafe.Sizeof(windowClass{})), callback: syscall.NewCallback(wndProc),
		instance: ui.instance, cursor: arrow, background: 6, name: class,
	}
	if atom, _, e := native(regCls, uintptr(unsafe.Pointer(&wc))); atom == 0 {
		return fmt.Errorf("không đăng ký được cửa sổ: %w", e)
	}
	size := bounds{right: int32(ui.px(712)), bottom: int32(ui.px(502))}
	native(rect, uintptr(unsafe.Pointer(&size)), wsMain, 0, 0)
	const cwUseDefault = uintptr(0x80000000)
	title := wide("Doomsday Vault " + vault.Version + " | Khôi phục ngoại tuyến / Tạo khóa")
	var e error
	ui.h, _, e = native(create, 0, uintptr(unsafe.Pointer(class)), uintptr(unsafe.Pointer(title)), wsMain,
		cwUseDefault, cwUseDefault, uintptr(size.right-size.left), uintptr(size.bottom-size.top), 0, 0, ui.instance, 0)
	runtime.KeepAlive(class)
	if ui.h == 0 {
		return fmt.Errorf("không tạo được cửa sổ: %w", e)
	}
	ui.result = make(chan result, 1)
	ui.initControls()
	defer delObject.Call(ui.font)
	show.Call(ui.h, 5)
	setFocus(ui.pkg)
	for {
		var msg message
		r, _, e := native(getMsg, uintptr(unsafe.Pointer(&msg)), 0, 0, 0)
		switch int32(r) {
		case 0:
			return nil
		case -1:
			return fmt.Errorf("lỗi vòng lặp Windows: %w", e)
		}
		if consumed, _, _ := native(dlgMsg, ui.h, uintptr(unsafe.Pointer(&msg))); consumed == 0 {
			native(trans, uintptr(unsafe.Pointer(&msg)))
			native(disp, uintptr(unsafe.Pointer(&msg)))
		}
		runtime.KeepAlive(&msg)
	}
}

func main() {
	if err := run(); err != nil {
		winError(err.Error())
	}
}
