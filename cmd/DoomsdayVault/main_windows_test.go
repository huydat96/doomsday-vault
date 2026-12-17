//go:build windows

package main

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/huydat96/doomsday-vault/vault"
)

// Exercise the real edit controls and worker callbacks without showing a window.
// All handles belong to this test. No external desktop session is required.
func TestWindowsRecovery(t *testing.T) {
	base := t.TempDir()
	src := filepath.Join(base, "Hồ sơ")
	reg := filepath.Join(base, "registry")
	pkg := filepath.Join(base, "gói thử")
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	check(os.Mkdir(src, 0700))
	check(os.Mkdir(reg, 0700))
	const sample = "Thử khôi phục trên Windows"
	const file = "Bản vẽ Δ.txt"
	check(os.WriteFile(filepath.Join(src, file), []byte(sample), 0600))
	password := func(role string) string { return "Dữ liệu thử 🔑 " + role }
	for _, role := range []string{"A", "B", "C", "D"} {
		_, err := vault.WriteEnvelope(filepath.Join(reg, role+".wrap.json"), role, []byte(password(role)))
		check(err)
	}
	seed := filepath.Join(base, "test.seed")
	pin, err := vault.WriteSigner(seed)
	check(err)
	_, err = vault.Pack(context.Background(), src, reg, seed, pkg)
	check(err)

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	a := &app{dpi: 96, result: make(chan result, 1)}
	a.instance, _, _ = mod.Call(0)
	a.h, _, err = native(create, 0, uintptr(unsafe.Pointer(wide("STATIC"))), 0,
		0, 0, 0, 712, 502, 0, 0, a.instance, 0)
	if a.h == 0 {
		t.Fatal(err)
	}
	defer kill.Call(a.h)
	a.initControls()
	defer delObject.Call(a.font)
	defer a.resetSession()
	wait := func() {
		t.Helper()
		deadline := time.Now().Add(30 * time.Second)
		for a.busy {
			if time.Now().After(deadline) {
				t.Fatal("worker timeout")
			}
			a.finish()
			if a.busy {
				time.Sleep(10 * time.Millisecond)
			}
		}
	}
	status := func() string { return ordinaryText(a.status, 1024) }
	for _, order := range []string{"A", "CB"} {
		labelText(a.pkg, `"`+pkg+`"`)
		labelText(a.trust, pin)
		a.verifyPackage()
		wait()
		if a.verified == nil || a.ready {
			t.Fatal(status())
		}
		for i, role := range order {
			native(send, a.role, cbSetCurSel, uintptr(role-'A'), 0)
			labelText(a.pass, password(string(role)))
			a.unlockRole()
			wait()
			if ordinaryText(a.pass, 1024) != "" {
				t.Fatal("password field was not reset")
			}
			if !a.accepted[string(role)] || a.ready != (i == len(order)-1) {
				t.Fatal(status())
			}
		}
		dst := filepath.Join(base, "đích "+order)
		labelText(a.dest, dst)
		a.restorePackage()
		wait()
		if a.verified != nil || a.ready || !strings.Contains(status(), "thành công") {
			t.Fatal(status())
		}
		b, err := os.ReadFile(filepath.Join(dst, file))
		check(err)
		if string(b) != sample {
			t.Fatalf("restored file mismatch for %s", order)
		}
	}
}
