//go:build windows

package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
	"unsafe"
)

// Exercise the real edit controls and worker callbacks without showing a window.
// All handles belong to this test. No external desktop session is required.
func TestWindowsRecovery(t *testing.T) {
	base := t.TempDir()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	fixture, err := filepath.Abs(filepath.Join("..", "..", "vault", "testdata", "v010"))
	check(err)
	pkg := filepath.Join(fixture, "package")
	pinBytes, err := os.ReadFile(filepath.Join(fixture, "pin.txt"))
	check(err)
	pin := strings.TrimSpace(string(pinBytes))
	file := "Mẫu Δ.txt"
	sample, err := os.ReadFile(filepath.Join(fixture, "expected", file))
	check(err)
	password := func(role string) string { return "Public synthetic fixture • role " + role + " only 2026" }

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
		if string(b) != string(sample) {
			t.Fatalf("restored file mismatch for %s", order)
		}
	}
}
