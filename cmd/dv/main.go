// dv prepares and restores Doomsday Vault packages. Passwords are TTY-only.
package main

import (
	"bytes"
	"context"
	"crypto/subtle"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/huydat96/doomsday-vault/vault"
	"golang.org/x/term"
)

func secret(label string) ([]byte, error) {
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return nil, errors.New("password input requires an interactive terminal; arguments, env and stdin pipes are not supported")
	}
	fmt.Fprint(os.Stderr, label)
	pass, err := term.ReadPassword(fd)
	fmt.Fprintln(os.Stderr)
	if err != nil {
		clear(pass)
		return nil, errors.New("password input cancelled")
	}
	return pass, nil
}
func parse(f *flag.FlagSet, args []string, required ...*string) error {
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	for _, s := range required {
		if strings.TrimSpace(*s) == "" {
			f.Usage()
			return errors.New("missing required flag")
		}
	}
	return nil
}
func printWrap(info vault.WrapInfo) {
	fmt.Printf("Role: %s\nRecipient fingerprint (SHA-256): %s\nWrap SHA-256: %s\n",
		info.Role, info.RecipientFingerprint, info.SHA256)
}

func run(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("commands: version, signer-init, enroll, check-wrap, pack, verify, restore")
	}
	args = append([]string(nil), args...)
	cmd := args[0]
	args = args[1:]
	f := flag.NewFlagSet(cmd, flag.ContinueOnError)
	switch cmd {
	case "version":
		if len(args) != 0 {
			return errors.New("version takes no arguments")
		}
		fmt.Println(vault.Version)
	case "signer-init":
		out := f.String("out", "", "new private signing seed file")
		if e := parse(f, args, out); e != nil {
			return e
		}
		pin, e := vault.WriteSigner(*out)
		if e != nil {
			return e
		}
		fmt.Println(pin)
	case "enroll":
		role := f.String("role", "", "A, B, C or D")
		out := f.String("out", "", "new ROLE.wrap.json")
		if e := parse(f, args, role, out); e != nil {
			return e
		}
		if len(*role) != 1 || !strings.Contains("ABCD", *role) {
			return errors.New("role must be A/B/C/D")
		}
		if _, err := os.Lstat(*out); !errors.Is(err, os.ErrNotExist) {
			return errors.New("envelope output must be a new file")
		}
		p, e := secret("New recovery passphrase: ")
		if e != nil {
			return e
		}
		defer clear(p)
		if e = vault.ValidateNewPassphrase(p); e != nil {
			return e
		}
		q, e := secret("Repeat recovery passphrase: ")
		if e != nil {
			return e
		}
		defer clear(q)
		if subtle.ConstantTimeCompare(p, q) != 1 {
			return errors.New("passphrases do not match")
		}
		if vault.WeakNewPassphrase(p) {
			fmt.Fprintln(os.Stderr, "WARNING: short or repetitive passphrase; prefer at least 24 randomly generated ASCII characters. Length alone does not prove strength.")
		}
		info, e := vault.CreateWrap(*out, *role, p)
		if e != nil {
			return e
		}
		printWrap(info)
	case "check-wrap":
		path := f.String("wrap", "", "path to an existing role .wrap.json")
		if e := parse(f, args, path); e != nil {
			return e
		}
		p, e := secret("Recovery passphrase: ")
		if e != nil {
			return e
		}
		defer clear(p)
		info, e := vault.CheckWrap(*path, p)
		if e != nil {
			return e
		}
		printWrap(info)
	case "pack":
		src := f.String("src", "", "consistent source snapshot")
		reg := f.String("registry", "", "directory containing four .wrap.json files")
		out := f.String("out", "", "new package directory")
		signer := f.String("signer", "", "private signing seed file (not a recovery credential)")
		if e := parse(f, args, src, reg, out, signer); e != nil {
			return e
		}
		m, e := vault.Pack(ctx, *src, *reg, *signer, *out)
		if e != nil {
			return e
		}
		fmt.Println(m.ID)
	case "verify", "restore":
		dir := f.String("package", "", "local package directory")
		pin := f.String("trust", "", "independent Ed25519 public key (64 hex)")
		var dest, roleList *string
		var pre *bool
		if cmd == "restore" {
			dest = f.String("out", "", "new destination directory")
			roleList = f.String("roles", "", "A or two distinct roles e.g. B,C")
			if e := parse(f, args, dir, pin, dest, roleList); e != nil {
				return e
			}
		} else {
			pre = f.Bool("precommit", false, "readback only, verify all signed files without COMPLETE")
			if e := parse(f, args, dir, pin); e != nil {
				return e
			}
		}
		open := vault.Open
		if pre != nil && *pre {
			open = vault.OpenForReadback
		}
		v, e := open(*dir, *pin)
		if e != nil {
			return e
		}
		defer v.Close()
		if e = v.Check(ctx); e != nil {
			return e
		}
		if cmd == "verify" {
			fmt.Println(v.ID())
			return nil
		}
		roles := strings.Split(*roleList, ",")
		if !(len(roles) == 1 && roles[0] == "A" || len(roles) == 2 && len(roles[0]) == 1 && len(roles[1]) == 1 && roles[0] != roles[1] && strings.Contains("BCD", roles[0]) && strings.Contains("BCD", roles[1])) {
			return errors.New("roles must be A or two distinct B/C/D in input order")
		}
		for _, role := range roles {
			if err := ctx.Err(); err != nil {
				return err
			}
			p, err := secret("Passphrase for " + role + ": ")
			if err != nil {
				return err
			}
			err = v.Unlock(role, p)
			clear(p)
			if err != nil {
				return err
			}
		}
		if e = v.Restore(ctx, *dest); e != nil {
			return e
		}
		fmt.Println("Restored verified package:", v.ID())
	default:
		return fmt.Errorf("unknown command: %s", cmd)
	}
	return nil
}
func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		var b bytes.Buffer
		fmt.Fprintln(&b, "dv:", err)
		io.Copy(os.Stderr, &b)
		os.Exit(1)
	}
}
