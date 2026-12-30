#!/usr/bin/env python3
"""Linux integration tests for the real CLI entry point; all passwords are public dummy values."""
import hashlib
import json
import os
from pathlib import Path
import pty
import select
import subprocess
import sys
import tempfile
import termios
import time

exe = str(Path(sys.argv[1]).resolve())
root = Path(__file__).resolve().parent.parent
dummy = b"Synthetic-only-9*G4_W!z+7^u"
new_prompt = b"New recovery passphrase:"
repeat_prompt = b"Repeat recovery passphrase:"
check_prompt = b"Recovery passphrase:"


def tty_run(args, prompts, success):
    pid, fd = pty.fork()
    if pid == 0:
        os.execv(exe, [exe, *map(str, args)])
    output = bytearray()
    pending = list(prompts)
    deadline = time.monotonic() + 45
    reaped = False
    try:
        while time.monotonic() < deadline:
            if not select.select([fd], [], [], 0.1)[0]:
                continue
            try:
                data = os.read(fd, 8192)
            except OSError as e:
                if e.errno == 5:  # EOF on a Linux PTY
                    break
                raise
            if not data:
                break
            output.extend(data)
            if pending and pending[0][0] in output:
                marker, password = pending.pop(0)
                # Do not send even synthetic input until echo is disabled.
                until = time.monotonic() + 5
                while termios.tcgetattr(fd)[3] & termios.ECHO:
                    if time.monotonic() > until:
                        raise RuntimeError("terminal echo remained enabled")
                    time.sleep(0.01)
                os.write(fd, password + b"\n")
        else:
            raise RuntimeError("CLI TTY timeout")
        _, status = os.waitpid(pid, 0)
        reaped = True
        assert not pending, "CLI did not request expected input"
        assert (status == 0) == success, "unexpected CLI exit status"
        for _, secret in prompts:
            assert secret not in output, "password appeared in CLI output"
        return bytes(output)
    finally:
        if not reaped:
            try:
                os.kill(pid, 9)
                os.waitpid(pid, 0)
            except ProcessLookupError:
                pass
        os.close(fd)


def metadata(path):
    data = path.read_bytes()
    env = json.loads(data)
    return (
        f"Role: {env['Role']}".encode(),
        hashlib.sha256(env["Recipient"].encode()).hexdigest().encode(),
        hashlib.sha256(data).hexdigest().encode(),
    )


with tempfile.TemporaryDirectory(prefix="dv-enroll-") as tmp:
    folder = Path(tmp)
    for role in "ABCD":
        dst = folder / f"{role}.wrap.json"
        args = ["enroll", "--role", role, "--out", dst]
        created = tty_run(args, [(new_prompt, dummy), (repeat_prompt, dummy)], True)
        checked = tty_run(["check-wrap", "--wrap", dst], [(check_prompt, dummy)], True)
        assert all(field in created and field in checked for field in metadata(dst))
        before = dst.read_bytes()
        tty_run(args, [], False)
        assert dst.read_bytes() == before
        tty_run(["check-wrap", "--wrap", dst], [(check_prompt, b"Synthetic wrong password")], False)
        print(f"PASS: role {role}, create/check metadata, wrong password, no overwrite")
    for description, pw, repeat, first_only in [
        ("non-ASCII", "Synthetic thử password only".encode(), dummy, True),
        ("short", b"too short", dummy, True),
        ("mismatch", dummy, b"Synthetic mismatched pass", False),
    ]:
        target = folder / (description + ".wrap.json")
        tty_run(["enroll", "--role", "A", "--out", target],
                [(new_prompt, pw)] + ([] if first_only else [(repeat_prompt, repeat)]), False)
        assert not target.exists()
        print("PASS: rejected " + description)
    weak = folder / "weak.wrap.json"
    weak_pw = b"Synthetic12x"
    observed = tty_run(["enroll", "--role", "A", "--out", weak],
                       [(new_prompt, weak_pw), (repeat_prompt, weak_pw)], True)
    assert b"WARNING" in observed
    print("PASS: weak-password warning")
    for role in "ABCD":
        old = root / "vault" / "testdata" / "v010" / "package" / f"{role}.wrap.json"
        password = f"Public synthetic fixture • role {role} only 2026".encode()
        result = tty_run(["check-wrap", "--wrap", old], [(check_prompt, password)], True)
        assert all(field in result for field in metadata(old))
    print("PASS: all four v0.1.0 legacy Unicode wraps open through actual CLI")
    fixture = root / "vault" / "testdata" / "v010"
    pin = (fixture / "pin.txt").read_text().strip()
    def tree_hashes(folder):
        return {str(p.relative_to(folder)): hashlib.sha256(p.read_bytes()).hexdigest()
                for p in folder.rglob("*") if p.is_file()}
    for order in ("A", "BC", "CB", "BD", "DB", "CD", "DC"):
        dest = folder / ("legacy-" + order)
        prompts = [(f"Passphrase for {role}:".encode(),
                    f"Public synthetic fixture • role {role} only 2026".encode()) for role in order]
        tty_run(["restore", "--package", fixture / "package", "--trust", pin,
                 "--roles", ",".join(order), "--out", dest], prompts, True)
        assert tree_hashes(dest) == tree_hashes(fixture / "expected")
        print("PASS: v0.1.1 CLI restored v0.1.0 fixture " + order)
    result = subprocess.run([exe, "check-wrap", "--wrap", str(folder / "A.wrap.json")],
                            stdin=subprocess.DEVNULL, capture_output=True)
    assert result.returncode != 0 and b"interactive terminal" in result.stderr
    print("PASS: noninteractive input rejected")
