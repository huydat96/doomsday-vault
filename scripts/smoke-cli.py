#!/usr/bin/env python3
"""Linux CLI end-to-end test; passwords are synthetic and supplied over a TTY."""
import hashlib
import os
import pathlib
import pty
import select
import subprocess
import sys
import tempfile
import time
from collections import deque

exe = str(pathlib.Path(sys.argv[1]).resolve())
passwords = {r: f"Synthetic CLI {r} only 765".encode() for r in "ABCD"}

def call(*args, cwd=None, read=False):
    return subprocess.run(args, cwd=cwd, check=True, stdout=subprocess.PIPE if read else None,
                          text=True).stdout

def tty(args, prompts):
    remaining = deque(prompts)
    child, fd = pty.fork()
    if not child:
        os.execv(exe, [exe, *map(str, args)])
    buf = b""
    deadline = time.monotonic() + 45
    try:
        while time.monotonic() < deadline:
            if not select.select([fd], [], [], 0.25)[0]:
                continue
            try:
                data = os.read(fd, 8192)
            except OSError as err:
                if err.errno == 5:  # EOF from a Linux PTY
                    break
                raise
            if not data:
                break
            buf += data
            if remaining and remaining[0][0] in buf:
                marker, answer = remaining.popleft()
                buf = buf.split(marker, 1)[1]
                # term.ReadPassword sets noecho after printing the prompt.
                time.sleep(0.05)
                os.write(fd, answer+b"\n")
        else:
            os.kill(child, 9)
            raise RuntimeError("CLI PTY timeout")
        _, status = os.waitpid(child, 0)
        if status or remaining:
            raise RuntimeError(f"CLI PTY failed (status={status}, remaining={len(remaining)})")
    finally:
        os.close(fd)

def tree(p):
    result = {}
    for f in p.rglob("*"):
        if f.is_file():
            with f.open("rb") as handle:
                result[str(f.relative_to(p))] = hashlib.file_digest(handle, "sha256").hexdigest()
    return result

with tempfile.TemporaryDirectory(prefix="dv-cli-") as scratch:
    base = pathlib.Path(scratch)
    src, reg, package, dest = (base / n for n in ("source", "keys", "pkg", "restored"))
    src.mkdir()
    reg.mkdir()
    remote = base / "remote"
    remote.mkdir()
    reader_alias = base / "reader-alias"
    reader_alias.symlink_to(remote, target_is_directory=True)
    wcfg, rcfg = base / "write.conf", base / "read.conf"
    wcfg.write_text("[pilot_writer]\ntype = local\n")
    rcfg.write_text("[pilot_reader]\ntype = local\n")
    call("git", "init", "-q", "-b", "main", str(src))
    (src / "Bản vẽ Δ.txt").write_bytes("Hồ sơ giả cho kiểm thử.\n".encode())
    with (src / "khối-32MiB.bin").open("wb") as handle:
        for _ in range(32):
            handle.write(os.urandom(1<<20))
    call("git", "-C", str(src), "add", "--all")
    call("git", "-C", str(src), "-c", "user.name=Synthetic", "-c", "user.email=synthetic@example.invalid",
         "commit", "-qm", "Synthetic commit")
    # Work on a snapshot. No external remote is configured.
    seed = base / "seed"
    pin = call(exe, "signer-init", "--out", str(seed), read=True).strip()
    for role, pw in passwords.items():
        tty(["enroll", "--role", role, "--out", reg/f"{role}.wrap.json"],
            [(b"New recovery passphrase:", pw), (b"Repeat recovery passphrase:", pw)])
    args = (exe, "pack", "--src", str(src), "--registry", str(reg), "--signer", str(seed), "--out", str(package))
    package_id = call(*args, read=True).strip()
    assert call(exe, "verify", "--package", str(package), "--trust", pin, read=True).strip() == package_id
    env = dict(os.environ, DV=exe)
    subprocess.run(["bash", "scripts/publish-rclone.sh", str(package), pin, str(wcfg), f"pilot_writer:{remote}",
                    str(rcfg), f"pilot_reader:{reader_alias}"], check=True, env=env)
    download = base / "download"
    call("rclone", "--config", str(rcfg), "copy", f"pilot_reader:{reader_alias}/{package_id}", str(download))
    tty(["restore", "--package", download, "--trust", pin, "--roles", "D,B", "--out", dest],
        [(b"Passphrase for D:", passwords["D"]), (b"Passphrase for B:", passwords["B"])])
    assert tree(src) == tree(dest), "restored SHA-256 tree mismatch"
    head_source = call("git", "-C", str(src), "rev-parse", "HEAD", read=True).strip()
    head_dest = call("git", "-C", str(dest), "rev-parse", "HEAD", read=True).strip()
    assert head_source == head_dest
    call("git", "-C", str(dest), "fsck", "--full")
    print("PASS: Linux CLI PTY enroll/pack/verify, rclone local publish/read-back, D→B restore, SHA-256 of all files, git fsck.")
