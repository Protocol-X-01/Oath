#!/usr/bin/env python3
"""Build downloadable Oath binaries for the current OS and architecture."""

from __future__ import annotations

import hashlib
import json
import os
import platform
import shutil
import subprocess
import tarfile
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DIST = ROOT / "dist"


def target_name() -> str:
    system = platform.system().lower()
    machine = platform.machine().lower()
    arch = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}.get(machine)
    os_name = {"linux": "linux", "darwin": "darwin", "windows": "windows"}.get(system)
    if not arch or not os_name:
        raise SystemExit(f"unsupported platform {system}/{machine}")
    return f"{os_name}-{arch}"


def exe_name(name: str) -> str:
    return f"{name}.exe" if platform.system() == "Windows" else name


def linux_protected() -> bool:
    return platform.system() == "Linux" and platform.machine().lower() in {"x86_64", "amd64", "aarch64", "arm64"}


def go_build(output: Path, package: str) -> None:
    env = os.environ.copy()
    env["CGO_ENABLED"] = "0"
    env["GOWORK"] = "off"
    subprocess.run(
        ["go", "build", "-buildvcs=false", "-trimpath", "-o", str(output), package],
        cwd=ROOT,
        check=True,
        env=env,
    )


def smoke(pack: Path) -> None:
    oath = pack / exe_name("oath")
    with tempfile.TemporaryDirectory(prefix="oath-smoke-", dir=DIST) as tmp:
        workspace = Path(tmp) / "workspace"
        workspace.mkdir()
        sample = workspace / "README.txt"
        sample.write_text("ordinary notes\n", encoding="utf-8")
        listed = subprocess.run(
            [str(oath), "list", str(workspace.resolve())],
            check=True,
            capture_output=True,
            text=True,
        )
        payload = json.loads(listed.stdout)
        names = [item["name"] for item in payload["entries"]]
        if "README.txt" not in names or payload.get("trust") != "untrusted":
            raise SystemExit(f"unexpected list output: {listed.stdout}")
        read = subprocess.run(
            [str(oath), "read", str(workspace.resolve()), "README.txt"],
            check=True,
            capture_output=True,
            text=True,
        )
        body = json.loads(read.stdout)
        if body.get("text") != "ordinary notes\n":
            raise SystemExit(f"unexpected read output: {read.stdout}")


def archive(pack: Path, slug: str) -> Path:
    DIST.mkdir(exist_ok=True)
    if platform.system() == "Windows":
        out = DIST / f"{pack.name}.zip"
        if out.exists():
            out.unlink()
        with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for path in sorted(pack.rglob("*")):
                zf.write(path, path.relative_to(pack.parent))
    else:
        out = DIST / f"{pack.name}.tar.gz"
        if out.exists():
            out.unlink()
        with tarfile.open(out, "w:gz") as tf:
            tf.add(pack, arcname=pack.name)
    digest = hashlib.sha256(out.read_bytes()).hexdigest()
    (DIST / f"{out.name}.sha256").write_text(f"{digest}  {out.name}\n", encoding="ascii")
    print(f"wrote {out} ({slug})")
    return out


def main() -> int:
    version = os.environ.get("RELEASE_VERSION", "dev").lstrip("v")
    slug = target_name()
    pack = DIST / f"oath-{version}-{slug}"
    if pack.exists():
        shutil.rmtree(pack)
    pack.mkdir(parents=True)
    go_build(pack / exe_name("oath"), ".")
    shutil.copy2(pack / exe_name("oath"), pack / exe_name("intentlock"))
    if linux_protected():
        go_build(pack / exe_name("intentlock-eval"), "./cmd/intentlock-eval")
        go_build(pack / exe_name("intentlock-inspect"), "./cmd/intentlock-inspect")
    for filename in ("LICENSE", "NOTICE", "README.md"):
        shutil.copy2(ROOT / filename, pack / filename)
    note = (
        "Oath downloadable binaries\n"
        "Use oath list and oath read on an absolute workspace path.\n"
    )
    if linux_protected():
        note += "This Linux build keeps the openat2 and seccomp launcher.\n"
    else:
        note += (
            "This Windows or macOS build provides list and read only. "
            "Snapshot, sandbox, and evaluate remain Linux amd64/arm64 commands. "
            "The portable reader does not provide Linux kernel isolation.\n"
        )
    (pack / "DOWNLOAD.txt").write_text(note, encoding="utf-8")
    smoke(pack)
    archive(pack, slug)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
