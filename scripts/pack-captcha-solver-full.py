"""Pack full captcha-solver zip INCLUDING .venv for Windows x64."""
from __future__ import annotations

import hashlib
import shutil
import time
import zipfile
from pathlib import Path

VERSION = "1.1.0-full"
NAME = f"captcha-solver-win-x64-{VERSION}"

REPO = Path(__file__).resolve().parents[1]
SRC = REPO / "src" / "captcha-solver"
if not (SRC / "server.py").is_file():
    raise SystemExit(f"tracked captcha-solver source with server.py not found: {SRC}")

STAGE = REPO / "build" / NAME
DIST = REPO / "dist"
DIST.mkdir(parents=True, exist_ok=True)
ZIP_PATH = DIST / f"{NAME}.zip"

SKIP_DIR_NAMES = {".git", "__pycache__"}


def copy_tree(src: Path, dst: Path) -> None:
    dst.mkdir(parents=True, exist_ok=True)
    for p in src.iterdir():
        if p.is_dir():
            if p.name in SKIP_DIR_NAMES:
                continue
            copy_tree(p, dst / p.name)
            continue
        if p.suffix == ".pyc" or p.name in {".DS_Store"}:
            continue
        if p.suffix == ".log":
            continue
        shutil.copy2(p, dst / p.name)


def main() -> None:
    t0 = time.time()
    if STAGE.exists():
        shutil.rmtree(STAGE)
    print(f"[pack-full] source={SRC}")
    print(f"[pack-full] stage={STAGE}")
    copy_tree(SRC, STAGE)
    (STAGE / "ASTRA_PACKAGE.txt").write_text(
        "AstraDesk captcha-solver FULL package (includes .venv)\n"
        f"version={VERSION}\n"
        "platform=win-x64\n"
        "note=No system Python required to start service if .venv is intact\n",
        encoding="utf-8",
    )
    py = STAGE / ".venv" / "Scripts" / "python.exe"
    if not py.is_file():
        raise SystemExit(
            "missing Windows venv in tracked source worktree (the .venv directory is gitignored). "
            f"Create {SRC / '.venv'} with setup_venv.bat before packing"
        )
    print(f"[pack-full] copy_done_s={time.time() - t0:.1f} has_venv_python=True")

    if ZIP_PATH.exists():
        ZIP_PATH.unlink()
    t1 = time.time()
    count = 0
    with zipfile.ZipFile(ZIP_PATH, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for p in STAGE.rglob("*"):
            if p.is_dir():
                continue
            if "__pycache__" in p.parts or p.suffix == ".pyc":
                continue
            zf.write(p, arcname=p.relative_to(STAGE).as_posix())
            count += 1
            if count % 3000 == 0:
                print(f"[pack-full] files={count}", flush=True)

    data = ZIP_PATH.read_bytes()
    sha = hashlib.sha256(data).hexdigest()
    print(
        f"[pack-full] files={count} bytes={len(data)} mb={len(data)/1024/1024:.1f} "
        f"sha256={sha} zip_s={time.time()-t1:.1f}"
    )
    (DIST / f"{ZIP_PATH.name}.sha256").write_text(f"{sha}  {ZIP_PATH.name}\n", encoding="ascii")
    (REPO / "build" / "last-full-sha256.txt").write_text(sha + "\n", encoding="ascii")
    print(f"[pack-full] wrote {ZIP_PATH}")


if __name__ == "__main__":
    main()
