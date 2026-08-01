"""Pack captcha-solver with a fixed, portable CPython runtime for Windows x64."""
from __future__ import annotations

import hashlib
import shutil
import subprocess
import time
import urllib.request
import zipfile
from pathlib import Path

VERSION = "1.2.0-portable"
NAME = f"captcha-solver-win-x64-{VERSION}"
PYTHON_VERSION = "3.13.12"
PYTHON_EMBED_URL = (
    f"https://www.python.org/ftp/python/{PYTHON_VERSION}/"
    f"python-{PYTHON_VERSION}-embed-amd64.zip"
)

REPO = Path(__file__).resolve().parents[1]
SRC = REPO / "src" / "captcha-solver"
if not (SRC / "server.py").is_file():
    raise SystemExit(f"tracked captcha-solver source with server.py not found: {SRC}")

STAGE = REPO / "build" / NAME
DIST = REPO / "dist"
DIST.mkdir(parents=True, exist_ok=True)
ZIP_PATH = DIST / f"{NAME}.zip"

SKIP_DIR_NAMES = {".git", "__pycache__", ".venv", "runtime"}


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


def build_portable_runtime(stage: Path) -> Path:
    """Build runtime/python.exe without any dependency on the target computer."""
    cache = REPO / "build" / "cache"
    cache.mkdir(parents=True, exist_ok=True)
    embed_zip = cache / f"python-{PYTHON_VERSION}-embed-amd64.zip"
    if not embed_zip.is_file():
        print(f"[pack-portable] download={PYTHON_EMBED_URL}", flush=True)
        urllib.request.urlretrieve(PYTHON_EMBED_URL, embed_zip)

    runtime = stage / "runtime"
    runtime.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(embed_zip) as zf:
        zf.extractall(runtime)

    source_packages = SRC / ".venv" / "Lib" / "site-packages"
    if not source_packages.is_dir():
        raise SystemExit(
            f"missing build dependency environment: {source_packages}; "
            "create the locked Python 3.13 build venv before packing"
        )
    target_packages = runtime / "Lib" / "site-packages"
    copy_tree(source_packages, target_packages)

    pth_files = list(runtime.glob("python3*._pth"))
    if len(pth_files) != 1:
        raise SystemExit(f"expected one embedded Python _pth file, got: {pth_files}")
    pth_files[0].write_text(
        "python313.zip\n"
        ".\n"
        "..\n"
        "Lib\n"
        "Lib/site-packages\n"
        "import site\n",
        encoding="ascii",
    )
    return runtime / "python.exe"


def main() -> None:
    t0 = time.time()
    if STAGE.exists():
        shutil.rmtree(STAGE)
    print(f"[pack-full] source={SRC}")
    print(f"[pack-full] stage={STAGE}")
    copy_tree(SRC, STAGE)
    py = build_portable_runtime(STAGE)
    (STAGE / "ASTRA_PACKAGE.txt").write_text(
        "AstraDesk captcha-solver PORTABLE package\n"
        f"version={VERSION}\n"
        "platform=win-x64\n"
        f"python={PYTHON_VERSION}\n"
        "runtime=runtime/python.exe\n"
        "note=System Python is not used or detected by the application\n",
        encoding="utf-8",
    )
    if not py.is_file():
        raise SystemExit(f"portable Python was not created: {py}")
    print(f"[pack-portable] verifying fixed runtime: {py}", flush=True)
    probe = subprocess.run(
        [
            str(py),
            "-c",
            "import fastapi,uvicorn,pydantic_core,cloakbrowser,server; "
            "print('portable-runtime-ok')",
        ],
        cwd=STAGE,
        text=True,
        capture_output=True,
    )
    if probe.returncode != 0:
        raise SystemExit(f"portable runtime import probe failed:\n{probe.stdout}\n{probe.stderr}")
    print(f"[pack-full] copy_done_s={time.time() - t0:.1f} runtime={PYTHON_VERSION}")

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
