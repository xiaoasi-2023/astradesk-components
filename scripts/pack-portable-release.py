"""Package committed solver source with the verified previous release runtime."""
import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import subprocess
import zipfile

BASE_SHA256 = "224d39cc5b223406d1ccb3a557b198d957237145797ec03b021fd94b8ddcfc71"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--version", required=True)
    parser.add_argument("--base-zip", type=Path, required=True)
    parser.add_argument("--reuse-stage", action="store_true", help="Resume a verified staging directory")
    args = parser.parse_args()
    repo = Path(__file__).resolve().parents[1]
    if not __import__("re").fullmatch(r"\d+\.\d+\.\d+-portable", args.version):
        raise SystemExit("Expected MAJOR.MINOR.PATCH-portable")
    if hashlib.file_digest(args.base_zip.open("rb"), "sha256").hexdigest() != BASE_SHA256:
        raise SystemExit("Base runtime archive SHA256 mismatch")
    source_commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()
    prefix = "src/captcha-solver/"
    files = subprocess.check_output(
        ["git", "ls-tree", "-r", "--name-only", source_commit, "--", prefix], cwd=repo, text=True
    ).splitlines()
    stage = repo / "build" / f"captcha-solver-win-x64-{args.version}"
    if args.reuse_stage:
        marker = (stage / "ASTRA_PACKAGE.txt").read_text(encoding="utf-8")
        if f"source_commit={source_commit}\n" not in marker or f"version={args.version}\n" not in marker:
            raise SystemExit("Staged source/version differs")
    else:
        stage.mkdir(parents=True, exist_ok=False)
    for file in files:
        relative = PurePosixPath(file.removeprefix(prefix))
        if any(part in {".env", ".solver-token.env", "apikey.txt", ".venv", "runtime", "__pycache__"} for part in relative.parts):
            raise SystemExit(f"Private/generated file in tracked source: {relative}")
        dest = stage.joinpath(*relative.parts)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(subprocess.check_output(["git", "show", f"{source_commit}:{file}"], cwd=repo))
    with zipfile.ZipFile(args.base_zip) as base:
        for info in base.infolist():
            rel = PurePosixPath(info.filename)
            if not rel.parts or rel.parts[0] != "runtime" or info.is_dir():
                continue
            if rel.is_absolute() or ".." in rel.parts:
                raise SystemExit("Unsafe archive path")
            target = stage.joinpath(*rel.parts)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(base.read(info))
    (stage / "ASTRA_PACKAGE.txt").write_text(
        f"AstraDesk captcha-solver PORTABLE package\nversion={args.version}\nplatform=win-x64\n"
        f"runtime=runtime/python.exe\nsource_commit={source_commit}\nbase_runtime_sha256={BASE_SHA256}\n",
        encoding="utf-8",
    )
    python = stage / "runtime/python.exe"
    subprocess.run([str(python), "-m", "unittest", "kiro_browser.api_test", "kiro_browser.flow_test",
                    "server_test", "common.browser_test", "xai_browser.flow_test", "ams.solve_test",
                    "turnstile.solve_test"], cwd=stage, check=True)
    subprocess.run([str(python), "-c", "import server; paths=server.app.openapi()['paths']; "
                    "assert '/kiro/browser/session/start' in paths; "
                    "assert '/kiro/browser/session/submit-email' in paths; print('kiro-routes-ok')"],
                   cwd=stage, check=True)
    dist = repo / "dist"
    dist.mkdir(exist_ok=True)
    artifact = dist / f"captcha-solver-win-x64-{args.version}.zip"
    with zipfile.ZipFile(artifact, "x", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as out:
        for item in sorted(stage.rglob("*")):
            if item.is_file() and "__pycache__" not in item.parts and item.suffix != ".pyc":
                out.write(item, item.relative_to(stage).as_posix())
    digest = hashlib.file_digest(artifact.open("rb"), "sha256").hexdigest()
    artifact.with_suffix(".zip.sha256").write_text(f"{digest}  {artifact.name}\n", encoding="ascii")
    print(json.dumps({"artifact": str(artifact), "sha256": digest, "size": artifact.stat().st_size,
                      "source_commit": source_commit}, indent=2))


if __name__ == "__main__":
    main()
