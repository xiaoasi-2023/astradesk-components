# AstraDesk Components

Runtime component distribution repository for AstraDesk-compatible desktop clients.

## Component Manifest

The current component manifest is published with the latest stable component release:

```text
https://github.com/xiaoasi-2023/astradesk-components/releases/latest/download/manifest.json
```

Clients use the manifest to select a platform artifact and verify its SHA256 before installation.

## Source Layout

```text
src/captcha-solver/       tracked component source
manifest/manifest.json    stable component metadata
scripts/                  packaging utilities
build/                    generated staging output
dist/                     generated release artifacts
```

`src/captcha-solver/` is the only source of truth for captcha-solver code. The `build/`, `dist/`, `.venv/`, zip files, and installed application-data copies are generated or machine-local files and are not source.

## Distributed Components

- `captcha-solver`: Windows x64 full package with its Python runtime.
- `captcha-solver-lean`: optional source-only package for managed Python environments.
- `cloak-runtime`: browser runtime obtained from its upstream distribution.

## Integrity

- Release artifacts are distributed through GitHub Releases, not the Git tree.
- Published artifacts include SHA256 metadata.
- Full captcha-solver packages must contain `server.py` and `.venv/Scripts/python.exe`.
- Packages must not contain credentials, account data, private configuration, or local environment files.
