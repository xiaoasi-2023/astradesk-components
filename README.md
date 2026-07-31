# AstraDesk Components

AstraDesk/XiaoAsi 分发仓。主程序保持精简；Grok 全浏览器注册等能力通过本仓 **GitHub Releases** 按需下载安装。本仓同时承载主程序的独立更新通道，但两条 Release 流严格隔离。

## 设计

| 角色 | 仓库 |
|------|------|
| 主程序源码 / 小体积构建 | `kiro_desk`（AstraDesk） |
| 在线安装组件 + 清单 | **本仓** `astradesk-components` |

- **一个总仓**，多种服务都挂在 Releases 附件上，用 `manifest.json` 描述。
- **默认分发完整包（含 Windows `.venv`）**，用户一般**不需要**本机安装 Python。
- **检测逻辑始终保留**：主程序会检查 `server.py`、`.venv`、Cloak 是否齐全。
- Cloak 浏览器本体仍走官方 `cloakbrowser.ensure_binary()`（约 500MB+，不进本仓）。
- **不要**用 git commit 提交 zip / `.venv`；只挂 **Release 附件**。

## 双发布流

| 发布对象 | 标签 | Release 类型 | 客户端入口 |
|---|---|---|---|
| 外置组件 | `v1.1.1` | 普通正式 Release，可成为 latest | `releases/latest/download/manifest.json` |
| 主程序 | `app-v1.0.4` | prerelease，不影响组件 latest | `releases/download/app-channel/app-manifest.json` |

`app-channel` 是固定 prerelease，只保存可替换的 `app-manifest.json`。主程序不可读取本仓的普通 `latest`，否则会把组件版本误认为主程序版本。主程序发版工具源码位于 `kiro_desk/scripts/release/`。

## 源码真源

`src/captcha-solver/` 是 captcha-solver 的唯一发布源码，必须由 Git 跟踪。

```text
src/captcha-solver/
  server.py
  requirements.txt
  xai_browser/flow.py
  ...
```

- 不要直接修改 `%APPDATA%/kirox/components/captcha-solver`；该目录只是安装结果。
- 不要把 `build/` 当源码；该目录只是打包 staging，随时可以删除重建。
- `dist/`、zip、`.venv` 继续忽略，避免把大型二进制运行环境提交到 Git。
- 修复必须先落到 `src/captcha-solver`，本机验证时再同步到安装目录。

## 稳定入口

```text
https://github.com/xiaoasi-2023/astradesk-components/releases/latest/download/manifest.json
```

主程序默认拉取上述清单，再按 `components[].id=captcha-solver` 的 `artifact.url` 下载 **full** zip。

## 当前组件

| id | 说明 | 体积量级 | 系统 Python |
|----|------|----------|-------------|
| `captcha-solver` | **完整包**（源码 + `.venv`） | ~50–80MB zip | **不需要**（venv 完好时） |
| `captcha-solver-lean` | 瘦包（仅源码，可选） | ~100KB | 需要 3.10+ 跑 setup_venv |
| `cloak-runtime` | Cloak Chromium | 官方下载 ~500MB+ | 不需要（用 venv 调 ensure_binary） |

## 附件命名

```text
captcha-solver-win-x64-1.1.1-full.zip      # 当前默认
captcha-solver-win-x64-1.1.1-full.zip.sha256
captcha-solver-win-x64-1.0.0.zip           # 瘦包备用
manifest.json
```

## 本地打包

```powershell
# 完整包（推荐发布）
python scripts/pack-captcha-solver-full.py

# 瘦包（可选）
pwsh -File scripts/pack-captcha-solver.ps1
```

产出在 `dist/`（已被 gitignore，仅作 Release 上传）。

两个脚本默认且仅从 tracked 的 `src/captcha-solver` 读取源码。完整包还要求
`src/captcha-solver/.venv/Scripts/python.exe`；`.venv` 由本机
`src/captcha-solver/setup_venv.bat` 创建，但不会进入 Git。

## 发布 Release（完整包）

```powershell
cd astradesk-components
Copy-Item manifest\manifest.json dist\manifest.json -Force

gh release create v1.1.1 `
  dist/captcha-solver-win-x64-1.1.1-full.zip `
  dist/captcha-solver-win-x64-1.1.1-full.zip.sha256 `
  dist/manifest.json `
  --title "组件 v1.1.1（完整运行环境）" `
  --notes "发布 captcha-solver 1.1.1 完整包"
```

若已有 `v1.0.0` 瘦包 Release，可保留；`latest` 指向新 tag 后主程序会跟 full 包。

## 用户侧（AstraDesk）

1. **浏览器组件** → 安装 captcha-solver（下完整包）  
2. 检测：应显示 **已安装（含虚拟环境）**  
3. 启动 Grok 浏览器服务 `:8877`  
4. 安装 / 检测 Cloak（官方下载一次）  
5. 若检测缺 `.venv`：可再装 Python + `setup_venv.bat`，或重新下 full 包  

Python 检测卡片**保留**：用于完整包损坏、瘦包用户、或重建 venv。

## 安全

- 仅发布运行组件，**不含**卡密、邮箱域名列表、用户账号。  
- zip 带 SHA256；主程序校验后再解压。  
- 完整性检测：`server.py` + `.venv/Scripts/python.exe` + Cloak chrome。
