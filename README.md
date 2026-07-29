# AstraDesk Components

AstraDesk 可选运行时组件仓库。主程序保持精简；Grok 全浏览器注册等能力通过本仓 **GitHub Releases** 按需下载安装。

## 设计

| 角色 | 仓库 |
|------|------|
| 主程序源码 / 小体积构建 | `kiro_desk`（AstraDesk） |
| 在线安装组件 + 清单 | **本仓** `astradesk-components` |

- **一个总仓**，多种服务都挂在 Releases 附件上，用 `manifest.json` 描述。
- **不要**把 `.venv`、Cloak 浏览器二进制、用户数据用 git 提交。
- Cloak 运行时走官方 `cloakbrowser.ensure_binary()`，本仓只登记元数据。

## 稳定入口

```text
https://github.com/xiaoasi-2023/astradesk-components/releases/latest/download/manifest.json
```

主程序默认拉取上述清单，再按 `components[].artifact.url` 下载 zip。

## 当前组件

| id | 说明 | 安装方式 |
|----|------|----------|
| `captcha-solver` | Grok 浏览器服务（本机 `:8877`） | Release zip → `%AppData%\kirox\components\captcha-solver` |
| `cloak-runtime` | Cloak Chromium 运行时 | 官方下载（不进本仓附件） |

## 附件命名

```text
{id}-{os}-{arch}-{version}.zip
{id}-{os}-{arch}-{version}.zip.sha256
manifest.json
```

示例：`captcha-solver-win-x64-1.0.0.zip`

## 本地打包 captcha-solver

```powershell
# 在 kiro_desk 旁执行（见 scripts/pack-captcha-solver.ps1）
pwsh -File scripts/pack-captcha-solver.ps1
```

产出：`dist/captcha-solver-win-x64-*.zip` + sha256。

## 发布 Release

```powershell
gh release create v1.0.0 `
  dist/captcha-solver-win-x64-1.0.0.zip `
  dist/captcha-solver-win-x64-1.0.0.zip.sha256 `
  manifest/manifest.json `
  --title "components v1.0.0" `
  --notes "Initial captcha-solver lean package + manifest"
```

## 用户侧（AstraDesk）

1. 打开 **浏览器组件** 页  
2. 安装 captcha-solver（在线或本地 bundle）  
3. 若无 `.venv`：在组件目录运行 `setup_venv.bat`（需本机 Python 3.10+）  
4. 安装 / 检测 Cloak 运行时  
5. 启动 Grok 浏览器服务  

## 安全

- 仅发布运行组件，**不含**卡密、邮箱域名列表、用户账号。
- zip 带 SHA256；主程序校验后再解压。
