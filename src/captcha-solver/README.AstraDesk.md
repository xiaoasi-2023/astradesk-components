# AstraDesk 内置 captcha-solver（cloakbrowser）

本目录从 GPTGrok2API 的 `captcha-solver` **源码级配套**而来，供 Grok `browser_form` 使用。

## 为什么需要

系统 Chrome + chromedp 在 xAI 发码步易 `permission_denied` 403。
参考生产路径使用 **CloakBrowser** 反检测浏览器，经本服务 HTTP API 驱动：

```text
POST /xai/session/start
POST /xai/session/send-email
POST /xai/session/verify-email
POST /xai/session/signup
POST /xai/session/authorize-device
```

默认监听：`http://127.0.0.1:8877`（本机无 Bearer）。

## 首次安装（每台机器一次）

需要已安装 **Python 3.10+**。

```bat
cd third_party\captcha-solver
setup_venv.bat
```

会创建 `.venv` 并 `pip install -r requirements.txt`（含 `cloakbrowser`）。

## 手动启动

```bat
run.bat
```

或：

```bat
.venv\Scripts\python.exe -m uvicorn server:app --host 127.0.0.1 --port 8877
```

## 与 AstraDesk 的关系

- 主程序在 Grok 注册前会 **探测** `XAIBridgeURL`（默认 `http://127.0.0.1:8877`）
- 若未起来，会尝试 **自动拉起** 本目录 solver（见 `internal/registration/solverproc`）
- 进程退出时尽量结束子进程

打包发布时：把整个 `third_party/captcha-solver`（可含预置 `.venv`，体积大）随安装包分发，并确保目标机有 VC 运行库等 cloak 所需依赖。

## 体积说明

- 源码本身很小
- `.venv` + cloakbrowser 浏览器运行时 **可达数百 MB～GB 级**
- 不适合「纯单文件 exe 零附属」；适合「主程序 + solver 目录」

## 上游

源自 [Xesoxeee/xai-grok-mass captcha-solver](https://github.com/Xesoxeee/xai-grok-mass) / GPTGrok2API bundle；AstraDesk 侧仅做捆绑与自动启停，不修改其协议语义。
