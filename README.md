# 数普智能日志服务（SUPOOL_Rsyslogs）

基于 **Go 1.22 + Wails v2 + SQLite（纯 Go `modernc.org/sqlite`，零 CGO 依赖）** 构建的企业级智能日志采集、远端 Linux Rsyslog 集中运维、SSH 断点增量拉取与 AI 双引擎分析平台。

项目采用数普 **SUPOOL** 统一品牌与多分辨率图标体系，同时支持 **Windows 独立桌面客户端（Wails v2）** 与 **Linux / 服务器无界面 Web 服务（`-headless`）** 双模式运行，并内置纯 Go 零依赖的 Microsoft Word (`.docx`) 报告导出器与专业打印排版引擎。

---

## 核心功能特性

### 1. 服务概览与本地 514 Rsyslog 接收服务
- **TCP / UDP 双协议监听**：默认监听 `0.0.0.0:514`（支持自定义监听地址、端口与开机自动启动监听），内置 **UDP / TCP 514 测试包一键自检**。
- **高并发防阻塞与容错解析**：
  - 4096 容量异步落盘队列、TCP 128 并发连接限流（30 秒读空闲超时）、64KB 单行超长截断保护。
  - 多格式日志解析器全面兼容 **JSON、RFC 5424、现代 ISO 时间戳 Rsyslog、RFC 3164 与纯文本**，自动提取 `Facility`、`Severity`（0~7）、归一化级别（`FATAL`/`ERROR`/`WARN`/`INFO`/`DEBUG`/`UNKNOWN`）与结构化 JSON 字段，不丢弃任何原始日志。
- **客户端访问控制（ACL）与 IPv6 管控**：支持精确 IP 与 CIDR 网段白名单（留空默认允许全部 IPv4 客户端，IPv6 默认关闭且可显式启用）。
- **可视化统计与本地归档**：展示 RFC 5424 日志级别分布、高频来源主机 TOP 8、概览页自动刷新（默认 10 分钟，可配置），并按来源 IP 分目录按日自动落盘归档（`logs/<source_ip>/<YYYY-MM-DD>.log`），支持单文件轮转（MB）、总容量上限淘汰（GB）与安全下载。

### 2. 日志中心与多维检索
- **统一汇聚**：集中展示来自本地 TCP/UDP 514、SSH 定时增量采集（`SSH`）以及远端快速拉取（`SSH-PULL`）的全部日志。
- **多维筛选与跨页勾选**：支持按时间范围、主机名、来源 IP、日志来源/应用、采集协议、日志级别（含 `ERR_PLUS` 快捷筛选）与关键词分页检索；支持跨页勾选查看完整详情（含原文与格式化 JSON）与批量删除。
- **多格式导出与打印**：支持将勾选日志或当前筛选结果一键导出为 **`.log`、`.csv`、`.jsonl`、Word (`.docx`)**，并支持详情白底排版打印。

### 3. AI 双引擎智能日志分析与报告归档
- **外部大模型深度研判**：
  - 自动适配 `/v1/chat/completions`、`/v1/completions` 与 `/v1` Base URL，兼容 OpenAI、DeepSeek、Ollama、LM Studio、vLLM 等接口。
  - 支持按服务器（IP + 主机）归组折叠连续重复日志以节省 Token，按输入 Token 上限自动分批（最多 6 批）、上下文超限时自动截断重试，超时最高支持 `600` 秒，支持自定义排查问题与补充提示词，并提供一键连通性测试。
- **内置离线智能日志专家引擎（零联网兜底）**：
  - 覆盖 **SSH 暴力破解、OOM Killer 强杀、磁盘空间/I/O 错误、内核崩溃/Segfault、Systemd 服务异常退出、特权提权/sudo 审计、网络超时/Conntrack 溢出** 7 大核心维度。
  - 自动输出综合风险评级（`HIGH`/`MEDIUM`/`LOW`/`NORMAL`）、整改优先级（`P0 紧急整改`/`P1 优先整改`/`P2 建议关注`）、影响主机、风险分析、修改意见、参考加固命令与回滚提示；外部大模型未启用或调用失败时自动降级兜底。
- **历史报告持久化与专业 Word / 打印输出**：
  - 自动以「主机 IP + 日期时间」命名归档至 SQLite，支持按日期范围、主机 IP、风险评级分页检索，列表行支持直接查看、导出 Word、打印与删除。
  - **Word (`.docx`) 导出与 `@media print` 排版打印**统一采用结构化横向报告格式：
    - **完整元信息栏**：报告编号、评估范围、关联批次、综合风险等级、分析模式 / 模型、待整改建议数 / 耗时。
    - **一、总体评估摘要**：完整输出评估摘要结论及指定分析关注点。
    - **二、逐项整改优先级与修改意见**：6 列表格完整呈现优先级、主机/范围、检查项/分类、当前核查结果、风险分析与修改意见、参考加固命令与回滚提示。
    - **三、完整评估报告原文**：解析 Markdown 标题、有序/无序列表、引用、加粗、行内代码及 `bash` 等代码块排版，并优化 `@media print` 表格固定布局与代码块自动换行，避免打印截断。

### 4. 右侧通知栏与独立「通知中心」模块
- **全面取代弹出框**：项目内所有操作反馈提示及危险操作确认（替代原生 `confirm()`）均改造为右侧悬浮通知卡片与自定义确认弹窗，杜绝桌面端 `wails.localhost` 原生弹窗。
- **后台固化 60 秒策略**：右侧悬浮通知栏后台固化 `60` 秒自动消失（带实时秒数倒计时与进度条），同时支持随时手动点击「确认」立即消失并标记已确认，或点击「历史」直达通知中心。
- **独立「通知中心」模块**：通过 SQLite 持久化记录系统运行期间的全部历史通知，左侧导航栏实时显示未读角标，支持 4 项统计 KPI、按级别/确认状态/来源模块/关键词筛选、查看完整通知详情、单条/全部标记已确认、单条删除与清空历史。

### 5. 远端 Rsyslog 运维与 SSH 主动增量采集
- **远端 Linux Rsyslog 一键运维**：
  - 并发巡检远端主机的 `rsyslog` / `systemd-journald` 运行状态、现有远程转发规则与 `/var/log` 占用体积，自动判定集中转发合规性并持久化巡检历史。
  - 一键向远端下发 `/etc/rsyslog.d/99-supool-rsyslogs-forward.conf` 转发规则（TCP `@@` / UDP `@`）并重载 `rsyslog`。
  - 支持按日志源（`syslog`、`auth`、`journal-err`、`kern`）一键 SSH 快速拉取入库与归档。
- **SSH 主动增量采集与主机管理**：
  - 支持主机分组、**跳板机（Jump Host）**、密码 / PEM 私钥文本 / 本地私钥文件路径（均支持私钥口令）三种认证方式。
  - **免手工指纹校验**：默认自动信任远程主机 SSH 公钥指纹，添加或 CSV 批量导入主机后无需手工探测指纹即可直接连通与采集。
  - **非 `root` 用户默认 `sudo -n` 免密读日志**：针对非 `root` 账号在连通性测试、日志目录扫描（`find` / `stat`）、普通与 `.gz` 日志增量读取（`tail` / `gzip`）、远端 Rsyslog 巡检与按源拉取时自动检测并启用免密 `sudo -n` 提权读取；`root` 用户直连执行，无免密 `sudo` 权限时自动回退直读且不挂起等待密码。
  - 支持多目录递归扫描 `/var/log`（含 `.gz` 轮转压缩日志）、基于 `inode + offset` 断点续传与 SHA-256 行指纹去重、**分台 1 分钟错峰自动调度**（超过 60 台主机自动扩大轮询周期），以及 UTF-8 CSV 模板下载与批量导入（兼容 12 列完整模板及旧版格式）。

### 6. 企业级安全与 Windows 桌面增强
- **双层凭据加密与脱敏**：
  - Windows 平台默认采用 **DPAPI（绑定当前用户）+ AES-256-GCM** 双层加密；Linux/容器环境支持通过 `SUPOOL_RSYSLOGS_KEY`（64 位 Hex）环境变量注入主密钥或使用 `0600` 权限本地密钥文件。
  - SSH 密码、私钥、私钥口令与 AI API Key 均以密文存库，前端接口仅返回脱敏状态，错误消息自动剔除敏感凭据。
- **SQLite 一致性热备份与自动清理**：采用 `VACUUM INTO` 实现运行中无锁一致性热备份（`.db`），并按小时自动执行保留天数、数据库最大条数与归档总容量上限清理。
- **Windows 桌面体验**：单实例运行锁、离线 WebView2 运行时检测与 Fixed Version / 离线安装包引导、关闭窗口最小化至系统托盘（含右键菜单与气泡提示）、Windows 注册表开机自启动及 `--minimized` 静默启动。

---

## 目录结构

```text
.
├── main.go                              # 双模式启动入口（Wails v2 桌面端 + -headless 无界面 Web 服务）
├── app.go                               # 核心应用控制器（生命周期、业务逻辑、Wails 桌面绑定）
├── web.go                               # 统一 HTTP REST API 与内嵌前端静态资源服务
├── app_test.go                          # 端到端集成测试（514 收包、归档、AI、Word、通知中心、热备份）
├── wails.json                           # Wails v2 应用元数据配置
├── build_windows.bat                    # Windows 一键编译脚本（含 GOPROXY 自动切换与回退构建）
├── cmd/
│   └── genicons/main.go                 # 生成 SUPOOL 多分辨率 ICO/PNG 与 Windows COFF (.syso) 资源
├── build/
│   ├── appicon.png / appicon.ico        # SUPOOL 品牌多分辨率图标
│   └── windows/                         # Windows 图标、版本信息与 DPI 清单
├── dist/
│   ├── SUPOOL_Rsyslogs-windows-amd64.exe
│   ├── SUPOOL_Rsyslogs-windows-aarch64.exe
│   └── SHA256SUMS.txt                   # 预编译产物 SHA-256 校验文件
├── frontend/dist/                       # 内嵌前端资源（index.html / app.js / styles.css / SUPOOL Logo）
└── internal/
    ├── access/                          # 客户端 IP / CIDR 白名单访问控制与 IPv6 策略（含单元测试）
    ├── ai/                              # AI 双引擎（大模型分批适配 + 离线 7 大类专家引擎，含单元测试）
    ├── autostart/                       # Windows 注册表开机自启动管理
    ├── collector/                       # 本地 514 TCP/UDP Rsyslog 接收服务与自检发包
    ├── exporter/                        # 纯 Go Microsoft Word (.docx) 横向报告构建器
    ├── model/                           # 统一数据模型与默认常量（含 NotifyAutoCloseSeconds = 60）
    ├── parser/                          # JSON / RFC5424 / ISO / RFC3164 多格式日志解析器（含单元测试）
    ├── security/                        # DPAPI + AES-256-GCM 凭据加密与敏感信息脱敏（含单元测试）
    ├── sshcollector/                    # SSH 断点增量采集、免密 sudo 读日志、跳板机与远端运维（含单元测试）
    ├── storage/                         # SQLite WAL 存储（含通知中心与热备份）及按源 IP 归档写入器
    ├── tray/                            # Windows 原生系统托盘管理
    └── webview2/                        # Windows WebView2 运行时检测与离线引导
```

---

## 命令行参数与环境变量

### 命令行参数

| 参数 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `--headless` / `-headless` | `false` | 启用无界面 Web 服务模式（适用于 Linux / Windows Server 后台部署） |
| `--listen` / `-listen` | `127.0.0.1:8514` | `-headless` 模式下 Web 管理界面与 REST API 监听地址 |
| `--data` / `-data` | `<程序目录>/data` | 自定义 SQLite 数据库与加密主密钥存储目录 |
| `--minimized` / `-minimized` | `false` | 桌面端启动后直接静默最小化到系统托盘 |
| `--webview2-path` / `-webview2-path` | 自动检测 | 指定离线 WebView2 Fixed Version 运行时目录 |

### 环境变量

- `SUPOOL_RSYSLOGS_KEY`：可选，64 位十六进制字符串（32 字节 AES-256 主密钥），适用于 Linux / 容器化部署场景下外部注入凭据加密主密钥。

---

## 核心 REST API 接口

前端与桌面端统一调用以下内嵌 HTTP 接口：

| 分类 | 接口路径 | 方法 | 说明 |
| :--- | :--- | :--- | :--- |
| 全局状态 | `/api/state` | `GET` | 汇总服务状态、统计指标、配置、主机、巡检、通知历史与 60 秒固化策略 |
| 514 服务 | `/api/service/{start,stop,restart,test-send}` | `POST` | 本地 TCP/UDP 514 服务启停重启与自检测试发包 |
| 日志管理 | `/api/logs`、`/api/logs/by-ids`、`/api/logs/purge` | `GET`/`POST`/`DELETE` | 多维分页检索、按 ID 读取详情、批量删除与过期清理 |
| 日志导出与归档 | `/api/logs/export`、`/api/logs/archives`、`/api/logs/archives/download` | `GET` | 导出 `.log`/`.csv`/`.jsonl`/`.docx` 及按源 IP 归档文件浏览下载 |
| AI 分析与报告 | `/api/ai/{config,test,analyze,reports}` | `GET`/`POST`/`DELETE` | AI 模型加密配置、连通性测试、日志分析与历史报告检索删除 |
| Word 报告导出 | `/api/ai/reports/export-docx` | `GET`/`POST` | 导出结构化 AI 评估报告 Word (`.docx`) 文档 |
| 通知中心 | `/api/notifications`、`/api/notifications/ack` | `GET`/`POST`/`DELETE` | 历史通知查询、写入、单条/全部确认与单条/全部删除 |
| SSH 主机管理 | `/api/ssh/{tasks,test,run,select-key,csv-template,import-csv}` | `GET`/`POST`/`DELETE` | 主机增删改查、连通测试、立即增量采集与 CSV 批量导入 |
| 远端 Rsyslog 运维 | `/api/remote/{inspect,checks,configure-forward,pull}` | `GET`/`POST` | 远端 Rsyslog 巡检、集中转发配置下发与按源快速拉取 |
| 系统与桌面 | `/api/settings`、`/api/db/backup`、`/api/desktop/hide-tray`、`/api/shutdown` | `GET`/`POST` | 系统配置保存、SQLite 热备份下载、托盘隐藏与优雅退出 |

---

## 本地数据持久化

默认在 `<程序目录>/data/supool_rsyslogs.db`（SQLite WAL 模式）持久化以下核心数据表：
- `logs`：统一日志记录（含多维索引与去重指纹索引）
- `settings`：系统监听/存储/运行配置与加密 AI 接口配置
- `ssh_tasks` / `ssh_checkpoints` / `ssh_batches`：远端主机密文配置、文件 `inode + offset` 采集断点与历史批次
- `remote_checks`：远端 Linux Rsyslog / journald 巡检记录
- `ai_reports`：AI 历史评估报告（含风险等级、摘要、结构化异常卡片与原文）
- `notifications`：通知中心全量历史通知及确认状态记录
- `audit_events`：安全策略与操作审计日志

---

## 构建与运行

### 1. 直接下载预编译正式包
仓库 `dist/` 目录及 [GitHub Releases](https://github.com/shaofeng-zhang/ai_rsyslogs/releases) 提供预编译 Windows 正式包（含 `dist/SHA256SUMS.txt` 校验文件），下载后双击即可运行。

> **离线 Windows 机器提示**：如目标机器未安装 Edge WebView2 Runtime，请将 `MicrosoftEdgeWebView2RuntimeInstallerX64.exe` 放在可执行文件同目录，或将 WebView2 Fixed Version 解压至同目录的 `WebView2Runtime` 文件夹中。

### 2. Windows 桌面版源码构建

直接运行根目录一键编译脚本（已内置国内 `GOPROXY=https://goproxy.cn,direct` 自动切换、自动定位/安装 Wails CLI 及无 Wails 时 `.syso` 图标嵌入回退编译）：

```bat
build_windows.bat
```

或在 Linux / Windows 命令行手动交叉编译（纯 Go 零 CGO，自动嵌入 7 档 SUPOOL 图标与 PerMonitorV2 DPI 清单）：

```bash
go test -v ./...
go run ./cmd/genicons -syso -arch amd64
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -tags desktop,production -ldflags "-s -w -H windowsgui" -o dist/SUPOOL_Rsyslogs-windows-amd64.exe .
rm -f rsrc_windows_amd64.syso
```

放行 Windows 防火墙 514 端口（管理员 PowerShell）：

```powershell
New-NetFirewallRule -DisplayName "SUPOOL_Rsyslogs TCP 514" -Direction Inbound -Protocol TCP -LocalPort 514 -Action Allow
New-NetFirewallRule -DisplayName "SUPOOL_Rsyslogs UDP 514" -Direction Inbound -Protocol UDP -LocalPort 514 -Action Allow
```

### 3. Linux / 服务器无界面模式（`-headless`）

```bash
go build -tags webkit2_41 -o SUPOOL_Rsyslogs .
./SUPOOL_Rsyslogs -headless -listen 0.0.0.0:8514 -data ./data
```

> 提示：Linux 下绑定 `514` 特权端口需 `root` 权限或执行 `sudo setcap cap_net_bind_service=+ep ./SUPOOL_Rsyslogs`，也可在「系统与 AI 设置」中修改为非特权端口（如 `1514`）。

---

## 开源协议

本项目采用 [MIT License](LICENSE) 开源。
