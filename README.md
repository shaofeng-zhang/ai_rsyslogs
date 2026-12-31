# 数普智能日志服务（SUPOOL_Rsyslogs）

基于 **Go + Wails v2 + SQLite（纯 Go 无 CGO 依赖）** 构建的企业级智能日志收集、远端 Rsyslog 运维与 AI 分析平台。本项目完整融合了原 `Supool_rsyslogs`（数普日志收集与分析平台）与 `aiLogs`（智能日志服务软件）的全部核心能力，采用数普 SUPOOL 统一品牌与图标体系，同时支持 **Windows 独立桌面客户端** 与 **Linux 无界面 Web 服务（`-headless`）** 双模式运行。

---

## 核心功能特性

### 1. 本地 Rsyslog 514 接收服务与访问控制
- **双协议监听**：原生支持 TCP / UDP（默认 `0.0.0.0:514`，支持自定义地址与端口），支持界面一键启动、停止、重启以及 **UDP / TCP 测试包一键自检**。
- **客户端白名单 ACL & IPv6 管控**：支持精确 IP 与 CIDR 网段白名单（留空默认允许全部 IPv4 客户端），IPv6 默认关闭且可显式启用。
- **高并发防阻塞与增强解析**：内置 4096 异步落盘队列、TCP 128 并发连接限流与 64KB 单行超长截断保护；解析器全面兼容 **JSON、RFC 5424、现代 ISO 时间戳 Rsyslog、RFC 3164 与纯文本 Key-Value**。

### 2. 安全持久化、按源 IP 分目录归档与多格式导出
- **SQLite WAL 持久化**：支持多维筛选（时间范围、主机名、来源 IP、日志来源/应用、协议、级别、关键词）、跨页多选、批量删除、按保留天数/最大条数自动与手动清理，以及 **`VACUUM INTO` 无锁热备份**。
- **按来源 IP 分目录按日归档**：自动落盘至 `logs/<source_ip>/<YYYY-MM-DD>.log`，支持单文件上限轮转（MB）、全部日志总容量上限自动淘汰（GB）、归档文件列表浏览与安全下载。
- **全格式导出与打印**：支持所选或筛选日志一键导出为 **Word (`.docx`)、`.log`、`.csv`、`.jsonl`**，并支持干净白底排版打印。

### 3. 远端 Rsyslog 运维与 SSH 主动增量采集
- **远端 Rsyslog 一键巡检与转发下发**：
  - 并发巡检远端 Linux 主机的 `rsyslog` / `systemd-journald` 状态、现有远程转发规则与 `/var/log` 体积，自动判定集中转发合规性。
  - 一键向远端下发 `/etc/rsyslog.d/99-supool-rsyslogs-forward.conf` 转发规则（支持 TCP `@@` / UDP `@`）指向本机 514 端口。
  - 支持按日志源（`syslog` / `auth` / `journal-err` / `kern`）一键 SSH 快速拉取入库。
- **SSH 定时断点增量采集**：
  - 支持主机分组、**跳板机（Jump Host）**、密码 / PEM 私钥文本 / 本地私钥文件（含口令）三种认证方式。
  - 默认自动信任远程主机 SSH 公钥指纹（免去手工指纹探测），非 `root` 用户自动采用免密 `sudo -n` 模式读取受限日志。
  - 多目录递归扫描 `/var/log`（支持 `.gz` 轮转压缩日志）、`inode + offset` 断点续传与 SHA-256 行指纹去重。
  - 支持 **分台 1 分钟错峰自动调度**（超过 60 台主机自动扩大轮询周期），并支持 **CSV 模板下载与文件/文本批量导入**。

### 4. AI 双引擎智能日志分析
- **外部大模型深度研判**：自动适配 `/v1/chat/completions`、`/v1/completions` 与 `/v1` Base URL（兼容 OpenAI / DeepSeek / Ollama / LM Studio / vLLM），超时最高支持 `600` 秒；支持按服务器归组折叠去重、输入 Token 预算自动分批、上下文超限自动截断重试、自定义排查问题与补充提示词，以及一键连通性测试。
- **内置离线智能日志专家引擎**：零联网依赖，覆盖 **SSH 暴力破解、OOM Killer、磁盘/I/O 故障、内核崩溃/Segfault、Systemd 服务异常、特权提权审计、网络超时/Conntrack 溢出** 7 大异常维度，自动输出风险评级、异常卡片与可执行排查命令；外部大模型未启用或调用失败时自动降级兜底。
- **历史报告归档与专业导出/打印**：自动以「主机 IP + 日期时间」命名入库，支持按日期范围、主机 IP、风险评级分页检索；支持导出 **Word (`.docx`)** 与优化排版打印（完整元信息栏、总体评估摘要、逐项整改优先级与修改意见/参考加固命令/回滚提示、Markdown 原文与代码块自动换行排版）。
- **右侧通知中心**：全面替代系统弹出框，右侧悬浮通知后台固化 60 秒自动消失或手动点击「确认」立即消失，并提供独立「通知中心」模块持久化记录历史所有通知。

### 5. 企业级安全与 Windows 桌面体验
- **双层凭据加密**：Windows 平台使用 **DPAPI（绑定当前用户）+ AES-256-GCM** 双层加密；Linux/容器环境支持 `SUPOOL_RSYSLOGS_KEY`（64 位 Hex）环境变量或 `0600` 权限密钥文件；所有错误提示均经过敏感信息脱敏。
- **Windows 桌面增强**：单实例运行锁、离线 WebView2 检测与 Fixed Version / 离线安装包引导、关闭窗口最小化到系统托盘（含托盘右键菜单与气泡提示）、Windows 开机自启动及 `--minimized` 静默启动参数。

---

## 目录结构

```text
.
├── main.go                     # 双模式启动入口（Wails v2 桌面端 + -headless Web 服务）
├── app.go                      # 核心应用控制器（生命周期、业务逻辑、Wails 绑定）
├── web.go                      # 统一 REST API 与内嵌静态资源服务
├── app_test.go                 # 端到端集成测试
├── cmd/genicons/main.go        # 从 SUPOOL 图标生成 appicon.png / icon.ico
├── build/                      # SUPOOL 图标与 Windows 清单资源
├── frontend/dist/              # 前端界面（SUPOOL 品牌 Logo、HTML/CSS/JS）
├── internal/
│   ├── access/                 # 客户端 IP / CIDR 访问控制与 IPv6 策略
│   ├── ai/                     # AI 双引擎（大模型分批适配 + 离线 7 大类专家引擎）
│   ├── autostart/              # Windows 注册表开机自启动
│   ├── collector/              # 本地 514 TCP/UDP Rsyslog 接收服务与自检
│   ├── exporter/               # 纯 Go Microsoft Word (.docx) 报告导出器
│   ├── model/                  # 统一数据模型与默认常量
│   ├── parser/                 # 多格式日志解析器（JSON/RFC5424/ISO/RFC3164）
│   ├── security/               # DPAPI + AES-256-GCM 凭据加密与错误脱敏
│   ├── sshcollector/           # SSH 增量断点采集、跳板机与远端 Rsyslog 运维
│   ├── storage/                # SQLite WAL 存储与按源 IP 分目录日志归档器
│   ├── tray/                   # Windows 原生系统托盘管理
│   └── webview2/               # Windows WebView2 运行时检测与离线引导
├── build_windows.bat           # Windows 一键编译脚本
└── wails.json                  # Wails v2 应用与版本配置
```

---

## 构建与运行

### 1. Windows 桌面版构建

直接双击或命令行运行一键编译脚本（已内置国内 `GOPROXY=https://goproxy.cn,direct` 自动切换、自动定位/安装 Wails CLI 及无 Wails 时自动回退 `go build`）：

```bat
build_windows.bat
```

或手动执行（**国内网络请先配置 Go 模块代理**）：

**CMD 命令行：**

```bat
go env -w GOPROXY=https://goproxy.cn,direct
go run ./cmd/genicons
go mod tidy
go test ./...
set CGO_ENABLED=0
REM 方式 A：使用 Wails CLI（自动嵌入 Windows 图标与清单）
go install github.com/wailsapp/wails/v2/cmd/wails@v2.9.2
wails build -clean -platform windows/amd64 -ldflags "-s -w"
REM 方式 B：未安装 Wails CLI 时直接纯 Go 编译
go build -tags desktop,production -ldflags "-s -w -H windowsgui" -o build\bin\SUPOOL_Rsyslogs.exe .
```

**PowerShell：**

```powershell
go env -w GOPROXY=https://goproxy.cn,direct
go run ./cmd/genicons
go mod tidy
go test ./...
$env:CGO_ENABLED="0"
wails build -clean -platform windows/amd64 -ldflags "-s -w"
```

编译产物：`build\bin\SUPOOL_Rsyslogs.exe`

放行 Windows 防火墙 514 端口（管理员 PowerShell）：

```powershell
New-NetFirewallRule -DisplayName "SUPOOL_Rsyslogs TCP 514" -Direction Inbound -Protocol TCP -LocalPort 514 -Action Allow
New-NetFirewallRule -DisplayName "SUPOOL_Rsyslogs UDP 514" -Direction Inbound -Protocol UDP -LocalPort 514 -Action Allow
```

### 2. Linux / 服务器无界面模式（`-headless`）

```bash
go build -tags webkit2_41 -o SUPOOL_Rsyslogs .
./SUPOOL_Rsyslogs -headless -listen 0.0.0.0:8514 -data ./data
```

> 提示：Linux 下绑定 514 特权端口需 `root` 权限或执行 `sudo setcap cap_net_bind_service=+ep ./SUPOOL_Rsyslogs`，也可在「系统与 AI 设置」中改为非特权端口（如 `1514`）。
