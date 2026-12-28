@echo off
setlocal
chcp 65001 >nul
cd /d "%~dp0"

echo [1/4] 校验并生成 SUPOOL 图标资源...
go run ./cmd/genicons
if errorlevel 1 goto :err

echo [2/4] 整理 Go 模块依赖...
go mod tidy
if errorlevel 1 goto :err

echo [3/4] 编译数普智能日志服务软件（SUPOOL_Rsyslogs.exe）...
set CGO_ENABLED=0
wails build -clean -platform windows/amd64 -ldflags "-s -w"
if errorlevel 1 goto :err

echo [4/4] 编译完成！输出文件：build\bin\SUPOOL_Rsyslogs.exe
echo.
echo 离线 Windows 环境提示：如目标主机未预装 WebView2 Runtime，请将
echo   MicrosoftEdgeWebView2RuntimeInstallerX64.exe
echo 放置在 SUPOOL_Rsyslogs.exe 同级目录，或将 WebView2 Fixed Version 解压至同级
echo   WebView2Runtime
echo 目录即可离线免安装运行。
exit /b 0

:err
echo 编译失败，请检查 Go 与 Wails CLI 环境（可运行 wails doctor 排查）。
exit /b 1
