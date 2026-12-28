@echo off
setlocal EnableDelayedExpansion
cd /d "%~dp0"

echo ============================================================
echo   SUPOOL_Rsyslogs Windows Build Script
echo ============================================================

where go >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Go is not installed or not in PATH.
    goto :err
)

REM Auto-configure China Go module mirror when GOPROXY is unset or points to proxy.golang.org
for /f "delims=" %%p in ('go env GOPROXY') do set "CUR_GOPROXY=%%p"
if "!CUR_GOPROXY!"=="" (
    set "GOPROXY=https://goproxy.cn,direct"
) else (
    echo !CUR_GOPROXY! | findstr /i "proxy.golang.org" >nul
    if not errorlevel 1 (
        echo [INFO] Switching GOPROXY to https://goproxy.cn,direct ...
        set "GOPROXY=https://goproxy.cn,direct"
    )
)

REM Ensure GOPATH\bin is in PATH so installed wails.exe can be found
for /f "delims=" %%g in ('go env GOPATH') do set "GO_GOPATH=%%g"
if not "!GO_GOPATH!"=="" (
    set "PATH=!GO_GOPATH!\bin;!PATH!"
)

REM Clean any leftover temporary .syso before running tests or wails build
if exist "rsrc_windows_amd64.syso" del /f /q "rsrc_windows_amd64.syso"

echo [1/4] Generating multi-resolution SUPOOL icon resources...
go run ./cmd/genicons
if errorlevel 1 goto :err

echo [2/4] Downloading Go dependencies...
go mod tidy
if errorlevel 1 goto :err

echo [3/4] Running unit tests...
go test ./...
if errorlevel 1 goto :err

echo [4/4] Building SUPOOL_Rsyslogs.exe (windows/amd64, CGO_ENABLED=0)...
set "CGO_ENABLED=0"

where wails >nul 2>&1
if errorlevel 1 (
    echo [INFO] Wails CLI not found in PATH. Installing wails v2.9.2...
    go install github.com/wailsapp/wails/v2/cmd/wails@v2.9.2
)

where wails >nul 2>&1
if not errorlevel 1 (
    wails build -clean -platform windows/amd64 -ldflags "-s -w"
    if errorlevel 1 goto :err
) else (
    echo [WARN] Wails CLI unavailable, embedding SUPOOL shell icon via .syso and using direct go build...
    go run ./cmd/genicons -syso
    if errorlevel 1 goto :err
    if not exist "build\bin" mkdir "build\bin"
    go build -tags desktop,production -ldflags "-s -w -H windowsgui" -o "build\bin\SUPOOL_Rsyslogs.exe" .
    set "BUILD_RC=!ERRORLEVEL!"
    if exist "rsrc_windows_amd64.syso" del /f /q "rsrc_windows_amd64.syso"
    if not "!BUILD_RC!"=="0" goto :err
)

echo.
echo [DONE] Build succeeded: build\bin\SUPOOL_Rsyslogs.exe
echo.
echo Note for offline Windows machines without WebView2 Runtime:
echo   Place MicrosoftEdgeWebView2RuntimeInstallerX64.exe next to SUPOOL_Rsyslogs.exe,
echo   or extract WebView2 Fixed Version into a "WebView2Runtime" folder next to the exe.
echo.
pause
exit /b 0

:err
if exist "rsrc_windows_amd64.syso" del /f /q "rsrc_windows_amd64.syso"
echo.
echo [ERROR] Build failed!
echo Troubleshooting tips:
echo   1. Run: go env -w GOPROXY=https://goproxy.cn,direct
echo   2. Install Wails CLI: go install github.com/wailsapp/wails/v2/cmd/wails@v2.9.2
echo   3. Ensure GOPATH\bin is in your PATH
echo.
pause
exit /b 1
