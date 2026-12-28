//go:build windows

package webview2

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unicode/utf16"
	"unsafe"
)

const (
	webview2ClientGUID = "{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}"
	hkeyCurrentUser    = uintptr(0x80000001)
	hkeyLocalMachine   = uintptr(0x80000002)
	keyQueryValue      = 0x0001
	errSuccess         = 0
	errMoreData        = 234

	mbYesNo         = 0x00000004
	mbRetryCancel   = 0x00000005
	mbIconError     = 0x00000010
	mbIconWarning   = 0x00000030
	mbSetForeground = 0x00010000
	mbTopMost       = 0x00040000

	idYes   = 6
	idRetry = 4

	ofnFileMustExist = 0x00001000
	ofnPathMustExist = 0x00000800
	ofnNoChangeDir   = 0x00000008

	seeMaskNoCloseProcess = 0x00000040
	swShowNormal          = 1
	errElevationRequired  = 740
)

var (
	modAdvapi32          = syscall.NewLazyDLL("advapi32.dll")
	modUser32            = syscall.NewLazyDLL("user32.dll")
	modShell32           = syscall.NewLazyDLL("shell32.dll")
	modComdlg32          = syscall.NewLazyDLL("comdlg32.dll")
	procRegOpenKeyExW    = modAdvapi32.NewProc("RegOpenKeyExW")
	procRegQueryValueExW = modAdvapi32.NewProc("RegQueryValueExW")
	procRegCloseKey      = modAdvapi32.NewProc("RegCloseKey")
	procMessageBoxW      = modUser32.NewProc("MessageBoxW")
	procGetOpenFileNameW = modComdlg32.NewProc("GetOpenFileNameW")
	procShellExecuteExW  = modShell32.NewProc("ShellExecuteExW")
)

// Info 描述当前检测到的 Microsoft Edge WebView2 运行环境信息。
type Info struct {
	Available   bool   `json:"available"`
	Mode        string `json:"mode"`        // evergreen | fixed | missing
	Version     string `json:"version"`     // Evergreen 版本号或 Fixed 说明
	BrowserPath string `json:"browserPath"` // Fixed Version 离线目录（传入 windows.Options.WebviewBrowserPath）
	Source      string `json:"source"`
}

type openFileNameW struct {
	LStructSize       uint32
	HwndOwner         uintptr
	HInstance         uintptr
	LpstrFilter       *uint16
	LpstrCustomFilter *uint16
	NMaxCustFilter    uint32
	NFilterIndex      uint32
	LpstrFile         *uint16
	NMaxFile          uint32
	LpstrFileTitle    *uint16
	NMaxFileTitle     uint32
	LpstrInitialDir   *uint16
	LpstrTitle        *uint16
	Flags             uint32
	NFileOffset       uint16
	NFileExtension    uint16
	LpstrDefExt       *uint16
	LCustData         uintptr
	LpfnHook          uintptr
	LpTemplateName    *uint16
	PvReserved        uintptr
	DwReserved        uint32
	FlagsEx           uint32
}

type shellExecuteInfoW struct {
	CbSize         uint32
	FMask          uint32
	Hwnd           uintptr
	LpVerb         *uint16
	LpFile         *uint16
	LpParameters   *uint16
	LpDirectory    *uint16
	NShow          int32
	HInstApp       uintptr
	LpIDList       uintptr
	LpClass        *uint16
	HkeyClass      uintptr
	DwHotKey       uint32
	HIconOrMonitor uintptr
	HProcess       uintptr
}

func utf16Ptr(s string) *uint16 {
	u := utf16.Encode([]rune(s))
	u = append(u, 0)
	return &u[0]
}

func currentExePath() string {
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	return exe
}

func queryRegString(root uintptr, subKey, valueName string) (string, bool) {
	var hKey uintptr
	r1, _, _ := procRegOpenKeyExW.Call(
		root,
		uintptr(unsafe.Pointer(utf16Ptr(subKey))),
		0,
		keyQueryValue,
		uintptr(unsafe.Pointer(&hKey)),
	)
	if r1 != errSuccess {
		return "", false
	}
	defer procRegCloseKey.Call(hKey)

	valPtr := utf16Ptr(valueName)
	var valType uint32
	var bufLen uint32
	r1, _, _ = procRegQueryValueExW.Call(
		hKey,
		uintptr(unsafe.Pointer(valPtr)),
		0,
		uintptr(unsafe.Pointer(&valType)),
		0,
		uintptr(unsafe.Pointer(&bufLen)),
	)
	if (r1 != errSuccess && r1 != errMoreData) || bufLen == 0 {
		return "", false
	}
	buf := make([]uint16, (bufLen+1)/2)
	r1, _, _ = procRegQueryValueExW.Call(
		hKey,
		uintptr(unsafe.Pointer(valPtr)),
		0,
		uintptr(unsafe.Pointer(&valType)),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&bufLen)),
	)
	if r1 != errSuccess {
		return "", false
	}
	n := len(buf)
	for n > 0 && buf[n-1] == 0 {
		n--
	}
	return strings.TrimSpace(string(utf16.Decode(buf[:n]))), true
}

func isValidFixedWebView2Dir(dir string) bool {
	if strings.TrimSpace(dir) == "" {
		return false
	}
	exePath := filepath.Join(dir, "msedgewebview2.exe")
	if st, err := os.Stat(exePath); err == nil && !st.IsDir() {
		return true
	}
	return false
}

func findFixedWebView2Dir(customPath string) string {
	candidates := []string{}
	if strings.TrimSpace(customPath) != "" {
		candidates = append(candidates, customPath)
	}
	if exe := currentExePath(); exe != "" {
		base := filepath.Dir(exe)
		candidates = append(candidates,
			filepath.Join(base, "WebView2Runtime"),
			filepath.Join(base, "WebView2"),
			filepath.Join(base, "runtime", "WebView2"),
			filepath.Join(base, "runtime", "WebView2Runtime"),
		)
	}
	for _, dir := range candidates {
		if isValidFixedWebView2Dir(dir) {
			if abs, err := filepath.Abs(dir); err == nil {
				return abs
			}
			return dir
		}
	}
	return ""
}

// Detect 依次检测本地 Fixed Version 离线目录与系统 Evergreen WebView2 注册表项。
func Detect(customPath string) Info {
	if fixedDir := findFixedWebView2Dir(customPath); fixedDir != "" {
		return Info{
			Available:   true,
			Mode:        "fixed",
			Version:     "Fixed Version（本地免安装）",
			BrowserPath: fixedDir,
			Source:      fixedDir,
		}
	}

	checks := []struct {
		root   uintptr
		subKey string
		label  string
	}{
		{
			hkeyLocalMachine,
			`SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\` + webview2ClientGUID,
			"系统级 Evergreen (HKLM WOW6432Node)",
		},
		{
			hkeyLocalMachine,
			`SOFTWARE\Microsoft\EdgeUpdate\Clients\` + webview2ClientGUID,
			"系统级 Evergreen (HKLM)",
		},
		{
			hkeyCurrentUser,
			`Software\Microsoft\EdgeUpdate\Clients\` + webview2ClientGUID,
			"用户级 Evergreen (HKCU)",
		},
	}
	for _, c := range checks {
		if pv, ok := queryRegString(c.root, c.subKey, "pv"); ok && pv != "" && pv != "0.0.0.0" {
			return Info{
				Available: true,
				Mode:      "evergreen",
				Version:   pv,
				Source:    c.label,
			}
		}
	}

	return Info{
		Available: false,
		Mode:      "missing",
		Source:    "未检测到 WebView2 Runtime",
	}
}

func findLocalInstaller() string {
	exe := currentExePath()
	if exe == "" {
		return ""
	}
	base := filepath.Dir(exe)
	dirs := []string{
		base,
		filepath.Join(base, "deps"),
		filepath.Join(base, "runtime"),
		filepath.Join(base, "webview2"),
		filepath.Join(base, "tools"),
	}
	preferredNames := []string{
		"MicrosoftEdgeWebView2RuntimeInstallerX64.exe",
		"MicrosoftEdgeWebView2RuntimeInstallerX86.exe",
		"MicrosoftEdgeWebView2RuntimeInstallerARM64.exe",
		"MicrosoftEdgeWebview2Setup.exe",
	}
	for _, dir := range dirs {
		for _, name := range preferredNames {
			p := filepath.Join(dir, name)
			if st, err := os.Stat(p); err == nil && !st.IsDir() {
				return p
			}
		}
	}
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			low := strings.ToLower(e.Name())
			if strings.HasSuffix(low, ".exe") && strings.Contains(low, "webview2") &&
				(strings.Contains(low, "install") || strings.Contains(low, "setup") || strings.Contains(low, "runtime")) {
				return filepath.Join(dir, e.Name())
			}
		}
	}
	return ""
}

func showMessageBox(title, body string, flags uint32) int {
	ret, _, _ := procMessageBoxW.Call(
		0,
		uintptr(unsafe.Pointer(utf16Ptr(body))),
		uintptr(unsafe.Pointer(utf16Ptr(title))),
		uintptr(flags),
	)
	return int(ret)
}

func pickOfflineInstaller(initDir string) string {
	fileBuf := make([]uint16, 4096)
	filterRaw := "WebView2 离线安装包 (*.exe)\x00*webview2*.exe;*.exe\x00所有文件 (*.*)\x00*.*\x00\x00"
	filterUTF16 := utf16.Encode([]rune(filterRaw))

	ofn := openFileNameW{
		LStructSize: uint32(unsafe.Sizeof(openFileNameW{})),
		LpstrFilter: &filterUTF16[0],
		LpstrFile:   &fileBuf[0],
		NMaxFile:    uint32(len(fileBuf)),
		LpstrTitle:  utf16Ptr("选择本地 Microsoft Edge WebView2 离线安装包 (.exe)"),
		Flags:       ofnFileMustExist | ofnPathMustExist | ofnNoChangeDir,
	}
	if initDir != "" {
		ofn.LpstrInitialDir = utf16Ptr(initDir)
	}
	ret, _, _ := procGetOpenFileNameW.Call(uintptr(unsafe.Pointer(&ofn)))
	if ret == 0 {
		return ""
	}
	n := 0
	for n < len(fileBuf) && fileBuf[n] != 0 {
		n++
	}
	return strings.TrimSpace(string(utf16.Decode(fileBuf[:n])))
}

func runInstallerAndWait(installerPath string) error {
	launch := func(verb string) error {
		sei := shellExecuteInfoW{
			CbSize:      uint32(unsafe.Sizeof(shellExecuteInfoW{})),
			FMask:       seeMaskNoCloseProcess,
			LpVerb:      utf16Ptr(verb),
			LpFile:      utf16Ptr(installerPath),
			LpDirectory: utf16Ptr(filepath.Dir(installerPath)),
			NShow:       swShowNormal,
		}
		ret, _, callErr := procShellExecuteExW.Call(uintptr(unsafe.Pointer(&sei)))
		if ret == 0 {
			return callErr
		}
		if sei.HProcess != 0 {
			defer syscall.CloseHandle(syscall.Handle(sei.HProcess))
			_, _ = syscall.WaitForSingleObject(syscall.Handle(sei.HProcess), syscall.INFINITE)
		}
		return nil
	}

	err := launch("open")
	if err != nil {
		if errno, ok := err.(syscall.Errno); ok && errno == errElevationRequired {
			return launch("runas")
		}
	}
	return err
}

// EnsureReady 在 Wails 窗口初始化前检测 WebView2 运行环境；
// 若未安装，弹窗提示并支持一键启动同目录离线安装包或手动选择本地离线包。
func EnsureReady(customPath string) (Info, bool) {
	info := Detect(customPath)
	if info.Available {
		return info, true
	}

	exeDir := ""
	if exe := currentExePath(); exe != "" {
		exeDir = filepath.Dir(exe)
	}

	for {
		localInstaller := findLocalInstaller()
		var installerToRun string

		if localInstaller != "" {
			msg := fmt.Sprintf(
				"检测到当前 Windows 系统尚未安装 Microsoft Edge WebView2 Runtime，数普智能日志服务软件无法直接启动。\n\n"+
					"已在本地检测到离线安装包：\n%s\n\n"+
					"• 点击「是(Y)」立即运行该离线安装包（安装完成后将自动启动程序）；\n"+
					"• 点击「否(N)」取消并退出程序。",
				localInstaller,
			)
			choice := showMessageBox("数普智能日志服务软件 · 缺少运行环境 (WebView2 Runtime)", msg, mbYesNo|mbIconWarning|mbSetForeground|mbTopMost)
			if choice != idYes {
				return info, false
			}
			installerToRun = localInstaller
		} else {
			msg := "检测到当前 Windows 系统尚未安装 Microsoft Edge WebView2 Runtime，数普智能日志服务软件无法直接启动。\n\n" +
				"【离线环境部署说明】\n" +
				"方式一（推荐）：将微软官方 Evergreen 独立离线安装包\n" +
				"  MicrosoftEdgeWebView2RuntimeInstallerX64.exe\n" +
				"拷贝至本机（放置于 SUPOOL_Rsyslogs.exe 同目录可自动识别）。\n\n" +
				"方式二（免安装便携）：将官方 Fixed Version 离线包解压至\n" +
				"  SUPOOL_Rsyslogs.exe 同目录的 WebView2Runtime 文件夹即可直接运行。\n\n" +
				"• 点击「是(Y)」手动浏览选择本机已有的 WebView2 离线安装包并立即安装；\n" +
				"• 点击「否(N)」退出程序。"
			choice := showMessageBox("数普智能日志服务软件 · 缺少运行环境 (WebView2 Runtime)", msg, mbYesNo|mbIconWarning|mbSetForeground|mbTopMost)
			if choice != idYes {
				return info, false
			}
			installerToRun = pickOfflineInstaller(exeDir)
			if installerToRun == "" {
				return info, false
			}
		}

		if err := runInstallerAndWait(installerToRun); err != nil {
			retry := showMessageBox(
				"数普智能日志服务软件 · 启动离线安装包失败",
				fmt.Sprintf("无法启动所选离线安装包：\n%s\n\n错误原因：%v\n\n点击「重试」重新选择安装包，或点击「取消」退出。", installerToRun, err),
				mbRetryCancel|mbIconError|mbSetForeground|mbTopMost,
			)
			if retry == idRetry {
				continue
			}
			return info, false
		}

		info = Detect(customPath)
		if info.Available {
			return info, true
		}

		retry := showMessageBox(
			"数普智能日志服务软件 · 尚未检测到 WebView2 Runtime",
			"安装程序已退出，但系统仍未检测到有效的 WebView2 Runtime（可能取消了安装或 UAC 授权）。\n\n点击「重试」重新检测或选择离线安装包，点击「取消」退出程序。",
			mbRetryCancel|mbIconWarning|mbSetForeground|mbTopMost,
		)
		if retry != idRetry {
			return info, false
		}
	}
}
