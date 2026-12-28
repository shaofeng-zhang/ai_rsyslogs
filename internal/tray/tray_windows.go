//go:build windows

package tray

import (
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"unicode/utf16"
	"unsafe"
)

const (
	wmNull          = 0x0000
	wmDestroy       = 0x0002
	wmClose         = 0x0010
	wmContextMenu   = 0x007B
	wmLButtonUp     = 0x0202
	wmLButtonDblClk = 0x0203
	wmRButtonUp     = 0x0205
	wmApp           = 0x8000
	wmTrayIcon      = wmApp + 1
	wmTrayNotify    = wmApp + 2

	nimAdd    = 0x00000000
	nimModify = 0x00000001
	nimDelete = 0x00000002

	nifMessage = 0x00000001
	nifIcon    = 0x00000002
	nifTip     = 0x00000004
	nifInfo    = 0x00000010
	niifInfo   = 0x00000001

	mfString    = 0x00000000
	mfUnchecked = 0x00000000
	mfChecked   = 0x00000008
	mfSeparator = 0x00000800

	tpmLeftAlign   = 0x0000
	tpmRightButton = 0x0002
	tpmBottomAlign = 0x0020
	tpmNoNotify    = 0x0080
	tpmReturnCmd   = 0x0100

	idiApplication = 32512

	menuShowWindow = 1001
	menuHideWindow = 1002
	menuAutoStart  = 1003
	menuQuitApp    = 1099
)

var (
	modKernel32 = syscall.NewLazyDLL("kernel32.dll")
	modUser32   = syscall.NewLazyDLL("user32.dll")
	modShell32  = syscall.NewLazyDLL("shell32.dll")

	procGetModuleHandleW       = modKernel32.NewProc("GetModuleHandleW")
	procRegisterClassExW       = modUser32.NewProc("RegisterClassExW")
	procCreateWindowExW        = modUser32.NewProc("CreateWindowExW")
	procDefWindowProcW         = modUser32.NewProc("DefWindowProcW")
	procDestroyWindow          = modUser32.NewProc("DestroyWindow")
	procGetMessageW            = modUser32.NewProc("GetMessageW")
	procTranslateMessage       = modUser32.NewProc("TranslateMessage")
	procDispatchMessageW       = modUser32.NewProc("DispatchMessageW")
	procPostMessageW           = modUser32.NewProc("PostMessageW")
	procPostQuitMessage        = modUser32.NewProc("PostQuitMessage")
	procRegisterWindowMessageW = modUser32.NewProc("RegisterWindowMessageW")
	procCreatePopupMenu        = modUser32.NewProc("CreatePopupMenu")
	procAppendMenuW            = modUser32.NewProc("AppendMenuW")
	procSetMenuDefaultItem     = modUser32.NewProc("SetMenuDefaultItem")
	procTrackPopupMenu         = modUser32.NewProc("TrackPopupMenu")
	procDestroyMenu            = modUser32.NewProc("DestroyMenu")
	procGetCursorPos           = modUser32.NewProc("GetCursorPos")
	procSetForegroundWindow    = modUser32.NewProc("SetForegroundWindow")
	procLoadIconW              = modUser32.NewProc("LoadIconW")
	procDestroyIcon            = modUser32.NewProc("DestroyIcon")
	procShellNotifyIconW       = modShell32.NewProc("Shell_NotifyIconW")
	procExtractIconExW         = modShell32.NewProc("ExtractIconExW")
)

type winPoint struct {
	X int32
	Y int32
}

type winMsg struct {
	HWnd    uintptr
	Message uint32
	WParam  uintptr
	LParam  uintptr
	Time    uint32
	Pt      winPoint
}

type wndClassExW struct {
	cbSize        uint32
	style         uint32
	lpfnWndProc   uintptr
	cbClsExtra    int32
	cbWndExtra    int32
	hInstance     uintptr
	hIcon         uintptr
	hCursor       uintptr
	hbrBackground uintptr
	lpszMenuName  *uint16
	lpszClassName *uint16
	hIconSm       uintptr
}

type notifyIconDataW struct {
	CbSize           uint32
	HWnd             uintptr
	UID              uint32
	UFlags           uint32
	UCallbackMessage uint32
	HIcon            uintptr
	SzTip            [128]uint16
	DwState          uint32
	DwStateMask      uint32
	SzInfo           [256]uint16
	UTimeout         uint32
	SzInfoTitle      [64]uint16
	DwInfoFlags      uint32
	GuidItem         [16]byte
	HBalloonIcon     uintptr
}

// Callbacks 定义托盘菜单与图标交互的回调集合。
type Callbacks struct {
	OnShow            func()
	OnHide            func()
	IsAutoStart       func() bool
	OnToggleAutoStart func()
	OnQuit            func()
}

// Manager 管理 Windows 原生系统托盘图标、Explorer 重启恢复、气泡通知与右键菜单。
type Manager struct {
	cb         Callbacks
	hwnd       atomic.Uintptr
	hIcon      uintptr
	nid        notifyIconDataW
	taskbarMsg uint32
	started    atomic.Bool
	closed     atomic.Bool

	notifyMu  sync.Mutex
	pendTitle string
	pendBody  string
}

// NewManager 创建增强型 Windows 系统托盘管理器。
func NewManager(cb Callbacks) *Manager {
	return &Manager{cb: cb}
}

func copyUTF16(dst []uint16, s string) {
	for i := range dst {
		dst[i] = 0
	}
	if len(dst) <= 1 {
		return
	}
	encoded := utf16.Encode([]rune(s))
	if len(encoded) >= len(dst) {
		encoded = encoded[:len(dst)-1]
	}
	copy(dst, encoded)
}

func utf16Ptr(s string) *uint16 {
	u := utf16.Encode([]rune(s))
	u = append(u, 0)
	return &u[0]
}

// Start 在独立锁定的 OS 线程上启动 Windows 系统托盘消息循环。
func (m *Manager) Start(tooltip string) {
	if !m.started.CompareAndSwap(false, true) {
		return
	}
	go m.runLoop(tooltip)
}

// Notify 弹出 Windows 系统托盘气泡通知。
func (m *Manager) Notify(title, body string) {
	if m == nil || m.closed.Load() {
		return
	}
	h := m.hwnd.Load()
	if h == 0 {
		return
	}
	m.notifyMu.Lock()
	m.pendTitle = title
	m.pendBody = body
	m.notifyMu.Unlock()
	_, _, _ = procPostMessageW.Call(h, wmTrayNotify, 0, 0)
}

// Stop 移除系统托盘图标并退出托盘消息循环。
func (m *Manager) Stop() {
	if m == nil {
		return
	}
	if !m.closed.CompareAndSwap(false, true) {
		return
	}
	if h := m.hwnd.Swap(0); h != 0 {
		_, _, _ = procPostMessageW.Call(h, wmClose, 0, 0)
	}
}

func (m *Manager) runLoop(tooltip string) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	hInst, _, _ := procGetModuleHandleW.Call(0)
	className := utf16Ptr("SupoolRsyslogsTrayWindowClass")
	winTitle := utf16Ptr("supool-rsyslogs-tray")

	tbMsg, _, _ := procRegisterWindowMessageW.Call(uintptr(unsafe.Pointer(utf16Ptr("TaskbarCreated"))))
	m.taskbarMsg = uint32(tbMsg)

	wndProc := syscall.NewCallback(func(hwnd, msg, wParam, lParam uintptr) uintptr {
		return m.handleWndProc(hwnd, uint32(msg), wParam, lParam)
	})

	wc := wndClassExW{
		cbSize:        uint32(unsafe.Sizeof(wndClassExW{})),
		lpfnWndProc:   wndProc,
		hInstance:     hInst,
		lpszClassName: className,
	}
	_, _, _ = procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))

	// 使用隐藏顶层窗口以接收 Explorer 重启后的 TaskbarCreated 广播
	hwnd, _, _ := procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(className)),
		uintptr(unsafe.Pointer(winTitle)),
		0, 0, 0, 0, 0,
		0, 0, hInst, 0,
	)
	if hwnd == 0 {
		return
	}
	m.hwnd.Store(hwnd)

	m.hIcon = loadExeIcon()
	m.nid = notifyIconDataW{
		CbSize:           uint32(unsafe.Sizeof(notifyIconDataW{})),
		HWnd:             hwnd,
		UID:              1,
		UFlags:           nifMessage | nifIcon | nifTip,
		UCallbackMessage: wmTrayIcon,
		HIcon:            m.hIcon,
	}
	copyUTF16(m.nid.SzTip[:], tooltip)
	_, _, _ = procShellNotifyIconW.Call(nimAdd, uintptr(unsafe.Pointer(&m.nid)))

	if m.closed.Load() {
		_, _, _ = procPostMessageW.Call(hwnd, wmClose, 0, 0)
	}

	var msg winMsg
	for {
		ret, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0)
		if int32(ret) <= 0 {
			break
		}
		_, _, _ = procTranslateMessage.Call(uintptr(unsafe.Pointer(&msg)))
		_, _, _ = procDispatchMessageW.Call(uintptr(unsafe.Pointer(&msg)))
	}
}

func (m *Manager) handleWndProc(hwnd uintptr, msg uint32, wParam, lParam uintptr) uintptr {
	if m.taskbarMsg != 0 && msg == m.taskbarMsg {
		// Windows 资源管理器重启后自动恢复托盘图标
		m.nid.UFlags = nifMessage | nifIcon | nifTip
		_, _, _ = procShellNotifyIconW.Call(nimAdd, uintptr(unsafe.Pointer(&m.nid)))
		return 0
	}

	switch msg {
	case wmTrayIcon:
		ev := uint32(lParam & 0xffff)
		switch ev {
		case wmLButtonUp, wmLButtonDblClk:
			if m.cb.OnShow != nil {
				go m.cb.OnShow()
			}
		case wmRButtonUp, wmContextMenu:
			m.showContextMenu(hwnd)
		}
		return 0

	case wmTrayNotify:
		m.notifyMu.Lock()
		title, body := m.pendTitle, m.pendBody
		m.notifyMu.Unlock()
		copyUTF16(m.nid.SzInfoTitle[:], title)
		copyUTF16(m.nid.SzInfo[:], body)
		m.nid.UFlags = nifInfo
		m.nid.DwInfoFlags = niifInfo
		_, _, _ = procShellNotifyIconW.Call(nimModify, uintptr(unsafe.Pointer(&m.nid)))
		m.nid.UFlags = nifMessage | nifIcon | nifTip
		return 0

	case wmClose:
		_, _, _ = procShellNotifyIconW.Call(nimDelete, uintptr(unsafe.Pointer(&m.nid)))
		if m.hIcon != 0 {
			_, _, _ = procDestroyIcon.Call(m.hIcon)
			m.hIcon = 0
		}
		_, _, _ = procDestroyWindow.Call(hwnd)
		return 0

	case wmDestroy:
		_, _, _ = procPostQuitMessage.Call(0)
		return 0
	}

	ret, _, _ := procDefWindowProcW.Call(hwnd, uintptr(msg), wParam, lParam)
	return ret
}

func appendMenuItem(hMenu uintptr, id uintptr, label string) {
	_, _, _ = procAppendMenuW.Call(hMenu, mfString, id, uintptr(unsafe.Pointer(utf16Ptr(label))))
}

func (m *Manager) showContextMenu(hwnd uintptr) {
	hMenu, _, _ := procCreatePopupMenu.Call()
	if hMenu == 0 {
		return
	}
	defer procDestroyMenu.Call(hMenu)

	appendMenuItem(hMenu, menuShowWindow, "显示主界面")
	appendMenuItem(hMenu, menuHideWindow, "隐藏到托盘")
	_, _, _ = procAppendMenuW.Call(hMenu, mfSeparator, 0, 0)

	asFlags := uintptr(mfString | mfUnchecked)
	if m.cb.IsAutoStart != nil && m.cb.IsAutoStart() {
		asFlags = uintptr(mfString | mfChecked)
	}
	_, _, _ = procAppendMenuW.Call(hMenu, asFlags, menuAutoStart, uintptr(unsafe.Pointer(utf16Ptr("开机自启动（静默托盘）"))))
	_, _, _ = procAppendMenuW.Call(hMenu, mfSeparator, 0, 0)
	appendMenuItem(hMenu, menuQuitApp, "退出数普日志平台")

	_, _, _ = procSetMenuDefaultItem.Call(hMenu, menuShowWindow, 0)

	var pt winPoint
	_, _, _ = procGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	_, _, _ = procSetForegroundWindow.Call(hwnd)

	cmd, _, _ := procTrackPopupMenu.Call(
		hMenu,
		tpmLeftAlign|tpmBottomAlign|tpmRightButton|tpmNoNotify|tpmReturnCmd,
		uintptr(pt.X),
		uintptr(pt.Y),
		0,
		hwnd,
		0,
	)
	_, _, _ = procPostMessageW.Call(hwnd, wmNull, 0, 0)

	switch uint32(cmd) {
	case menuShowWindow:
		if m.cb.OnShow != nil {
			go m.cb.OnShow()
		}
	case menuHideWindow:
		if m.cb.OnHide != nil {
			go m.cb.OnHide()
		}
	case menuAutoStart:
		if m.cb.OnToggleAutoStart != nil {
			go m.cb.OnToggleAutoStart()
		}
	case menuQuitApp:
		if m.cb.OnQuit != nil {
			go m.cb.OnQuit()
		}
	}
}

func loadExeIcon() uintptr {
	if exe, err := os.Executable(); err == nil {
		var smallIcon uintptr
		count, _, _ := procExtractIconExW.Call(
			uintptr(unsafe.Pointer(utf16Ptr(exe))),
			0,
			0,
			uintptr(unsafe.Pointer(&smallIcon)),
			1,
		)
		if count > 0 && smallIcon != 0 {
			return smallIcon
		}
	}
	hIcon, _, _ := procLoadIconW.Call(0, idiApplication)
	return hIcon
}
