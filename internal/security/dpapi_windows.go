//go:build windows

package security

import (
	"errors"
	"fmt"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Windows DPAPI 保护实现：
// 默认使用当前 Windows 用户上下文（不设置 CRYPTPROTECT_LOCAL_MACHINE），
// 这意味着只有同一 Windows 用户在当前计算机上登录时才能解封主密钥。

const (
	cryptProtectUIForbidden = 0x1
)

var (
	crypt32DLL             = windows.NewLazySystemDLL("crypt32.dll")
	procCryptProtectData   = crypt32DLL.NewProc("CryptProtectData")
	procCryptUnprotectData = crypt32DLL.NewProc("CryptUnprotectData")
	kernel32DLL            = windows.NewLazySystemDLL("kernel32.dll")
	procLocalFree          = kernel32DLL.NewProc("LocalFree")
)

type dataBlob struct {
	cbData uint32
	pbData *byte
}

func newDataBlob(d []byte) *dataBlob {
	if len(d) == 0 {
		return &dataBlob{}
	}
	return &dataBlob{
		cbData: uint32(len(d)),
		pbData: &d[0],
	}
}

func (b *dataBlob) toBytes() []byte {
	if b.cbData == 0 || b.pbData == nil {
		return nil
	}
	out := make([]byte, b.cbData)
	copy(out, unsafe.Slice(b.pbData, b.cbData))
	return out
}

func protectMasterKey(plaintext []byte) ([]byte, error) {
	if len(plaintext) == 0 {
		return nil, errors.New("主密钥不能为空")
	}
	inBlob := newDataBlob(plaintext)
	var outBlob dataBlob
	desc, err := syscall.UTF16PtrFromString("SUPOOL_Rsyslogs Master Key")
	if err != nil {
		return nil, err
	}

	r1, _, callErr := procCryptProtectData.Call(
		uintptr(unsafe.Pointer(inBlob)),
		uintptr(unsafe.Pointer(desc)),
		0,
		0,
		0,
		uintptr(cryptProtectUIForbidden),
		uintptr(unsafe.Pointer(&outBlob)),
	)
	if r1 == 0 {
		return nil, fmt.Errorf("Windows DPAPI CryptProtectData 失败: %w", callErr)
	}
	defer procLocalFree.Call(uintptr(unsafe.Pointer(outBlob.pbData)))

	return outBlob.toBytes(), nil
}

func unprotectMasterKey(ciphertext []byte) ([]byte, error) {
	if len(ciphertext) == 0 {
		return nil, errors.New("受保护的主密钥数据为空")
	}
	inBlob := newDataBlob(ciphertext)
	var outBlob dataBlob

	r1, _, callErr := procCryptUnprotectData.Call(
		uintptr(unsafe.Pointer(inBlob)),
		0,
		0,
		0,
		0,
		uintptr(cryptProtectUIForbidden),
		uintptr(unsafe.Pointer(&outBlob)),
	)
	if r1 == 0 {
		return nil, fmt.Errorf("Windows DPAPI CryptUnprotectData 失败（请确认当前登录的 Windows 用户与初始化时一致）: %w", callErr)
	}
	defer procLocalFree.Call(uintptr(unsafe.Pointer(outBlob.pbData)))

	return outBlob.toBytes(), nil
}

func keyProtectionDescription() string {
	return "Windows DPAPI (绑定当前 Windows 用户) + AES-256-GCM"
}
