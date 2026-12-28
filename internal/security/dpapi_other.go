//go:build !windows

package security

// 非 Windows 环境的密钥文件保护层（依赖 0600 权限文件；Linux 服务器推荐结合 SUPOOL_RSYSLOGS_KEY 环境变量）。

func protectMasterKey(plaintext []byte) ([]byte, error) {
	out := make([]byte, len(plaintext))
	copy(out, plaintext)
	return out, nil
}

func unprotectMasterKey(ciphertext []byte) ([]byte, error) {
	out := make([]byte, len(ciphertext))
	copy(out, ciphertext)
	return out, nil
}

func keyProtectionDescription() string {
	return "0600 文件权限保护 (Linux/Unix 环境) + AES-256-GCM"
}
