package security

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const (
	encPrefix     = "enc:v1:"
	masterKeySize = 32 // AES-256
	keyFileName   = "master.key.dpapi"
	envKeyName    = "SUPOOL_RSYSLOGS_KEY"
)

// SecretManager 负责本地主密钥的生成/解封以及敏感字段的 AES-256-GCM 加解密。
type SecretManager struct {
	key        []byte
	customMode string
}

// NewSecretManager 初始化或加载位于 dataDir 中的受保护主密钥。
// 优先支持通过环境变量 SUPOOL_RSYSLOGS_KEY（64位 hex）注入主密钥，便于 Linux/容器化部署；
// 否则使用 Windows DPAPI（或非 Windows 平台 0600 权限文件）封装本地主密钥。
func NewSecretManager(dataDir string) (*SecretManager, error) {
	if env := strings.TrimSpace(os.Getenv(envKeyName)); env != "" {
		rawKey, err := hex.DecodeString(env)
		if err != nil || len(rawKey) != masterKeySize {
			return nil, fmt.Errorf("环境变量 %s 必须是 64 位十六进制字符串（32 字节 AES-256 密钥）", envKeyName)
		}
		return &SecretManager{
			key:        rawKey,
			customMode: fmt.Sprintf("环境变量 %s + AES-256-GCM", envKeyName),
		}, nil
	}

	if err := os.MkdirAll(dataDir, 0700); err != nil {
		return nil, fmt.Errorf("创建密钥目录失败: %w", err)
	}

	keyPath := filepath.Join(dataDir, keyFileName)
	var rawKey []byte

	if blob, err := os.ReadFile(keyPath); err == nil {
		rawKey, err = unprotectMasterKey(blob)
		if err != nil {
			return nil, fmt.Errorf("解封本地主密钥失败: %w", err)
		}
		if len(rawKey) != masterKeySize {
			return nil, errors.New("主密钥长度异常，可能已损坏")
		}
	} else if os.IsNotExist(err) {
		rawKey = make([]byte, masterKeySize)
		if _, err := io.ReadFull(rand.Reader, rawKey); err != nil {
			return nil, fmt.Errorf("生成随机主密钥失败: %w", err)
		}
		protected, err := protectMasterKey(rawKey)
		if err != nil {
			return nil, fmt.Errorf("使用系统保护机制封装主密钥失败: %w", err)
		}
		if err := os.WriteFile(keyPath, protected, 0600); err != nil {
			return nil, fmt.Errorf("写入受保护主密钥文件失败: %w", err)
		}
		_ = RestrictFilePermissions(keyPath)
	} else {
		return nil, fmt.Errorf("读取主密钥文件失败: %w", err)
	}

	return &SecretManager{key: rawKey}, nil
}

// ProtectionMode 返回当前主密钥保护模式的描述。
func (m *SecretManager) ProtectionMode() string {
	if m.customMode != "" {
		return m.customMode
	}
	return keyProtectionDescription()
}

// Encrypt 使用 AES-256-GCM 对明文敏感字符串进行认证加密。
func (m *SecretManager) Encrypt(plaintext string) (string, error) {
	if plaintext == "" {
		return "", nil
	}
	block, err := aes.NewCipher(m.key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	sealed := gcm.Seal(nonce, nonce, []byte(plaintext), nil)
	return encPrefix + base64.StdEncoding.EncodeToString(sealed), nil
}

// Decrypt 解密由 Encrypt 生成的 AES-256-GCM 密文。
func (m *SecretManager) Decrypt(ciphertext string) (string, error) {
	if ciphertext == "" {
		return "", nil
	}
	if !strings.HasPrefix(ciphertext, encPrefix) {
		return "", errors.New("无效的密文格式")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(ciphertext, encPrefix))
	if err != nil {
		return "", fmt.Errorf("密文解码失败: %w", err)
	}
	block, err := aes.NewCipher(m.key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonceSize := gcm.NonceSize()
	if len(raw) < nonceSize {
		return "", errors.New("密文数据不完整")
	}
	nonce, data := raw[:nonceSize], raw[nonceSize:]
	plain, err := gcm.Open(nil, nonce, data, nil)
	if err != nil {
		return "", errors.New("密文校验或解密失败")
	}
	return string(plain), nil
}

// MaskSecret 生成用于前端安全展示的脱敏掩码。
func MaskSecret(secret string) string {
	s := strings.TrimSpace(secret)
	if s == "" {
		return ""
	}
	if len(s) <= 8 {
		return "****"
	}
	return s[:3] + "****" + s[len(s)-4:]
}

// SanitizeError 从错误信息中剔除可能意外出现的敏感密钥，避免泄露。
func SanitizeError(err error, secrets ...string) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	for _, sec := range secrets {
		if len(sec) >= 4 {
			msg = strings.ReplaceAll(msg, sec, "[REDACTED]")
		}
	}
	return msg
}

// RestrictFilePermissions 尽量将敏感文件权限收敛为当前用户可读写。
func RestrictFilePermissions(path string) error {
	return os.Chmod(path, 0600)
}
