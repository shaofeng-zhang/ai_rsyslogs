package main

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
)

// 从 frontend/dist/logo-icon.png（数普 SUPOOL 256x256 图标）生成 build/appicon.png、build/appicon.ico 与 build/windows/icon.ico。
func main() {
	srcPath := filepath.Join("frontend", "dist", "logo-icon.png")
	pngBytes, err := os.ReadFile(srcPath)
	if err != nil {
		panic(fmt.Errorf("读取 SUPOOL 图标源文件 %s 失败: %w", srcPath, err))
	}

	if err := os.MkdirAll(filepath.Join("build", "windows"), 0755); err != nil {
		panic(err)
	}

	if err := os.WriteFile(filepath.Join("build", "appicon.png"), pngBytes, 0644); err != nil {
		panic(err)
	}

	icoBytes := wrapPNGAsICO(pngBytes)
	if err := os.WriteFile(filepath.Join("build", "appicon.ico"), icoBytes, 0644); err != nil {
		panic(err)
	}
	if err := os.WriteFile(filepath.Join("build", "windows", "icon.ico"), icoBytes, 0644); err != nil {
		panic(err)
	}

	fmt.Println("已成功生成 SUPOOL 图标资源：build/appicon.png、build/appicon.ico、build/windows/icon.ico")
}

func wrapPNGAsICO(pngData []byte) []byte {
	// ICONDIR (6 bytes) + ICONDIRENTRY (16 bytes) + PNG payload
	buf := make([]byte, 22+len(pngData))
	binary.LittleEndian.PutUint16(buf[0:2], 0)                      // Reserved
	binary.LittleEndian.PutUint16(buf[2:4], 1)                      // Type: 1 = ICO
	binary.LittleEndian.PutUint16(buf[4:6], 1)                      // Count: 1 image
	buf[6] = 0                                                      // Width: 0 means 256px
	buf[7] = 0                                                      // Height: 0 means 256px
	buf[8] = 0                                                      // ColorCount
	buf[9] = 0                                                      // Reserved
	binary.LittleEndian.PutUint16(buf[10:12], 1)                    // Color planes
	binary.LittleEndian.PutUint16(buf[12:14], 32)                   // Bits per pixel
	binary.LittleEndian.PutUint32(buf[14:18], uint32(len(pngData))) // Size of PNG data
	binary.LittleEndian.PutUint32(buf[18:22], 22)                   // Offset to image data
	copy(buf[22:], pngData)
	return buf
}
