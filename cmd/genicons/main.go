package main

import (
	"bytes"
	"encoding/binary"
	"flag"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"os"
	"path/filepath"
)

type icoFrame struct {
	width  int
	height int
	isPNG  bool
	data   []byte
}

// 从 frontend/dist/logo-icon.png（数普 SUPOOL 图标）生成多分辨率标准 Windows ICO：
// - build/appicon.png (256x256)
// - build/appicon.ico & build/windows/icon.ico (16/24/32/48/64 BMP-DIB + 128/256 PNG)
// 可选参数 -syso：生成 Windows amd64 COFF 资源文件 rsrc_windows_amd64.syso（用于无 Wails CLI 时纯 go build 嵌入外壳图标与清单）。
func main() {
	genSyso := flag.Bool("syso", false, "同时生成 rsrc_windows_amd64.syso 以供纯 go build 嵌入 Windows 外壳图标")
	sysoOut := flag.String("syso-out", "rsrc_windows_amd64.syso", "生成的 .syso 文件路径")
	flag.Parse()

	srcPath := filepath.Join("frontend", "dist", "logo-icon.png")
	pngBytes, err := os.ReadFile(srcPath)
	if err != nil {
		panic(fmt.Errorf("读取 SUPOOL 图标源文件 %s 失败: %w", srcPath, err))
	}

	srcImg, err := png.Decode(bytes.NewReader(pngBytes))
	if err != nil {
		panic(fmt.Errorf("解析 PNG 图标失败: %w", err))
	}

	if err := os.MkdirAll(filepath.Join("build", "windows"), 0755); err != nil {
		panic(err)
	}

	// 1. 写入 256x256 build/appicon.png（供 Wails 构建识别）
	img256 := resizeRGBA(srcImg, 256, 256)
	var png256Buf bytes.Buffer
	if err := png.Encode(&png256Buf, img256); err != nil {
		panic(err)
	}
	if err := os.WriteFile(filepath.Join("build", "appicon.png"), png256Buf.Bytes(), 0644); err != nil {
		panic(err)
	}

	// 2. 构建多分辨率标准 Windows ICO（16/24/32/48/64 采用 32 位 BGRA DIB BMP，128/256 采用 PNG）
	sizes := []int{16, 24, 32, 48, 64, 128, 256}
	frames := make([]icoFrame, 0, len(sizes))
	for _, sz := range sizes {
		resized := resizeRGBA(srcImg, sz, sz)
		if sz >= 128 {
			var buf bytes.Buffer
			if err := png.Encode(&buf, resized); err != nil {
				panic(err)
			}
			frames = append(frames, icoFrame{width: sz, height: sz, isPNG: true, data: buf.Bytes()})
		} else {
			frames = append(frames, icoFrame{width: sz, height: sz, isPNG: false, data: encodeDIB32(resized)})
		}
	}

	icoBytes := buildMultiICO(frames)
	if err := os.WriteFile(filepath.Join("build", "appicon.ico"), icoBytes, 0644); err != nil {
		panic(err)
	}
	if err := os.WriteFile(filepath.Join("build", "windows", "icon.ico"), icoBytes, 0644); err != nil {
		panic(err)
	}

	fmt.Println("已成功生成 SUPOOL 多分辨率图标资源：build/appicon.png、build/appicon.ico、build/windows/icon.ico")

	if *genSyso {
		manifestBytes := buildDefaultManifest()
		sysoBytes := buildWindowsAMD64Syso(frames, manifestBytes)
		if err := os.WriteFile(*sysoOut, sysoBytes, 0644); err != nil {
			panic(fmt.Errorf("写入 %s 失败: %w", *sysoOut, err))
		}
		fmt.Printf("已成功生成 Windows 资源文件：%s（已嵌入 %d 档图标与 DPI 清单）\n", *sysoOut, len(frames))
	}
}

// resizeRGBA 使用面积平均（Box Filter）高质量缩放图像至目标宽高。
func resizeRGBA(src image.Image, dstW, dstH int) *image.RGBA {
	sb := src.Bounds()
	srcW, srcH := sb.Dx(), sb.Dy()
	dst := image.NewRGBA(image.Rect(0, 0, dstW, dstH))
	if srcW == 0 || srcH == 0 {
		return dst
	}

	scaleX := float64(srcW) / float64(dstW)
	scaleY := float64(srcH) / float64(dstH)

	for y := 0; y < dstH; y++ {
		y0 := float64(y) * scaleY
		y1 := float64(y+1) * scaleY
		iy0 := int(y0)
		iy1 := int(y1)
		if float64(iy1) < y1 {
			iy1++
		}
		if iy1 > srcH {
			iy1 = srcH
		}

		for x := 0; x < dstW; x++ {
			x0 := float64(x) * scaleX
			x1 := float64(x+1) * scaleX
			ix0 := int(x0)
			ix1 := int(x1)
			if float64(ix1) < x1 {
				ix1++
			}
			if ix1 > srcW {
				ix1 = srcW
			}

			var sumR, sumG, sumB, sumA, weightSum float64
			for sy := iy0; sy < iy1; sy++ {
				wy := minF(float64(sy+1), y1) - maxF(float64(sy), y0)
				if wy <= 0 {
					continue
				}
				for sx := ix0; sx < ix1; sx++ {
					wx := minF(float64(sx+1), x1) - maxF(float64(sx), x0)
					if wx <= 0 {
						continue
					}
					w := wx * wy
					r, g, b, a := src.At(sb.Min.X+sx, sb.Min.Y+sy).RGBA()
					// RGBA() 返回预乘 16-bit 值，直接按面积加权平均可避免透明边缘黑边
					sumR += float64(r) * w
					sumG += float64(g) * w
					sumB += float64(b) * w
					sumA += float64(a) * w
					weightSum += w
				}
			}

			if weightSum > 0 && sumA > 0 {
				avgA := sumA / weightSum
				// 转回非预乘 8-bit RGBA
				r8 := clampU8((sumR / weightSum) * 255.0 / avgA)
				g8 := clampU8((sumG / weightSum) * 255.0 / avgA)
				b8 := clampU8((sumB / weightSum) * 255.0 / avgA)
				a8 := clampU8(avgA / 257.0)
				dst.SetRGBA(x, y, color.RGBA{R: r8, G: g8, B: b8, A: a8})
			}
		}
	}
	return dst
}

func minF(a, b float64) float64 {
	if a < b {
		return a
	}
	return b
}

func maxF(a, b float64) float64 {
	if a > b {
		return a
	}
	return b
}

func clampU8(v float64) uint8 {
	if v <= 0 {
		return 0
	}
	if v >= 255 {
		return 255
	}
	return uint8(v + 0.5)
}

// encodeDIB32 将 RGBA 图像编码为 Windows ICO 标准的 32-bit BGRA BITMAPINFOHEADER + XOR + AND 掩码。
func encodeDIB32(img *image.RGBA) []byte {
	w := img.Bounds().Dx()
	h := img.Bounds().Dy()
	andStride := ((w + 31) / 32) * 4
	xorSize := w * h * 4
	andSize := andStride * h

	buf := make([]byte, 40+xorSize+andSize)
	// BITMAPINFOHEADER (40 bytes)
	binary.LittleEndian.PutUint32(buf[0:4], 40)
	binary.LittleEndian.PutUint32(buf[4:8], uint32(w))
	binary.LittleEndian.PutUint32(buf[8:12], uint32(h*2)) // ICO DIB height = 2 * h (XOR + AND)
	binary.LittleEndian.PutUint16(buf[12:14], 1)         // Planes
	binary.LittleEndian.PutUint16(buf[14:16], 32)        // BitCount
	binary.LittleEndian.PutUint32(buf[16:20], 0)         // BI_RGB
	binary.LittleEndian.PutUint32(buf[20:24], uint32(xorSize+andSize))

	// XOR mask: bottom-up BGRA
	off := 40
	for y := h - 1; y >= 0; y-- {
		for x := 0; x < w; x++ {
			c := img.RGBAAt(x, y)
			buf[off] = c.B
			buf[off+1] = c.G
			buf[off+2] = c.R
			buf[off+3] = c.A
			off += 4
		}
	}

	// AND mask: bottom-up 1-bit transparency mask (1 = transparent, 0 = opaque)
	andBase := 40 + xorSize
	for y := h - 1; y >= 0; y-- {
		rowOff := andBase + (h-1-y)*andStride
		for x := 0; x < w; x++ {
			if img.RGBAAt(x, y).A < 128 {
				buf[rowOff+(x/8)] |= 1 << (7 - uint(x%8))
			}
		}
	}
	return buf
}

func buildMultiICO(frames []icoFrame) []byte {
	headerSize := 6 + len(frames)*16
	totalSize := headerSize
	for _, f := range frames {
		totalSize += len(f.data)
	}
	buf := make([]byte, totalSize)
	binary.LittleEndian.PutUint16(buf[0:2], 0)
	binary.LittleEndian.PutUint16(buf[2:4], 1) // ICO
	binary.LittleEndian.PutUint16(buf[4:6], uint16(len(frames)))

	dataOff := headerSize
	for i, f := range frames {
		eOff := 6 + i*16
		if f.width < 256 {
			buf[eOff] = byte(f.width)
		}
		if f.height < 256 {
			buf[eOff+1] = byte(f.height)
		}
		buf[eOff+2] = 0
		buf[eOff+3] = 0
		binary.LittleEndian.PutUint16(buf[eOff+4:eOff+6], 1)
		binary.LittleEndian.PutUint16(buf[eOff+6:eOff+8], 32)
		binary.LittleEndian.PutUint32(buf[eOff+8:eOff+12], uint32(len(f.data)))
		binary.LittleEndian.PutUint32(buf[eOff+12:eOff+16], uint32(dataOff))
		copy(buf[dataOff:], f.data)
		dataOff += len(f.data)
	}
	return buf
}

func buildDefaultManifest() []byte {
	return []byte(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly manifestVersion="1.0" xmlns="urn:schemas-microsoft-com:asm.v1" xmlns:asmv3="urn:schemas-microsoft-com:asm.v3">
    <assemblyIdentity type="win32" name="com.supool.SUPOOL_Rsyslogs" version="2.0.0.0" processorArchitecture="*"/>
    <dependency>
        <dependentAssembly>
            <assemblyIdentity type="win32" name="Microsoft.Windows.Common-Controls" version="6.0.0.0" processorArchitecture="*" publicKeyToken="6595b64144ccf1df" language="*"/>
        </dependentAssembly>
    </dependency>
    <asmv3:application>
        <asmv3:windowsSettings>
            <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true/pm</dpiAware>
            <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">permonitorv2,permonitor</dpiAwareness>
        </asmv3:windowsSettings>
    </asmv3:application>
</assembly>`)
}

// buildGrpIconData 构造 PE RT_GROUP_ICON (type 14) 资源数据块。
func buildGrpIconData(frames []icoFrame) []byte {
	buf := make([]byte, 6+len(frames)*14)
	binary.LittleEndian.PutUint16(buf[0:2], 0)
	binary.LittleEndian.PutUint16(buf[2:4], 1)
	binary.LittleEndian.PutUint16(buf[4:6], uint16(len(frames)))
	for i, f := range frames {
		off := 6 + i*14
		if f.width < 256 {
			buf[off] = byte(f.width)
		}
		if f.height < 256 {
			buf[off+1] = byte(f.height)
		}
		buf[off+2] = 0
		buf[off+3] = 0
		binary.LittleEndian.PutUint16(buf[off+4:off+6], 1)
		binary.LittleEndian.PutUint16(buf[off+6:off+8], 32)
		binary.LittleEndian.PutUint32(buf[off+8:off+12], uint32(len(f.data)))
		binary.LittleEndian.PutUint16(buf[off+12:off+14], uint16(i+1)) // RT_ICON resource ID
	}
	return buf
}

type resEntry struct {
	resType uint32
	resID   uint32
	langID  uint32
	data    []byte
}

// buildWindowsAMD64Syso 构造标准的 Windows x86_64 COFF 目标文件（.rsrc 段），
// 包含 RT_ICON(3)、RT_GROUP_ICON(14, ID=3) 与 RT_MANIFEST(24, ID=1)，供 Go 链接器自动嵌入 .exe。
func buildWindowsAMD64Syso(frames []icoFrame, manifest []byte) []byte {
	// 按资源类型升序排列：3 (RT_ICON), 14 (RT_GROUP_ICON), 24 (RT_MANIFEST)
	type resGroup struct {
		resType uint32
		items   []resEntry
	}
	iconItems := make([]resEntry, 0, len(frames))
	for i, f := range frames {
		iconItems = append(iconItems, resEntry{
			resType: 3,
			resID:   uint32(i + 1),
			langID:  0x0409,
			data:    f.data,
		})
	}
	groups := []resGroup{
		{resType: 3, items: iconItems},
		{resType: 14, items: []resEntry{{resType: 14, resID: 3, langID: 0x0409, data: buildGrpIconData(frames)}}},
		{resType: 24, items: []resEntry{{resType: 24, resID: 1, langID: 0x0409, data: manifest}}},
	}

	// 计算 .rsrc 目录结构大小
	// Root directory: 16 + len(groups)*8
	rootDirSize := 16 + len(groups)*8
	typeDirOffs := make([]uint32, len(groups))
	cur := uint32(rootDirSize)
	totalItems := 0
	for i, g := range groups {
		typeDirOffs[i] = cur
		cur += uint32(16 + len(g.items)*8)
		totalItems += len(g.items)
	}
	langDirOffs := make([]uint32, totalItems)
	for i := 0; i < totalItems; i++ {
		langDirOffs[i] = cur
		cur += 24 // 16-byte header + 1 * 8-byte entry
	}
	dataEntryOffs := make([]uint32, totalItems)
	for i := 0; i < totalItems; i++ {
		dataEntryOffs[i] = cur
		cur += 16 // IMAGE_RESOURCE_DATA_ENTRY
	}
	// 对齐到 4 字节后存放原始资源字节
	cur = align4(cur)
	rawDataOffs := make([]uint32, totalItems)
	idx := 0
	for _, g := range groups {
		for _, it := range g.items {
			rawDataOffs[idx] = cur
			cur = align4(cur + uint32(len(it.data)))
			idx++
		}
	}
	rsrc := make([]byte, cur)

	// 写入 Root Directory
	binary.LittleEndian.PutUint16(rsrc[14:16], uint16(len(groups)))
	for i, g := range groups {
		off := 16 + i*8
		binary.LittleEndian.PutUint32(rsrc[off:off+4], g.resType)
		binary.LittleEndian.PutUint32(rsrc[off+4:off+8], 0x80000000|typeDirOffs[i])
	}

	// 写入 Type Directories, Lang Directories, Data Entries 和 Relocations
	type coffReloc struct {
		vaddr uint32
	}
	var relocs []coffReloc

	itemIdx := 0
	for gi, g := range groups {
		tdOff := typeDirOffs[gi]
		binary.LittleEndian.PutUint16(rsrc[tdOff+14:tdOff+16], uint16(len(g.items)))
		for ii, it := range g.items {
			eOff := tdOff + 16 + uint32(ii*8)
			binary.LittleEndian.PutUint32(rsrc[eOff:eOff+4], it.resID)
			binary.LittleEndian.PutUint32(rsrc[eOff+4:eOff+8], 0x80000000|langDirOffs[itemIdx])

			ldOff := langDirOffs[itemIdx]
			binary.LittleEndian.PutUint16(rsrc[ldOff+14:ldOff+16], 1)
			binary.LittleEndian.PutUint32(rsrc[ldOff+16:ldOff+20], it.langID)
			binary.LittleEndian.PutUint32(rsrc[ldOff+20:ldOff+24], dataEntryOffs[itemIdx])

			deOff := dataEntryOffs[itemIdx]
			// IMAGE_RESOURCE_DATA_ENTRY.OffsetToData 为相对 .rsrc 的 RVA（通过 IMAGE_REL_AMD64_ADDR32NB 重定位）
			binary.LittleEndian.PutUint32(rsrc[deOff:deOff+4], rawDataOffs[itemIdx])
			binary.LittleEndian.PutUint32(rsrc[deOff+4:deOff+8], uint32(len(it.data)))
			relocs = append(relocs, coffReloc{vaddr: deOff})

			copy(rsrc[rawDataOffs[itemIdx]:], it.data)
			itemIdx++
		}
	}

	// 组装 COFF 文件：Header(20) + SectionHeader(40) + RawData + Relocs(10*N) + SymbolTable(18*1) + StringTable(4)
	const (
		coffHdrSize = 20
		secHdrSize  = 40
		relocSize   = 10
		symSize     = 18
	)
	rawDataPtr := uint32(coffHdrSize + secHdrSize)
	relocPtr := rawDataPtr + uint32(len(rsrc))
	symTablePtr := relocPtr + uint32(len(relocs)*relocSize)
	totalCOFF := symTablePtr + symSize + 4

	out := make([]byte, totalCOFF)
	// COFF File Header
	binary.LittleEndian.PutUint16(out[0:2], 0x8664)       // IMAGE_FILE_MACHINE_AMD64
	binary.LittleEndian.PutUint16(out[2:4], 1)            // NumberOfSections
	binary.LittleEndian.PutUint32(out[8:12], symTablePtr) // PointerToSymbolTable
	binary.LittleEndian.PutUint32(out[12:16], 1)          // NumberOfSymbols
	binary.LittleEndian.PutUint16(out[18:20], 0x0100)     // IMAGE_FILE_32BIT_MACHINE / characteristics

	// Section Header: ".rsrc"
	sec := out[coffHdrSize : coffHdrSize+secHdrSize]
	copy(sec[0:8], []byte(".rsrc\x00\x00\x00"))
	binary.LittleEndian.PutUint32(sec[16:20], uint32(len(rsrc))) // SizeOfRawData
	binary.LittleEndian.PutUint32(sec[20:24], rawDataPtr)        // PointerToRawData
	binary.LittleEndian.PutUint32(sec[24:28], relocPtr)          // PointerToRelocations
	binary.LittleEndian.PutUint16(sec[32:34], uint16(len(relocs)))
	binary.LittleEndian.PutUint32(sec[36:40], 0x40000040) // IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ

	// Section Raw Data
	copy(out[rawDataPtr:], rsrc)

	// Relocations (IMAGE_REL_AMD64_ADDR32NB = 0x0003)
	for i, rel := range relocs {
		ro := relocPtr + uint32(i*relocSize)
		binary.LittleEndian.PutUint32(out[ro:ro+4], rel.vaddr)
		binary.LittleEndian.PutUint32(out[ro+4:ro+8], 0)    // Symbol table index 0 (".rsrc")
		binary.LittleEndian.PutUint16(out[ro+8:ro+10], 0x3) // IMAGE_REL_AMD64_ADDR32NB
	}

	// Symbol 0: ".rsrc" section symbol
	sym := out[symTablePtr : symTablePtr+symSize]
	copy(sym[0:8], []byte(".rsrc\x00\x00\x00"))
	binary.LittleEndian.PutUint16(sym[12:14], 1) // SectionNumber = 1
	sym[16] = 3                                  // IMAGE_SYM_CLASS_STATIC

	// String table (empty, size = 4)
	binary.LittleEndian.PutUint32(out[symTablePtr+symSize:symTablePtr+symSize+4], 4)
	return out
}

func align4(n uint32) uint32 {
	return (n + 3) &^ 3
}
