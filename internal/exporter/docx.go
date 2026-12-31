package exporter

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"os"
	"regexp"
	"strings"

	"supool_rsyslogs/internal/model"
)

// ================= 纯 Go OOXML (.docx) 构建器（与 Ai_Ops 保持统一排版风格） =================

type docxBuilder struct {
	body strings.Builder
}

func sanitizeXMLText(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == 0x09 || r == 0x0A || r == 0x0D ||
			(r >= 0x20 && r <= 0xD7FF) ||
			(r >= 0xE000 && r <= 0xFFFD) ||
			(r >= 0x10000 && r <= 0x10FFFF) {
			b.WriteRune(r)
		} else {
			b.WriteByte(' ')
		}
	}
	return b.String()
}

func xmlEsc(s string) string {
	var buf bytes.Buffer
	_ = xml.EscapeText(&buf, []byte(sanitizeXMLText(s)))
	return buf.String()
}

// writeRuns 将包含换行符的文本写入 OOXML <w:r> 序列。
func (d *docxBuilder) writeRuns(text string, sizeHalfPt int, bold bool, colorHex string) {
	d.writeRunsWithFont(text, "Microsoft YaHei", sizeHalfPt, bold, colorHex, "")
}

func (d *docxBuilder) writeRunsWithFont(text string, fontASCII string, sizeHalfPt int, bold bool, colorHex string, fillHex string) {
	if fontASCII == "" {
		fontASCII = "Microsoft YaHei"
	}
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	for i, line := range lines {
		d.body.WriteString("<w:r><w:rPr>")
		d.body.WriteString(fmt.Sprintf(`<w:rFonts w:ascii="%s" w:hAnsi="%s" w:eastAsia="Microsoft YaHei"/>`, fontASCII, fontASCII))
		if bold {
			d.body.WriteString("<w:b/>")
		}
		if colorHex != "" {
			d.body.WriteString(fmt.Sprintf(`<w:color w:val="%s"/>`, colorHex))
		}
		if fillHex != "" {
			d.body.WriteString(fmt.Sprintf(`<w:shd w:val="clear" w:color="auto" w:fill="%s"/>`, fillHex))
		}
		if sizeHalfPt > 0 {
			d.body.WriteString(fmt.Sprintf(`<w:sz w:val="%d"/><w:szCs w:val="%d"/>`, sizeHalfPt, sizeHalfPt))
		}
		d.body.WriteString("</w:rPr>")
		if i > 0 {
			d.body.WriteString("<w:br/>")
		}
		d.body.WriteString(`<w:t xml:space="preserve">`)
		d.body.WriteString(xmlEsc(line))
		d.body.WriteString("</w:t></w:r>")
	}
}

var mdInlineTokenRe = regexp.MustCompile("(\\*\\*[^*]+\\*\\*|`[^`]+`)")

// writeMarkdownInlineRuns 解析行内 **加粗** 与 `行内代码` 并输出 OOXML <w:r> 序列。
func (d *docxBuilder) writeMarkdownInlineRuns(text string, sizeHalfPt int, baseBold bool, colorHex string) {
	if colorHex == "" {
		colorHex = "0F172A"
	}
	idxs := mdInlineTokenRe.FindAllStringIndex(text, -1)
	if len(idxs) == 0 {
		d.writeRuns(text, sizeHalfPt, baseBold, colorHex)
		return
	}
	pos := 0
	for _, loc := range idxs {
		if loc[0] > pos {
			d.writeRuns(text[pos:loc[0]], sizeHalfPt, baseBold, colorHex)
		}
		tok := text[loc[0]:loc[1]]
		if strings.HasPrefix(tok, "**") && strings.HasSuffix(tok, "**") && len(tok) > 4 {
			d.writeRuns(tok[2:len(tok)-2], sizeHalfPt, true, colorHex)
		} else if strings.HasPrefix(tok, "`") && strings.HasSuffix(tok, "`") && len(tok) > 2 {
			d.writeRunsWithFont(" "+tok[1:len(tok)-1]+" ", "Consolas", sizeHalfPt-1, baseBold, "1E293B", "F1F5F9")
		} else {
			d.writeRuns(tok, sizeHalfPt, baseBold, colorHex)
		}
		pos = loc[1]
	}
	if pos < len(text) {
		d.writeRuns(text[pos:], sizeHalfPt, baseBold, colorHex)
	}
}

func (d *docxBuilder) addTitle(title, subtitle string) {
	d.body.WriteString(`<w:p><w:pPr><w:spacing w:before="0" w:after="100"/><w:pBdr><w:bottom w:val="single" w:sz="12" w:space="6" w:color="1B6CA8"/></w:pBdr></w:pPr>`)
	d.writeRuns(title, 34, true, "0F172A")
	d.body.WriteString("</w:p>")
	if strings.TrimSpace(subtitle) != "" {
		d.body.WriteString(`<w:p><w:pPr><w:spacing w:before="40" w:after="160"/></w:pPr>`)
		d.writeRuns(subtitle, 18, false, "64748B")
		d.body.WriteString("</w:p>")
	}
}

func (d *docxBuilder) addHeading(text string) {
	d.body.WriteString(`<w:p><w:pPr><w:keepNext/><w:spacing w:before="220" w:after="100"/><w:pBdr><w:left w:val="single" w:sz="24" w:space="8" w:color="1B6CA8"/></w:pBdr><w:shd w:val="clear" w:color="auto" w:fill="F1F6FB"/></w:pPr>`)
	d.writeRuns(" "+text, 24, true, "153E5C")
	d.body.WriteString("</w:p>")
}

func (d *docxBuilder) addSubHeading(text string) {
	d.body.WriteString(`<w:p><w:pPr><w:keepNext/><w:spacing w:before="140" w:after="60"/></w:pPr>`)
	d.writeMarkdownInlineRuns(text, 21, true, "1B6CA8")
	d.body.WriteString("</w:p>")
}

func (d *docxBuilder) addParagraph(text string, colorHex string) {
	if colorHex == "" {
		colorHex = "0F172A"
	}
	d.body.WriteString(`<w:p><w:pPr><w:spacing w:before="40" w:after="80" w:line="300" w:lineRule="auto"/></w:pPr>`)
	d.writeRuns(text, 19, false, colorHex)
	d.body.WriteString("</w:p>")
}

func (d *docxBuilder) addMarkdownParagraph(text string) {
	d.body.WriteString(`<w:p><w:pPr><w:spacing w:before="40" w:after="70" w:line="290" w:lineRule="auto"/></w:pPr>`)
	d.writeMarkdownInlineRuns(text, 19, false, "0F172A")
	d.body.WriteString("</w:p>")
}

func (d *docxBuilder) addBulletItem(prefix string, text string) {
	d.body.WriteString(`<w:p><w:pPr><w:ind w:left="300" w:hanging="180"/><w:spacing w:before="25" w:after="45" w:line="280" w:lineRule="auto"/></w:pPr>`)
	d.writeRuns(prefix+" ", 19, true, "1B6CA8")
	d.writeMarkdownInlineRuns(text, 19, false, "0F172A")
	d.body.WriteString("</w:p>")
}

func (d *docxBuilder) addBlockquote(text string) {
	d.body.WriteString(`<w:p><w:pPr><w:ind w:left="220"/><w:spacing w:before="40" w:after="60" w:line="280" w:lineRule="auto"/><w:pBdr><w:left w:val="single" w:sz="16" w:space="8" w:color="94A3B8"/></w:pBdr><w:shd w:val="clear" w:color="auto" w:fill="F8FAFC"/></w:pPr>`)
	d.writeMarkdownInlineRuns(text, 18, false, "475569")
	d.body.WriteString("</w:p>")
}

func (d *docxBuilder) addCodeBlock(code string, lang string) {
	const totalW = 15398
	d.body.WriteString(`<w:tbl><w:tblPr>`)
	d.body.WriteString(fmt.Sprintf(`<w:tblW w:w="%d" w:type="dxa"/>`, totalW))
	d.body.WriteString(`<w:tblLayout w:type="fixed"/>`)
	d.body.WriteString(`<w:tblBorders><w:top w:val="single" w:sz="4" w:color="CBD5E1"/><w:left w:val="single" w:sz="12" w:color="1B6CA8"/><w:bottom w:val="single" w:sz="4" w:color="CBD5E1"/><w:right w:val="single" w:sz="4" w:color="CBD5E1"/></w:tblBorders>`)
	d.body.WriteString(`<w:tblCellMar><w:top w:w="80" w:type="dxa"/><w:left w:w="140" w:type="dxa"/><w:bottom w:w="80" w:type="dxa"/><w:right w:w="140" w:type="dxa"/></w:tblCellMar>`)
	d.body.WriteString(`</w:tblPr><w:tblGrid>`)
	d.body.WriteString(fmt.Sprintf(`<w:gridCol w:w="%d"/>`, totalW))
	d.body.WriteString(`</w:tblGrid><w:tr><w:trPr><w:cantSplit/></w:trPr>`)
	d.body.WriteString(fmt.Sprintf(`<w:tc><w:tcPr><w:tcW w:w="%d" w:type="dxa"/><w:shd w:val="clear" w:color="auto" w:fill="F8FAFC"/></w:tcPr>`, totalW))
	if strings.TrimSpace(lang) != "" {
		d.body.WriteString(`<w:p><w:pPr><w:spacing w:before="0" w:after="40"/></w:pPr>`)
		d.writeRunsWithFont(strings.ToUpper(strings.TrimSpace(lang)), "Consolas", 15, true, "64748B", "")
		d.body.WriteString(`</w:p>`)
	}
	d.body.WriteString(`<w:p><w:pPr><w:spacing w:before="20" w:after="20" w:line="250" w:lineRule="auto"/></w:pPr>`)
	d.writeRunsWithFont(code, "Consolas", 17, false, "0F172A", "")
	d.body.WriteString(`</w:p></w:tc></w:tr></w:tbl><w:p><w:pPr><w:spacing w:before="0" w:after="60"/></w:pPr></w:p>`)
}

// addMarkdownContent 将 Markdown 原文解析为结构化 Word 排版（支持标题、列表、加粗、行内代码与 bash/text 代码块）。
func (d *docxBuilder) addMarkdownContent(md string) {
	lines := strings.Split(strings.ReplaceAll(md, "\r\n", "\n"), "\n")
	inCode := false
	codeLang := ""
	var codeLines []string

	orderedListRe := regexp.MustCompile(`^(\d+[.)])\s+(.+)$`)

	for _, rawLine := range lines {
		trimmed := strings.TrimSpace(rawLine)
		if strings.HasPrefix(trimmed, "```") {
			if inCode {
				d.addCodeBlock(strings.Join(codeLines, "\n"), codeLang)
				codeLines = nil
				codeLang = ""
				inCode = false
			} else {
				inCode = true
				codeLang = strings.TrimSpace(strings.TrimPrefix(trimmed, "```"))
			}
			continue
		}
		if inCode {
			codeLines = append(codeLines, rawLine)
			continue
		}
		if trimmed == "" || trimmed == "---" || trimmed == "***" {
			continue
		}
		if strings.HasPrefix(trimmed, "#") {
			hTxt := strings.TrimSpace(strings.TrimLeft(trimmed, "#"))
			if hTxt != "" {
				d.addSubHeading(hTxt)
			}
		} else if strings.HasPrefix(trimmed, ">") {
			qTxt := strings.TrimSpace(strings.TrimPrefix(trimmed, ">"))
			if qTxt != "" {
				d.addBlockquote(qTxt)
			}
		} else if strings.HasPrefix(trimmed, "- ") || strings.HasPrefix(trimmed, "* ") {
			d.addBulletItem("•", strings.TrimSpace(trimmed[2:]))
		} else if m := orderedListRe.FindStringSubmatch(trimmed); len(m) == 3 {
			d.addBulletItem(m[1], strings.TrimSpace(m[2]))
		} else {
			d.addMarkdownParagraph(trimmed)
		}
	}
	if inCode && len(codeLines) > 0 {
		d.addCodeBlock(strings.Join(codeLines, "\n"), codeLang)
	}
}

func (d *docxBuilder) addKVGrid(items [][2]string) {
	if len(items) == 0 {
		return
	}
	const totalW = 15398
	cols := 2
	if len(items) >= 6 {
		cols = 3
	}
	colW := totalW / cols
	d.body.WriteString(`<w:tbl><w:tblPr>`)
	d.body.WriteString(fmt.Sprintf(`<w:tblW w:w="%d" w:type="dxa"/>`, totalW))
	d.body.WriteString(`<w:tblLayout w:type="fixed"/>`)
	d.body.WriteString(`<w:tblBorders><w:top w:val="single" w:sz="4" w:color="D0DCE8"/><w:left w:val="single" w:sz="4" w:color="D0DCE8"/><w:bottom w:val="single" w:sz="4" w:color="D0DCE8"/><w:right w:val="single" w:sz="4" w:color="D0DCE8"/><w:insideH w:val="single" w:sz="4" w:color="E2E8F0"/><w:insideV w:val="single" w:sz="4" w:color="E2E8F0"/></w:tblBorders>`)
	d.body.WriteString(`<w:tblCellMar><w:top w:w="80" w:type="dxa"/><w:left w:w="120" w:type="dxa"/><w:bottom w:w="80" w:type="dxa"/><w:right w:w="120" w:type="dxa"/></w:tblCellMar>`)
	d.body.WriteString(`</w:tblPr><w:tblGrid>`)
	for i := 0; i < cols; i++ {
		d.body.WriteString(fmt.Sprintf(`<w:gridCol w:w="%d"/>`, colW))
	}
	d.body.WriteString(`</w:tblGrid>`)
	for idx := 0; idx < len(items); idx += cols {
		d.body.WriteString(`<w:tr><w:trPr><w:cantSplit/></w:trPr>`)
		for c := 0; c < cols; c++ {
			d.body.WriteString(fmt.Sprintf(`<w:tc><w:tcPr><w:tcW w:w="%d" w:type="dxa"/><w:shd w:val="clear" w:color="auto" w:fill="F8FAFC"/></w:tcPr><w:p><w:pPr><w:spacing w:before="20" w:after="20"/></w:pPr>`, colW))
			if idx+c < len(items) {
				kv := items[idx+c]
				d.writeRuns(kv[0]+"：", 18, true, "334155")
				d.writeRuns(kv[1], 18, false, "0F172A")
			}
			d.body.WriteString(`</w:p></w:tc>`)
		}
		d.body.WriteString(`</w:tr>`)
	}
	d.body.WriteString(`</w:tbl><w:p><w:pPr><w:spacing w:before="0" w:after="80"/></w:pPr></w:p>`)
}

func wordStatusStyle(val string) (bgHex, fgHex string) {
	v := strings.ToUpper(strings.TrimSpace(val))
	switch {
	case v == "OK" || v == "NORMAL" || v == "PASS" || v == "INFO" || strings.Contains(v, "正常"):
		return "DCFCE7", "15803D"
	case v == "CRIT" || v == "FAIL" || v == "HIGH" || v == "FATAL" || v == "ERROR" || strings.Contains(v, "高危") || strings.Contains(v, "P0"):
		return "FEE2E2", "B91C1C"
	case v == "WARN" || v == "MEDIUM" || v == "LOW" || strings.Contains(v, "警告") || strings.Contains(v, "中危") || strings.Contains(v, "P1"):
		return "FEF3C7", "B45309"
	case strings.Contains(v, "P2"):
		return "E0F2FE", "0369A1"
	default:
		return "", ""
	}
}

func (d *docxBuilder) addTable(headers []string, rows [][]string, colWeights []int, statusColIdx int) {
	if len(headers) == 0 {
		return
	}
	const totalW = 15398
	n := len(headers)
	widths := make([]int, n)
	sumW := 0
	for i := 0; i < n; i++ {
		w := 10
		if i < len(colWeights) && colWeights[i] > 0 {
			w = colWeights[i]
		}
		widths[i] = w
		sumW += w
	}
	used := 0
	for i := 0; i < n; i++ {
		if i == n-1 {
			widths[i] = totalW - used
		} else {
			widths[i] = totalW * widths[i] / sumW
			used += widths[i]
		}
	}

	d.body.WriteString(`<w:tbl><w:tblPr>`)
	d.body.WriteString(fmt.Sprintf(`<w:tblW w:w="%d" w:type="dxa"/>`, totalW))
	d.body.WriteString(`<w:tblLayout w:type="fixed"/>`)
	d.body.WriteString(`<w:tblBorders><w:top w:val="single" w:sz="6" w:color="CBD5E1"/><w:left w:val="single" w:sz="4" w:color="CBD5E1"/><w:bottom w:val="single" w:sz="6" w:color="CBD5E1"/><w:right w:val="single" w:sz="4" w:color="CBD5E1"/><w:insideH w:val="single" w:sz="4" w:color="E2E8F0"/><w:insideV w:val="single" w:sz="4" w:color="E2E8F0"/></w:tblBorders>`)
	d.body.WriteString(`<w:tblCellMar><w:top w:w="70" w:type="dxa"/><w:left w:w="90" w:type="dxa"/><w:bottom w:w="70" w:type="dxa"/><w:right w:w="90" w:type="dxa"/></w:tblCellMar>`)
	d.body.WriteString(`</w:tblPr><w:tblGrid>`)
	for _, w := range widths {
		d.body.WriteString(fmt.Sprintf(`<w:gridCol w:w="%d"/>`, w))
	}
	d.body.WriteString(`</w:tblGrid>`)

	// Header row
	d.body.WriteString(`<w:tr><w:trPr><w:tblHeader/><w:cantSplit/></w:trPr>`)
	for i, h := range headers {
		d.body.WriteString(fmt.Sprintf(`<w:tc><w:tcPr><w:tcW w:w="%d" w:type="dxa"/><w:shd w:val="clear" w:color="auto" w:fill="1B6CA8"/></w:tcPr><w:p><w:pPr><w:spacing w:before="20" w:after="20"/></w:pPr>`, widths[i]))
		d.writeRuns(h, 17, true, "FFFFFF")
		d.body.WriteString(`</w:p></w:tc>`)
	}
	d.body.WriteString(`</w:tr>`)

	// Data rows
	for rIdx, row := range rows {
		d.body.WriteString(`<w:tr><w:trPr><w:cantSplit/></w:trPr>`)
		for cIdx := 0; cIdx < n; cIdx++ {
			val := ""
			if cIdx < len(row) {
				val = row[cIdx]
			}
			fill := ""
			fg := "0F172A"
			bold := false
			if rIdx%2 == 1 {
				fill = "F8FAFC"
			}
			if cIdx == statusColIdx {
				if sBg, sFg := wordStatusStyle(val); sBg != "" {
					fill = sBg
					fg = sFg
					bold = true
				}
			}
			d.body.WriteString(fmt.Sprintf(`<w:tc><w:tcPr><w:tcW w:w="%d" w:type="dxa"/>`, widths[cIdx]))
			if fill != "" {
				d.body.WriteString(fmt.Sprintf(`<w:shd w:val="clear" w:color="auto" w:fill="%s"/>`, fill))
			}
			d.body.WriteString(`</w:tcPr><w:p><w:pPr><w:spacing w:before="20" w:after="20" w:line="260" w:lineRule="auto"/></w:pPr>`)
			d.writeRuns(val, 16, bold, fg)
			d.body.WriteString(`</w:p></w:tc>`)
		}
		d.body.WriteString(`</w:tr>`)
	}
	d.body.WriteString(`</w:tbl><w:p><w:pPr><w:spacing w:before="0" w:after="80"/></w:pPr></w:p>`)
}

func (d *docxBuilder) bytes() ([]byte, error) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)

	files := map[string]string{
		"[Content_Types].xml":          contentTypesXML,
		"_rels/.rels":                  rootRelsXML,
		"word/_rels/document.xml.rels": docRelsXML,
		"word/styles.xml":              stylesXML,
		"word/document.xml": `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body>` + d.body.String() + `
    <w:p><w:pPr><w:spacing w:before="200" w:after="0"/><w:pBdr><w:top w:val="single" w:sz="4" w:space="6" w:color="CBD5E1"/></w:pBdr></w:pPr><w:r><w:rPr><w:rFonts w:ascii="Microsoft YaHei" w:hAnsi="Microsoft YaHei" w:eastAsia="Microsoft YaHei"/><w:color w:val="64748B"/><w:sz w:val="16"/><w:szCs w:val="16"/></w:rPr><w:t>由` + xmlEsc(model.AppChineseName) + `（` + xmlEsc(model.AppEnglishName) + `）生成</w:t></w:r></w:p>
    <w:sectPr>
      <w:pgSz w:w="16838" w:h="11906" w:orient="landscape"/>
      <w:pgMar w:top="720" w:right="720" w:bottom="720" w:left="720" w:header="360" w:footer="360" w:gutter="0"/>
    </w:sectPr>
  </w:body>
</w:document>`,
	}

	for name, content := range files {
		w, err := zw.Create(name)
		if err != nil {
			_ = zw.Close()
			return nil, fmt.Errorf("创建 docx 内部文件 %s 失败: %w", name, err)
		}
		if _, err := w.Write([]byte(content)); err != nil {
			_ = zw.Close()
			return nil, fmt.Errorf("写入 docx 内部文件 %s 失败: %w", name, err)
		}
	}

	if err := zw.Close(); err != nil {
		return nil, fmt.Errorf("封装 docx 归档失败: %w", err)
	}
	return buf.Bytes(), nil
}

// ================= AI 日志评估报告导出（对齐 Ai_Ops 结构） =================

func formatReportCode(rec model.AIReportRecord) string {
	name := strings.TrimSpace(rec.ReportName)
	if rec.ID > 0 && name != "" {
		return fmt.Sprintf("RPT-%d (%s)", rec.ID, name)
	}
	if rec.ID > 0 {
		return fmt.Sprintf("RPT-%d", rec.ID)
	}
	if name != "" {
		return name
	}
	return "-"
}

func formatReportScope(rec model.AIReportRecord) string {
	ips := strings.TrimSpace(rec.HostIPs)
	if ips == "" {
		ips = "所选日志主机"
	}
	if rec.AnalyzedCount > 0 {
		return fmt.Sprintf("%s（共 %d 条日志）", ips, rec.AnalyzedCount)
	}
	return ips
}

func formatReportBatch(rec model.AIReportRecord) string {
	if len(rec.LogIDs) > 0 {
		minID, maxID := rec.LogIDs[0], rec.LogIDs[0]
		for _, id := range rec.LogIDs[1:] {
			if id < minID {
				minID = id
			}
			if id > maxID {
				maxID = id
			}
		}
		if minID == maxID {
			return fmt.Sprintf("日志批次 #%d（共 1 条）", minID)
		}
		return fmt.Sprintf("日志批次 #%d ~ #%d（共 %d 条）", minID, maxID, len(rec.LogIDs))
	}
	if strings.TrimSpace(rec.ReportDate) != "" {
		return "归档批次 " + strings.TrimSpace(rec.ReportDate)
	}
	return "-"
}

func formatRiskLabel(level string) string {
	switch strings.ToUpper(strings.TrimSpace(level)) {
	case "HIGH":
		return "HIGH（高危）"
	case "MEDIUM":
		return "MEDIUM（中危）"
	case "LOW":
		return "LOW（低危）"
	case "NORMAL", "PASS", "":
		return "NORMAL（正常）"
	default:
		return strings.ToUpper(strings.TrimSpace(level))
	}
}

func resolveFindingPriority(f model.LogFinding) string {
	if strings.TrimSpace(f.Priority) != "" {
		return strings.TrimSpace(f.Priority)
	}
	switch strings.ToUpper(strings.TrimSpace(f.Severity)) {
	case "CRIT", "HIGH", "FATAL":
		return "P0 紧急整改"
	case "WARN", "MEDIUM":
		return "P1 优先整改"
	default:
		return "P2 建议关注"
	}
}

func resolveFindingRollback(f model.LogFinding) string {
	if strings.TrimSpace(f.RollbackHint) != "" {
		return strings.TrimSpace(f.RollbackHint)
	}
	return "执行加固或配置变更前请先备份原配置并保留应急会话，异常时按备份恢复并重载对应服务。"
}

// BuildAIReportRecordDocxBytes 将完整 AI 日志分析报告封装为标准 Microsoft Word (.docx) 字节流，
// 排版与结构对齐 Ai_Ops：完整元信息栏 + 一、总体评估摘要 + 二、逐项整改优先级与修改意见 + 三、完整评估报告原文。
func BuildAIReportRecordDocxBytes(rec model.AIReportRecord) ([]byte, error) {
	var doc docxBuilder

	reportCode := formatReportCode(rec)
	createdAt := strings.TrimSpace(rec.CreatedAt)
	if createdAt == "" {
		createdAt = model.NowLocalTime()
	}
	modelName := strings.TrimSpace(rec.Model)
	if modelName == "" {
		modelName = "数普智能日志分析引擎"
	}
	modeName := strings.TrimSpace(rec.Mode)
	if modeName == "" {
		modeName = "offline"
	}

	metaParts := []string{
		"报告编号：" + reportCode,
		"评估时间：" + createdAt,
		"分析引擎：" + modelName,
		"导出时间：" + model.NowLocalTime(),
	}
	doc.addTitle("AI 日志安全评估与整改意见报告", strings.Join(metaParts, "  |  "))

	// 完整元信息栏（6 项 3 列网格）
	doc.addKVGrid([][2]string{
		{"报告编号", reportCode},
		{"评估范围", formatReportScope(rec)},
		{"关联批次", formatReportBatch(rec)},
		{"综合风险等级", formatRiskLabel(rec.RiskLevel)},
		{"分析模式 / 模型", fmt.Sprintf("%s (%s)", modeName, modelName)},
		{"待整改建议数 / 耗时", fmt.Sprintf("%d 条 / %d ms", len(rec.Findings), rec.ElapsedMs)},
	})

	// 一、总体评估摘要
	doc.addHeading("一、总体评估摘要")
	summary := strings.TrimSpace(rec.Summary)
	if summary == "" {
		summary = "已完成所选日志深度分析，请结合下方逐项整改建议与完整评估报告原文开展核查与处置。"
	}
	doc.addParagraph(summary, "0F172A")
	if q := strings.TrimSpace(rec.Question); q != "" {
		doc.addParagraph("指定分析关注点："+q, "334155")
	}

	// 二、逐项整改优先级与修改意见
	doc.addHeading("二、逐项整改优先级与修改意见")
	if len(rec.Findings) > 0 {
		rows := make([][]string, 0, len(rec.Findings))
		for _, f := range rec.Findings {
			hostStr := strings.TrimSpace(f.Host)
			if hostStr == "" {
				hostStr = strings.TrimSpace(rec.HostIPs)
			}
			if hostStr == "" {
				hostStr = "-"
			}
			checkTitle := fmt.Sprintf("[%s] %s\n(命中 %d 条 · 级别 %s)", f.Category, f.Title, f.Count, f.Severity)

			var riskParts []string
			if rc := strings.TrimSpace(f.RootCause); rc != "" {
				riskParts = append(riskParts, "风险分析："+rc)
			}
			if sg := strings.TrimSpace(f.Suggestion); sg != "" {
				riskParts = append(riskParts, "修改意见："+sg)
			}
			riskAndFix := strings.Join(riskParts, "\n")
			if riskAndFix == "" {
				riskAndFix = "-"
			}

			var cmdParts []string
			if cmd := strings.TrimSpace(f.Command); cmd != "" {
				cmdParts = append(cmdParts, "参考命令：\n"+cmd)
			}
			cmdParts = append(cmdParts, "回滚提示："+resolveFindingRollback(f))
			cmdAndRollback := strings.Join(cmdParts, "\n")

			rows = append(rows, []string{
				resolveFindingPriority(f),
				hostStr,
				checkTitle,
				strings.TrimSpace(f.Detail),
				riskAndFix,
				cmdAndRollback,
			})
		}
		doc.addTable(
			[]string{"优先级", "主机 / 范围", "检查项 / 分类", "当前核查结果", "风险分析与修改意见", "参考加固命令与回滚"},
			rows,
			[]int{9, 13, 16, 18, 24, 20},
			0,
		)
	} else {
		doc.addParagraph("当前分析范围内未识别到已知高危入侵或系统崩溃特征，暂无紧急整改项。", "15803D")
	}

	// 三、完整评估报告原文
	if strings.TrimSpace(rec.Content) != "" {
		doc.addHeading("三、完整评估报告原文")
		doc.addMarkdownContent(rec.Content)
	}

	return doc.bytes()
}

// BuildAIReportDocxBytes 兼容旧版纯文本入参，自动构造结构化 Word (.docx) 字节流。
func BuildAIReportDocxBytes(title string, meta string, content string) ([]byte, error) {
	rec := model.AIReportRecord{
		ReportName: title,
		CreatedAt:  model.NowLocalTime(),
		Mode:       "ai",
		Model:      "数普智能日志分析引擎",
		RiskLevel:  "NORMAL",
		Summary:    meta,
		Content:    content,
	}
	return BuildAIReportRecordDocxBytes(rec)
}

// WriteAIReportDocx 将 AI 日志分析报告写入本地 .docx 文件。
func WriteAIReportDocx(filePath string, title string, meta string, content string) error {
	data, err := BuildAIReportDocxBytes(title, meta, content)
	if err != nil {
		return err
	}
	return os.WriteFile(filePath, data, 0644)
}

// BuildLogsDocxBytes 将单条或多条选中的日志详情封装为标准 Microsoft Word (.docx) 字节流。
func BuildLogsDocxBytes(title string, logs []model.LogEntry) ([]byte, error) {
	var doc docxBuilder
	if strings.TrimSpace(title) == "" {
		title = fmt.Sprintf("数普智能日志详情报告（共 %d 条）", len(logs))
	}
	meta := fmt.Sprintf("导出软件：%s (%s)  |  日志条数：%d 条  |  导出时间：%s",
		model.AppChineseName, model.AppEnglishName, len(logs), model.NowLocalTime())
	doc.addTitle(title, meta)

	// 概览表格
	doc.addHeading("一、日志清单概览")
	summaryRows := make([][]string, 0, len(logs))
	for i, item := range logs {
		addr := item.SourceIP
		if item.SourcePort > 0 {
			addr = fmt.Sprintf("%s:%d", item.SourceIP, item.SourcePort)
		}
		summaryRows = append(summaryRows, []string{
			fmt.Sprintf("#%d (ID:%d)", i+1, item.ID),
			item.ReceivedAt,
			fmt.Sprintf("%s\n%s", item.Host, addr),
			item.Protocol,
			fmt.Sprintf("%s / %s", item.Level, item.SevName),
			item.LogSource,
			item.Message,
		})
	}
	doc.addTable(
		[]string{"序号 / ID", "接收时间", "主机 / 来源 IP", "协议", "级别", "日志来源", "日志摘要"},
		summaryRows,
		[]int{10, 14, 14, 7, 10, 12, 33},
		4,
	)

	// 逐条明细
	doc.addHeading("二、日志完整原文与结构化字段")
	for i, item := range logs {
		addr := item.SourceIP
		if item.SourcePort > 0 {
			addr = fmt.Sprintf("%s:%d", item.SourceIP, item.SourcePort)
		}
		doc.addSubHeading(fmt.Sprintf("日志 #%d（ID: %d | 级别: %s / %s）", i+1, item.ID, item.Level, item.SevName))
		doc.addKVGrid([][2]string{
			{"接收时间", item.ReceivedAt},
			{"日志时间", item.LogTime},
			{"采集协议", item.Protocol},
			{"来源地址", addr},
			{"主机名称", item.Host},
			{"日志来源", item.LogSource},
		})
		raw := item.RawContent
		if strings.TrimSpace(raw) == "" {
			raw = item.Message
		}
		doc.addCodeBlock(raw, "raw")
		prettyJSON := formatPrettyJSON(item.StructuredJSON)
		if prettyJSON != "" && prettyJSON != "{}" {
			doc.addCodeBlock(prettyJSON, "json")
		}
	}

	return doc.bytes()
}

// WriteLogsDocx 将日志详情写入本地 .docx 文件。
func WriteLogsDocx(filePath string, title string, logs []model.LogEntry) error {
	data, err := BuildLogsDocxBytes(title, logs)
	if err != nil {
		return err
	}
	return os.WriteFile(filePath, data, 0644)
}

func formatPrettyJSON(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "{}" {
		return ""
	}
	var obj any
	if err := json.Unmarshal([]byte(trimmed), &obj); err != nil {
		return trimmed
	}
	b, err := json.MarshalIndent(obj, "", "  ")
	if err != nil {
		return trimmed
	}
	return string(b)
}

const contentTypesXML = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
  <Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/>
</Types>`

const rootRelsXML = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
</Relationships>`

const docRelsXML = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>
</Relationships>`

const stylesXML = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:styles xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:docDefaults>
    <w:rPrDefault>
      <w:rPr>
        <w:rFonts w:ascii="Microsoft YaHei" w:hAnsi="Microsoft YaHei" w:eastAsia="Microsoft YaHei"/>
        <w:sz w:val="19"/>
        <w:szCs w:val="19"/>
        <w:color w:val="0F172A"/>
      </w:rPr>
    </w:rPrDefault>
  </w:docDefaults>
</w:styles>`
