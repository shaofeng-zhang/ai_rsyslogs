package exporter

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"os"
	"strings"

	"supool_rsyslogs/internal/model"
)

// DocSection 表示导出到 Word 文档中的一个段落或代码块。
type DocSection struct {
	Heading string
	Lines   []string
	IsCode  bool
}

// BuildAIReportDocxBytes 将 AI 日志分析报告封装为标准 Microsoft Word (.docx) 字节流。
func BuildAIReportDocxBytes(title string, meta string, content string) ([]byte, error) {
	sections := []DocSection{
		{
			Heading: "分析概览",
			Lines:   []string{meta, "导出软件：" + model.AppChineseName + " (" + model.AppEnglishName + ")", "导出时间：" + model.NowLocalTime()},
		},
		{
			Heading: "AI 分析报告正文",
			Lines:   splitLinesPreserve(content),
		},
	}
	return buildDocxBytes(title, sections)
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
	sections := []DocSection{
		{
			Heading: "导出概览",
			Lines: []string{
				fmt.Sprintf("共包含日志条数：%d 条", len(logs)),
				"导出软件：" + model.AppChineseName + " (" + model.AppEnglishName + ")",
				"导出时间：" + model.NowLocalTime(),
			},
		},
	}

	for i, item := range logs {
		addr := item.SourceIP
		if item.SourcePort > 0 {
			addr = fmt.Sprintf("%s:%d", item.SourceIP, item.SourcePort)
		}
		sections = append(sections, DocSection{
			Heading: fmt.Sprintf("日志 #%d（ID: %d | 级别: %s / %s）", i+1, item.ID, item.Level, item.SevName),
			Lines: []string{
				fmt.Sprintf("接收时间：%s", item.ReceivedAt),
				fmt.Sprintf("日志时间：%s", item.LogTime),
				fmt.Sprintf("采集协议：%s", item.Protocol),
				fmt.Sprintf("来源地址：%s", addr),
				fmt.Sprintf("主机名称：%s", item.Host),
				fmt.Sprintf("日志来源：%s", item.LogSource),
			},
		})
		sections = append(sections, DocSection{
			Heading: "原始内容",
			Lines:   splitLinesPreserve(item.RawContent),
			IsCode:  true,
		})
		prettyJSON := formatPrettyJSON(item.StructuredJSON)
		if prettyJSON != "" && prettyJSON != "{}" {
			sections = append(sections, DocSection{
				Heading: "结构化字段 (JSON)",
				Lines:   splitLinesPreserve(prettyJSON),
				IsCode:  true,
			})
		}
	}

	return buildDocxBytes(title, sections)
}

// WriteLogsDocx 将日志详情写入本地 .docx 文件。
func WriteLogsDocx(filePath string, title string, logs []model.LogEntry) error {
	data, err := BuildLogsDocxBytes(title, logs)
	if err != nil {
		return err
	}
	return os.WriteFile(filePath, data, 0644)
}

func buildDocxBytes(docTitle string, sections []DocSection) ([]byte, error) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)

	files := map[string]string{
		"[Content_Types].xml":          contentTypesXML,
		"_rels/.rels":                  rootRelsXML,
		"word/_rels/document.xml.rels": docRelsXML,
		"word/styles.xml":              stylesXML,
		"word/document.xml":            buildDocumentXML(docTitle, sections),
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

func buildDocumentXML(title string, sections []DocSection) string {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?>`)
	b.WriteString(`<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">`)
	b.WriteString(`<w:body>`)

	b.WriteString(paragraphXML(title, "Title", false))

	for _, sec := range sections {
		if strings.TrimSpace(sec.Heading) != "" {
			b.WriteString(paragraphXML(sec.Heading, "Heading1", false))
		}
		for _, line := range sec.Lines {
			if sec.IsCode {
				b.WriteString(paragraphXML(line, "CodeBlock", true))
			} else {
				b.WriteString(paragraphXML(line, "Normal", false))
			}
		}
	}

	b.WriteString(`<w:sectPr><w:pgSz w:w="11906" w:h="16838"/><w:pgMar w:top="1134" w:right="1134" w:bottom="1134" w:left="1134"/></w:sectPr>`)
	b.WriteString(`</w:body></w:document>`)
	return b.String()
}

func paragraphXML(text string, styleID string, isCode bool) string {
	escaped := xmlEscape(sanitizeXMLText(text))
	var b strings.Builder
	b.WriteString(`<w:p>`)
	b.WriteString(`<w:pPr><w:pStyle w:val="` + styleID + `"/>`)
	if isCode {
		b.WriteString(`<w:shd w:val="clear" w:color="auto" w:fill="F1F5F9"/>`)
		b.WriteString(`<w:ind w:left="180" w:right="180"/>`)
	}
	b.WriteString(`</w:pPr>`)
	b.WriteString(`<w:r><w:t xml:space="preserve">` + escaped + `</w:t></w:r>`)
	b.WriteString(`</w:p>`)
	return b.String()
}

func xmlEscape(s string) string {
	var buf bytes.Buffer
	_ = xml.EscapeText(&buf, []byte(s))
	return buf.String()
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

func splitLinesPreserve(s string) []string {
	normalized := strings.ReplaceAll(s, "\r\n", "\n")
	lines := strings.Split(normalized, "\n")
	if len(lines) == 0 {
		return []string{""}
	}
	return lines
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
  <w:style w:type="paragraph" w:default="1" w:styleId="Normal">
    <w:name w:val="Normal"/>
    <w:pPr><w:spacing w:after="100" w:line="300" w:lineRule="auto"/></w:pPr>
    <w:rPr>
      <w:rFonts w:ascii="Microsoft YaHei" w:eastAsia="Microsoft YaHei" w:hAnsi="Microsoft YaHei"/>
      <w:sz w:val="21"/>
      <w:color w:val="1E293B"/>
    </w:rPr>
  </w:style>
  <w:style w:type="paragraph" w:styleId="Title">
    <w:name w:val="Title"/>
    <w:pPr><w:spacing w:after="200"/></w:pPr>
    <w:rPr>
      <w:rFonts w:ascii="Microsoft YaHei" w:eastAsia="Microsoft YaHei" w:hAnsi="Microsoft YaHei"/>
      <w:b/>
      <w:sz w:val="34"/>
      <w:color w:val="0F172A"/>
    </w:rPr>
  </w:style>
  <w:style w:type="paragraph" w:styleId="Heading1">
    <w:name w:val="Heading 1"/>
    <w:pPr><w:spacing w:before="200" w:after="80"/></w:pPr>
    <w:rPr>
      <w:rFonts w:ascii="Microsoft YaHei" w:eastAsia="Microsoft YaHei" w:hAnsi="Microsoft YaHei"/>
      <w:b/>
      <w:sz w:val="25"/>
      <w:color w:val="1E3A5F"/>
    </w:rPr>
  </w:style>
  <w:style w:type="paragraph" w:styleId="CodeBlock">
    <w:name w:val="CodeBlock"/>
    <w:pPr><w:spacing w:before="20" w:after="40" w:line="260" w:lineRule="auto"/></w:pPr>
    <w:rPr>
      <w:rFonts w:ascii="Consolas" w:eastAsia="Microsoft YaHei" w:hAnsi="Consolas"/>
      <w:sz w:val="18"/>
      <w:color w:val="0F172A"/>
    </w:rPr>
  </w:style>
</w:styles>`
