package main

import (
	"bytes"
	"strings"

	"github.com/tidwall/gjson"
)

// messageText 把 OpenAI 消息的 content 统一转成文本：
// 既支持 "content":"xxx"，也支持多模态数组 [{"type":"text","text":"xxx"},...]。
func messageText(content gjson.Result) string {
	if content.IsArray() {
		var parts []string
		content.ForEach(func(_, p gjson.Result) bool {
			if t := p.Get("text"); t.Exists() {
				parts = append(parts, t.String())
			}
			return true
		})
		return strings.Join(parts, "\n")
	}
	return content.String()
}

// extractPrompt 按 promptScope 从请求体取出要送检的文本。
func extractPrompt(c *AIRSConfig, body []byte) string {
	msgs := gjson.GetBytes(body, c.RequestJsonPath)
	if !msgs.IsArray() {
		// 非 chat 格式（例如 completions 的 prompt 字段），尽量兜底
		return gjson.GetBytes(body, "prompt").String()
	}
	arr := msgs.Array()
	if c.PromptScope == PromptScopeAll {
		var sb strings.Builder
		for _, m := range arr {
			text := messageText(m.Get("content"))
			if text == "" {
				continue
			}
			sb.WriteString(m.Get("role").String())
			sb.WriteString(": ")
			sb.WriteString(text)
			sb.WriteString("\n")
		}
		return strings.TrimSpace(sb.String())
	}
	for i := len(arr) - 1; i >= 0; i-- {
		if arr[i].Get("role").String() == "user" {
			return messageText(arr[i].Get("content"))
		}
	}
	return ""
}

// extractResponse 取出模型回答文本，兼容非流式 JSON 和 SSE 流式。
func extractResponse(c *AIRSConfig, body []byte, isStream bool) string {
	if !isStream {
		return gjson.GetBytes(body, c.ResponseJsonPath).String()
	}
	var sb strings.Builder
	for _, line := range bytes.Split(body, []byte("\n")) {
		line = bytes.TrimSpace(line)
		if !bytes.HasPrefix(line, []byte("data:")) {
			continue
		}
		data := bytes.TrimSpace(bytes.TrimPrefix(line, []byte("data:")))
		if len(data) == 0 || bytes.Equal(data, []byte("[DONE]")) || !gjson.ValidBytes(data) {
			continue
		}
		sb.WriteString(gjson.GetBytes(data, c.StreamJsonPath).String())
	}
	return sb.String()
}
