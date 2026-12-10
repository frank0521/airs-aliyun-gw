package main

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/higress-group/proxy-wasm-go-sdk/proxywasm"
)

// sendDeny 以 OpenAI Chat Completions 兼容格式返回拦截提示，
// 这样调用方的 OpenAI / DashScope 兼容 SDK 会把它当成一条正常回复显示，而不是报错。
func sendDeny(c *AIRSConfig, code int64, msg, model string, isStream bool) {
	id := fmt.Sprintf("chatcmpl-airs-%d", time.Now().UnixNano())
	created := time.Now().Unix()
	content, _ := json.Marshal(msg)
	modelJSON, _ := json.Marshal(model)

	if isStream {
		chunk := fmt.Sprintf(`{"id":"%s","object":"chat.completion.chunk","created":%d,"model":%s,"choices":[{"index":0,"delta":{"role":"assistant","content":%s},"finish_reason":"stop"}]}`,
			id, created, modelJSON, content)
		body := "data: " + chunk + "\n\ndata: [DONE]\n\n"
		proxywasm.SendHttpResponse(uint32(code), [][2]string{
			{"content-type", "text/event-stream;charset=UTF-8"},
			{"x-airs-blocked", "true"},
		}, []byte(body), -1)
		return
	}
	body := fmt.Sprintf(`{"id":"%s","object":"chat.completion","created":%d,"model":%s,"choices":[{"index":0,"message":{"role":"assistant","content":%s},"finish_reason":"stop"}],"usage":{"prompt_tokens":0,"completion_tokens":0,"total_tokens":0}}`,
		id, created, modelJSON, content)
	proxywasm.SendHttpResponse(uint32(code), [][2]string{
		{"content-type", "application/json"},
		{"x-airs-blocked", "true"},
	}, []byte(body), -1)
}

func denyText(c *AIRSConfig, r scanResult) string {
	if c.ShowScanID && r.ScanID != "" {
		return fmt.Sprintf("%s（事件编号：%s）", c.DenyMessage, r.ScanID)
	}
	return c.DenyMessage
}
