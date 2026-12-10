package main

import (
	"encoding/json"
	"strings"

	"github.com/tidwall/gjson"
)

// —— AIRS Scan API（同步）请求/响应结构 ——
// 参考：https://pan.dev/prisma-airs/api/airuntimesecurity/scan/scan-sync-request/

type scanRequest struct {
	TrID      string        `json:"tr_id,omitempty"`
	AIProfile scanProfile   `json:"ai_profile"`
	Metadata  scanMetadata  `json:"metadata"`
	Contents  []scanContent `json:"contents"`
}

type scanProfile struct {
	ProfileName string `json:"profile_name,omitempty"`
	ProfileID   string `json:"profile_id,omitempty"`
}

type scanMetadata struct {
	AppName string `json:"app_name,omitempty"`
	AppUser string `json:"app_user,omitempty"`
	AIModel string `json:"ai_model,omitempty"`
	UserIP  string `json:"user_ip,omitempty"`
}

type scanContent struct {
	Prompt   string `json:"prompt,omitempty"`
	Response string `json:"response,omitempty"`
}

// scanResult 只取插件判断需要的字段，其余字段原样写进日志。
type scanResult struct {
	Action           string
	Category         string
	ScanID           string
	ReportID         string
	PromptDetected   string // 命中的检测项，如 "injection,dlp"
	ResponseDetected string
}

type scanMeta struct {
	TrID     string
	Consumer string
	Model    string
	UserIP   string
}

func buildScanBody(c *AIRSConfig, m scanMeta, prompt, response string) []byte {
	name, id := c.profileFor(m.Consumer)
	req := scanRequest{
		TrID:      m.TrID,
		AIProfile: scanProfile{ProfileName: name, ProfileID: id},
		Metadata: scanMetadata{
			AppName: c.AppName,
			AppUser: m.Consumer,
			AIModel: m.Model,
			UserIP:  m.UserIP,
		},
		Contents: []scanContent{{Prompt: prompt, Response: response}},
	}
	if id != "" {
		req.AIProfile.ProfileName = "" // ID 优先
	}
	b, _ := json.Marshal(req)
	return b
}

func scanHeaders(c *AIRSConfig) [][2]string {
	return [][2]string{
		{"Content-Type", "application/json"},
		{"Accept", "application/json"},
		{"x-pan-token", c.APIKey},
	}
}

func parseScanResult(body []byte) (scanResult, bool) {
	if !gjson.ValidBytes(body) {
		return scanResult{}, false
	}
	r := gjson.ParseBytes(body)
	action := r.Get("action").String()
	if action == "" {
		return scanResult{}, false
	}
	return scanResult{
		Action:           action,
		Category:         r.Get("category").String(),
		ScanID:           r.Get("scan_id").String(),
		ReportID:         r.Get("report_id").String(),
		PromptDetected:   trueKeys(r.Get("prompt_detected")),
		ResponseDetected: trueKeys(r.Get("response_detected")),
	}, true
}

// trueKeys 把 {"injection":true,"dlp":false} 变成 "injection"。
func trueKeys(obj gjson.Result) string {
	var hits []string
	obj.ForEach(func(k, v gjson.Result) bool {
		if v.Bool() {
			hits = append(hits, k.String())
		}
		return true
	})
	return strings.Join(hits, ",")
}
