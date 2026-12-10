package main

import (
	"errors"
	"strings"

	"github.com/higress-group/wasm-go/pkg/wrapper"
	"github.com/tidwall/gjson"
)

const (
	defaultTimeout          = 3000
	defaultDenyCode         = 200
	defaultDenyMessage      = "很抱歉，该内容触发了企业 AI 安全策略（Prisma AIRS），已被拦截。"
	defaultUnavailableMsg   = "AI 安全检测服务暂时不可用，请稍后重试。"
	defaultScanPath         = "/v1/scan/sync/request"
	defaultAppName          = "aliyun-ai-gateway"
	defaultRequestJsonPath  = "messages"
	defaultResponseJsonPath = "choices.0.message.content"
	defaultStreamJsonPath   = "choices.0.delta.content"

	PromptScopeLastUser = "last_user" // 只扫描最后一条 user 消息（默认，成本最低）
	PromptScopeAll      = "all"       // 扫描全部 messages（含 system / tool 返回，可发现间接提示注入）
)

// AIRSConfig 插件配置。控制台里填 YAML，网关会自动转成 JSON 传给插件。
type AIRSConfig struct {
	// —— AIRS 连接信息 ——
	Client      wrapper.HttpClient
	ServiceName string // 网关里为 AIRS 创建的 DNS 服务的 FQDN，例如 airs.dns
	ServicePort int64  // 443
	ServiceHost string // AIRS 区域域名，例如 service-sg.api.aisecurity.paloaltonetworks.com
	ScanPath    string // 默认 /v1/scan/sync/request
	APIKey      string // SCM 里生成的 API Key，放在 x-pan-token 头
	Timeout     uint32 // 调用 AIRS 的超时（毫秒）

	// —— AIRS 安全配置文件 ——
	ProfileName      string            // AI Security Profile 名称
	ProfileID        string            // 也可以用 ID（与 ProfileName 二选一，ID 优先）
	ConsumerProfiles map[string]string // 按网关消费者覆盖 Profile 名称
	AppName          string            // 写入 metadata.app_name，便于在 SCM 日志中区分

	// —— 检测范围 ——
	CheckRequest                bool
	CheckResponse               bool
	PromptScope                 string // last_user | all
	IncludePromptInResponseScan bool   // 扫描回答时是否把 prompt 一起带上（会重复扫描 prompt）
	RequestJsonPath             string // 请求体中 messages 数组的路径
	ResponseJsonPath            string // 非流式回答文本的路径
	StreamJsonPath              string // 流式回答每个 chunk 中增量文本的路径

	// —— 拦截与容错 ——
	FailOpen       bool   // AIRS 调用失败时是否放行（true=放行，false=拦截）
	DenyCode       int64  // 拦截时返回的 HTTP 状态码，默认 200（让 OpenAI SDK 正常显示提示）
	DenyMessage    string // 拦截提示语
	UnavailableMsg string // fail-close 时的提示语
	ShowScanID     bool   // 是否在拦截提示中附带 scan_id，便于排障
}

func parseConfig(json gjson.Result, c *AIRSConfig) error {
	c.ServiceName = json.Get("serviceName").String()
	c.ServicePort = json.Get("servicePort").Int()
	c.ServiceHost = json.Get("serviceHost").String()
	c.APIKey = json.Get("apiKey").String()
	if c.ServiceName == "" || c.ServicePort == 0 || c.ServiceHost == "" {
		return errors.New("serviceName / servicePort / serviceHost 不能为空")
	}
	if c.APIKey == "" {
		return errors.New("apiKey 不能为空")
	}
	c.ScanPath = orDefault(json.Get("scanPath").String(), defaultScanPath)

	c.ProfileName = json.Get("profileName").String()
	c.ProfileID = json.Get("profileId").String()
	if c.ProfileName == "" && c.ProfileID == "" {
		return errors.New("profileName 与 profileId 至少填一个")
	}
	c.ConsumerProfiles = map[string]string{}
	json.Get("consumerProfiles").ForEach(func(k, v gjson.Result) bool {
		c.ConsumerProfiles[k.String()] = v.String()
		return true
	})
	c.AppName = orDefault(json.Get("appName").String(), defaultAppName)

	c.CheckRequest = boolOrDefault(json.Get("checkRequest"), true)
	c.CheckResponse = boolOrDefault(json.Get("checkResponse"), true)
	c.PromptScope = orDefault(json.Get("promptScope").String(), PromptScopeLastUser)
	if c.PromptScope != PromptScopeLastUser && c.PromptScope != PromptScopeAll {
		return errors.New("promptScope 只能是 last_user 或 all")
	}
	c.IncludePromptInResponseScan = json.Get("includePromptInResponseScan").Bool()
	c.RequestJsonPath = orDefault(json.Get("requestJsonPath").String(), defaultRequestJsonPath)
	c.ResponseJsonPath = orDefault(json.Get("responseJsonPath").String(), defaultResponseJsonPath)
	c.StreamJsonPath = orDefault(json.Get("streamJsonPath").String(), defaultStreamJsonPath)

	c.FailOpen = boolOrDefault(json.Get("failOpen"), true)
	c.DenyCode = defaultDenyCode
	if v := json.Get("denyCode"); v.Exists() {
		c.DenyCode = v.Int()
	}
	c.DenyMessage = orDefault(json.Get("denyMessage").String(), defaultDenyMessage)
	c.UnavailableMsg = orDefault(json.Get("unavailableMessage").String(), defaultUnavailableMsg)
	c.ShowScanID = boolOrDefault(json.Get("showScanId"), true)
	c.Timeout = defaultTimeout
	if v := json.Get("timeout"); v.Exists() && v.Int() > 0 {
		c.Timeout = uint32(v.Int())
	}

	c.Client = wrapper.NewClusterClient(wrapper.FQDNCluster{
		FQDN: c.ServiceName,
		Port: c.ServicePort,
		Host: c.ServiceHost,
	})
	return nil
}

// profileFor 返回某个消费者应使用的 Profile（名称）。
func (c *AIRSConfig) profileFor(consumer string) (name, id string) {
	if p, ok := c.ConsumerProfiles[consumer]; ok && p != "" {
		return p, ""
	}
	return c.ProfileName, c.ProfileID
}

func orDefault(v, d string) string {
	if strings.TrimSpace(v) == "" {
		return d
	}
	return v
}

func boolOrDefault(v gjson.Result, d bool) bool {
	if !v.Exists() {
		return d
	}
	return v.Bool()
}
