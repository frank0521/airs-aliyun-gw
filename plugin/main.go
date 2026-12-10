// airs-guard：阿里云 AI 网关（云原生 API 网关 / Higress）对接 Prisma AIRS AI Runtime Security 的 Wasm 插件。
//
// 工作方式：
//  1. 请求阶段：取出用户 prompt → 调 AIRS 同步扫描 → action=block 时直接返回拦截提示，不再转发给大模型。
//  2. 响应阶段：缓冲完整回答（流式回答会先缓冲再一次性下发）→ 调 AIRS 扫描 → block 时把回答替换成拦截提示。
//  3. AIRS 不可达 / 超时 / 返回异常时，按 failOpen 决定放行还是拦截。
package main

import (
	"net/http"
	"strings"

	"github.com/higress-group/proxy-wasm-go-sdk/proxywasm"
	"github.com/higress-group/proxy-wasm-go-sdk/proxywasm/types"
	"github.com/higress-group/wasm-go/pkg/log"
	"github.com/higress-group/wasm-go/pkg/wrapper"
	"github.com/tidwall/gjson"
)

const pluginName = "airs-guard"

// 上下文键
const (
	ctxConsumer  = "airs_consumer"
	ctxTrID      = "airs_tr_id"
	ctxUserIP    = "airs_user_ip"
	ctxPrompt    = "airs_prompt"
	ctxModel     = "airs_model"
	ctxReqStream = "airs_req_stream"
	ctxRespSSE   = "airs_resp_sse"
)

func main() {}

func init() {
	wrapper.SetCtx(
		pluginName,
		wrapper.ParseConfig(parseConfig),
		wrapper.ProcessRequestHeaders(onHttpRequestHeaders),
		wrapper.ProcessRequestBody(onHttpRequestBody),
		wrapper.ProcessResponseHeaders(onHttpResponseHeaders),
		wrapper.ProcessResponseBody(onHttpResponseBody),
	)
}

func onHttpRequestHeaders(ctx wrapper.HttpContext, c AIRSConfig) types.Action {
	consumer, _ := proxywasm.GetHttpRequestHeader("x-mse-consumer")
	trID, _ := proxywasm.GetHttpRequestHeader("x-request-id")
	ip, _ := proxywasm.GetHttpRequestHeader("x-real-ip")
	if ip == "" {
		xff, _ := proxywasm.GetHttpRequestHeader("x-forwarded-for")
		ip = strings.TrimSpace(strings.Split(xff, ",")[0])
	}
	ctx.SetContext(ctxConsumer, consumer)
	ctx.SetContext(ctxTrID, trID)
	ctx.SetContext(ctxUserIP, ip)
	ctx.DisableReroute()

	if !c.CheckRequest && !c.CheckResponse {
		ctx.DontReadRequestBody()
		ctx.DontReadResponseBody()
		return types.ActionContinue
	}
	if c.CheckResponse {
		// 让上游返回明文，便于插件解析回答
		_ = proxywasm.RemoveHttpRequestHeader("accept-encoding")
	}
	return types.ActionContinue
}

func onHttpRequestBody(ctx wrapper.HttpContext, c AIRSConfig, body []byte) types.Action {
	prompt := extractPrompt(&c, body)
	model := gjson.GetBytes(body, "model").String()
	isStream := gjson.GetBytes(body, "stream").Bool()
	ctx.SetContext(ctxPrompt, prompt)
	ctx.SetContext(ctxModel, model)
	ctx.SetContext(ctxReqStream, isStream)

	if !c.CheckRequest || prompt == "" {
		return types.ActionContinue
	}

	meta := metaFrom(ctx, model)
	err := c.Client.Post(c.ScanPath, scanHeaders(&c), buildScanBody(&c, meta, prompt, ""),
		func(status int, _ http.Header, resp []byte) {
			r, ok := parseScanResult(resp)
			if status != http.StatusOK || !ok {
				log.Errorf("[airs] prompt scan failed: status=%d body=%s", status, truncate(resp, 512))
				recordError(ctx, "request", status)
				if c.FailOpen {
					proxywasm.ResumeHttpRequest()
					return
				}
				ctx.DontReadResponseBody()
				sendDeny(&c, c.DenyCode, c.UnavailableMsg, model, isStream)
				return
			}
			record(ctx, "request", r)
			if strings.EqualFold(r.Action, "block") {
				log.Infof("[airs] prompt blocked: scan_id=%s detected=%s consumer=%s", r.ScanID, r.PromptDetected, meta.Consumer)
				ctx.DontReadResponseBody()
				sendDeny(&c, c.DenyCode, denyText(&c, r), model, isStream)
				return
			}
			proxywasm.ResumeHttpRequest()
		}, c.Timeout)
	if err != nil {
		log.Errorf("[airs] dispatch prompt scan failed: %v", err)
		recordError(ctx, "request", 0)
		if c.FailOpen {
			return types.ActionContinue
		}
		ctx.DontReadResponseBody()
		sendDeny(&c, c.DenyCode, c.UnavailableMsg, model, isStream)
		return types.ActionPause
	}
	return types.ActionPause
}

func onHttpResponseHeaders(ctx wrapper.HttpContext, c AIRSConfig) types.Action {
	if !c.CheckResponse {
		ctx.DontReadResponseBody()
		return types.ActionContinue
	}
	if status, _ := proxywasm.GetHttpResponseHeader(":status"); status != "200" {
		ctx.DontReadResponseBody() // 上游报错时不扫描，原样返回
		return types.ActionContinue
	}
	ct, _ := proxywasm.GetHttpResponseHeader("content-type")
	ctx.SetContext(ctxRespSSE, strings.Contains(ct, "text/event-stream"))
	ctx.BufferResponseBody()
	_ = proxywasm.RemoveHttpResponseHeader("content-length")
	return types.HeaderStopIteration
}

func onHttpResponseBody(ctx wrapper.HttpContext, c AIRSConfig, body []byte) types.Action {
	isSSE := ctx.GetBoolContext(ctxRespSSE, false)
	answer := extractResponse(&c, body, isSSE)
	if answer == "" {
		return types.ActionContinue
	}
	model := ctx.GetStringContext(ctxModel, "")
	prompt := ""
	if c.IncludePromptInResponseScan {
		prompt = ctx.GetStringContext(ctxPrompt, "")
	}
	meta := metaFrom(ctx, model)
	err := c.Client.Post(c.ScanPath, scanHeaders(&c), buildScanBody(&c, meta, prompt, answer),
		func(status int, _ http.Header, resp []byte) {
			r, ok := parseScanResult(resp)
			if status != http.StatusOK || !ok {
				log.Errorf("[airs] response scan failed: status=%d body=%s", status, truncate(resp, 512))
				recordError(ctx, "response", status)
				if c.FailOpen {
					proxywasm.ResumeHttpResponse()
					return
				}
				sendDeny(&c, c.DenyCode, c.UnavailableMsg, model, isSSE)
				return
			}
			record(ctx, "response", r)
			if strings.EqualFold(r.Action, "block") {
				log.Infof("[airs] response blocked: scan_id=%s detected=%s consumer=%s", r.ScanID, r.ResponseDetected, meta.Consumer)
				sendDeny(&c, c.DenyCode, denyText(&c, r), model, isSSE)
				return
			}
			proxywasm.ResumeHttpResponse()
		}, c.Timeout)
	if err != nil {
		log.Errorf("[airs] dispatch response scan failed: %v", err)
		recordError(ctx, "response", 0)
		if c.FailOpen {
			return types.ActionContinue
		}
		sendDeny(&c, c.DenyCode, c.UnavailableMsg, model, isSSE)
		return types.ActionPause
	}
	return types.ActionPause
}

func metaFrom(ctx wrapper.HttpContext, model string) scanMeta {
	return scanMeta{
		TrID:     ctx.GetStringContext(ctxTrID, ""),
		Consumer: ctx.GetStringContext(ctxConsumer, ""),
		Model:    model,
		UserIP:   ctx.GetStringContext(ctxUserIP, ""),
	}
}

// record 把检测结果写进网关 AI 日志（ai_log 字段），可在 SLS 中检索。
func record(ctx wrapper.HttpContext, phase string, r scanResult) {
	ctx.SetUserAttribute("airs_"+phase+"_action", r.Action)
	ctx.SetUserAttribute("airs_"+phase+"_category", r.Category)
	ctx.SetUserAttribute("airs_"+phase+"_scan_id", r.ScanID)
	ctx.SetUserAttribute("airs_"+phase+"_report_id", r.ReportID)
	detected := r.PromptDetected
	if phase == "response" {
		detected = r.ResponseDetected
	}
	ctx.SetUserAttribute("airs_"+phase+"_detected", detected)
	_ = ctx.WriteUserAttributeToLogWithKey(wrapper.AILogKey)
}

func recordError(ctx wrapper.HttpContext, phase string, status int) {
	ctx.SetUserAttribute("airs_"+phase+"_action", "error")
	ctx.SetUserAttribute("airs_"+phase+"_http_status", status)
	_ = ctx.WriteUserAttributeToLogWithKey(wrapper.AILogKey)
}

func truncate(b []byte, n int) string {
	if len(b) > n {
		return string(b[:n]) + "..."
	}
	return string(b)
}
