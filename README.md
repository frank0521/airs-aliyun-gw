# airs-guard：Higress / 阿里云 AI 网关 × Prisma AIRS

Higress Wasm 插件（Go），让经过 AI 网关的大模型调用自动接受 **Prisma AIRS AI Runtime Security**（API Intercept）检测：请求阶段扫描 prompt，响应阶段扫描模型回答（支持流式），命中策略时返回 OpenAI 兼容的拦截提示。应用侧零改动。

| 文档 | 适用 |
|---|---|
| [GUIDE.md](GUIDE.md) | 阿里云 AI 网关 / 云原生 API 网关；也包含 SCM 准备、插件参数、排障 |
| [GUIDE-higress.md](GUIDE-higress.md) | 自建开源 Higress（OCI 镜像 + McpBridge + WasmPlugin） |

| 目录 | 内容 |
|---|---|
| `plugin/` | 插件源码与单元测试（`bash plugin/build.sh` 编译出 `main.wasm`） |
| `higress/` | 自建 Higress 的部署 YAML 与构建推送脚本 |
| `local-test/` | 本地端到端测试：Higress 网关 + 模拟 AIRS / LLM（docker compose） |
| `scripts/` | 用真实 API Key 验证 AIRS 接口的脚本 |

`*.wasm` 为编译产物，不入库，按指南自行编译。
