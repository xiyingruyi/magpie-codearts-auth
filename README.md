# magpie-codearts-auth

华为云码道 CodeArts 的 Magpie / OpenCode 供应商插件（永久 AK/SK 路线，整合社区版核心对话与路由能力）。

> 本插件基于 [liuxigreen/magpie-codearts-auth](https://github.com/liuxigreen/magpie-codearts-auth)（MIT）改造，并参考整合了 `@magpie-community/opencode-codearts-auth`（MIT）的对话协议与路由增强，仅供个人自用。

## 功能

### 鉴权与账号
- **永久 AK/SK 登录**：使用华为云访问密钥（`SDK-HMAC-SHA256`）签名，无需处理 STS 临时凭据与一次性 `refresh_token` 续期互踢，不掉登录。
- **账号名与稳定主键**：通过华为云 STS / IAM 自动查询可读用户名或掩码手机号用于展示，账号主键 `accountId` 固定使用稳定 IAM `uid`（不覆写老账号已有键）；所有错误输出先脱敏 AK/SK 后截断，登录时覆写清空 `metadata.credential`。

### 每日签到与额度
- **每日自动签到（`auth.checkin`）**：走 `snap` 侧三步状态机（`GET /v1/ops/delivery?channel=IDE` → `POST /v1/ops/claim` → `POST /v1/ops/confirm`），常规签到与同期可领活动（排除邀请/学生认证）一并领取，顺手补确认卡在 `CLAIMED` 的活动；整条链共享 17 秒预算，避免撞宿主 20 秒超时。
- **积分分桶与过期展示（`auth.usage`）**：并行拉取积分账与历史 token 池（6 秒超时）；输出基础/按需/福利积分明细（`aside: true`，不误停账号）+ 总积分门控窗口（含结构化 `resetsAt` 与 `expiring` 即将过期积分），读取成功返回 `signIn: "renewed"` 自动消除失效红标。

### 模型、多模态与推理
- **实时模型清单与消耗系数**：从 `/v1/model/builtin` 实时同步在线模型、真实 `context_window`、输出上限（收敛至 `65536`）及 `rate` 消耗系数；自动过滤停用/隐藏及 `-vl` 专用视觉模型。
- **多模态与推理档位**：按实测放开支持图片的多模态模型（`glm-5.3-flash`、`deepseek-v4.1-flash(-1017)`、`kimi-k3(.1-pro)` 及云端 `supports_images: true` 的非 `-vl` 模型），其余显式标 `image: false`；导出各模型支持的 `reasoning_effort` `variants` 与 `reasoning: true`。

### 对话链路与容错（`loader.fetch`）
- **Thinking 与 `reasoning_effort`**：默认注入 `thinking: { type: "enabled" }` 分离思考内容（被拒自动剥离重试）；`none/off/disabled` 转 `thinking: { type: "disabled" }`；丢弃模型不支持的档位防 400。
- **GLM 防 60s 断流**：对 `glm-*` 且带 `tools` 的请求自动补 `tool_stream: true`（被拒自动剥离重试），避免写大文件时触发网关空闲超时。
- **超长 MCP 工具名还原**：自动截断超过 64 字符的函数名（`前55字_8位sha256`），并在非流式与跨 chunk SSE 流式中无损还原回原工具名，消除 `413`。
- **强制流式与 JSON 折叠**：对话统一以 `stream: true` 上行（对齐网关流式计费），调用方要 JSON 时自动折叠 SSE 为单个 `chat.completion`（兼容同 `index` 多 `tool_call`）。
- **并发门控与排队协同**：声明 `maxConcurrency: 3` + 账号级并发闸门；稳定复用 `x-ot-session-id`；`TM.00001041` 退避重试，超预算返 `429` 且文案避开宿主「额度用尽」关键词；支持网关 `429 queue-status: queued` 轮询，带 `x-magpie-fallback: 1` 时立刻 `DELETE` 退队并返 `503 + Retry-After` 交给路由组切换。
- **上游怪癖与风控处理**：自动剥离国内站拒收的 `stop`；请求统一使用官方内核 UA 并禁用重定向；`InferHub.ModelArts.81011.403`（含思考中途拦截）转 `400 content_filter` 并保活登录；WAF `403 TM.00000001` / 网络繁忙转 `503` 保活登录；>12 MB / 10 MB 超大请求体直接返中文 `413`；`406 not multimodal` 归一为 `400`。

## 安装

```bash
magpie plugin add github:xiyingruyi/magpie-codearts-auth
```

安装后在 Magpie 添加 `CodeArts` 账号，按 `AccessKeyId:SecretAccessKey` 格式粘贴华为云访问密钥即可。

## 可选配置（`magpie.options`）

| 选项 | 默认值 | 说明 |
|---|---|---|
| `thinking` | `true` | 设为 `false` 关闭默认注入 `thinking: { type: "enabled" }` |
| `maxInflight` | `3` | 单账号最大在途并发数（上限 3） |
| `retryBudgetMs` | `150000` | `TM.00001041` 重试总时间预算（ms） |
| `retryDelays` | `[2000,4000,6000,8000,10000]` | 重试退避间隔（ms，最后一项重复） |
| `queueBudgetMs` | `300000` | 网关队列最长等待时间（ms） |

