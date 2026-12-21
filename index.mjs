/**
 * magpie-codearts-auth —— magpie/OpenCode provider 插件：华为云码道 CodeArts。
 *
 * - 授权：华为云访问密钥 AK/SK（一个输入框粘贴 "AK:SK"，SDK-HMAC-SHA256 签名）
 * - 每日签到：GET /v1/ops/delivery?channel=IDE → POST /v1/ops/claim → POST /v1/ops/confirm
 *   （auth.checkin；领的是**积分**，每日 1000）
 * - 积分余额：GET snap-manager /snap-manager/v1/statistics/plugin（auth.usage）
 * - 免费 Token 池：**2026-10-20 官方已结束**（论坛公告 + 活动 PDF 目录移除 + 实测
 *   `4000 invalid channel, group not found`）。opengw 那套 balance/config 保留为
 *   「拿得到才展示」的可选窗口，但不再指望它——现在只有积分一本账。
 * - 对话：POST snap-access /api/v2/chat/completions（OpenAI chat 形态，body 原样转发）
 *   · 福利模型（benefit）必须附加 maas_type/model-id/model-name 三个头并参与签名
 *   · 老套餐模型（AgentCenter）不能带这三个头（上游报 unsupported model）
 * - 模型清单：GET snap-access /v1/model/builtin（与 IDE 模型下拉同源，实时）
 *   · opengw 的 `/api/v1/gateway/config` 自 2026-10-20 起固定 4000，已不再使用
 *
 * 协议事实来源：codearts2api（cnb.cool/itq5）与 Johnsheng1/codearts2api 的逆向实测记录。
 * 基于 MIT 开源协议与社区逆向成果，详见 README 致谢节。
 *
 * --- 相对骨架版（0.1.0）的三处修正 ---
 * ① 登录：宿主的 apiKey 分支只把用户输入放进 `key` 参数，**从不并入 inputs**，
 *    因此 `m.prompts` 里的项能进 inputs、而 key 框的值不能。骨架版 `authorize`
 *    读 `inputs.key` ⇒ 永远拿到空 AK ⇒ 100% 无法登录。本版改为**单个 prompt 项**
 *    收集 "AK:SK" 组合串，由插件 split，AK/SK 都在 inputs 里 ⇒ authorize 拿得到。
 * ② 通道判定：上游是黑名单（`benefit = model not in AGENT_MODELS`），骨架版用
 *    硬编码白名单 ⇒ 云端同步来的新模型会走错通道报 `unsupported model`。本版按
 *    黑名单判定，并优先采用云端返回的 `channel` 字段。
 * ③ 模型清单：保留云端返回的 `channel` 字段（上游 server.py 正是用它构建黑名单）。
 *
 * --- 0.2.4 的四处修正（见 README「0.2.4」节） ---
 * ④ 会话 ID：所有请求带上稳定的 `x-ot-session-id`。不带时上游按请求各自计一个新
 *    会话，几个并发就撞上「每账号 3 个并发会话」的上限，返回 TM.00001041 ——
 *    而 magpie 会把这条错误里的「上限」二字当成额度用尽的特征（宿主
 *    `internal/gateway/routing.go` 的 usedUpWords 含 `上限`），把账号误标成
 *    「额度用尽」并休息 15 分钟。这是「额度明明没用完却显示已用完」的根因。
 * ⑤ usage window 的 `amount` 是「已用」不是「剩余」（宿主 quotaCount 按
 *    `amount / limit` 渲染），`unit` 是 tokens 不是积分（与控制台的积分是两种货币）。
 * ⑥ 模型 context/output 不再猜（猜出来的正数会被宿主当成硬上限，把长上下文截断）。
 * ⑦ 签到状态窗口不再填满 100%（`aside` 虽已免责路由，但满格红条会被误读成额度用尽）。
 *
 * --- 0.2.17：签到/余额搬回 snap 侧的两本账（详见 README「0.2.17」节） ---
 * ⑧ 此前把「限时福利」的 `POST opengw /api/v1/benefit/claim` 当成了签到 —— 那是
 *    **每日 1000 万免费 token 池**，不是积分。真正的每日签到领 1000 积分在 snap 引擎上：
 *    `GET /v1/ops/delivery?channel=IDE` 看活动状态 → `POST /v1/ops/claim` 领 →
 *    `POST /v1/ops/confirm` 确认（三步，缺 confirm 会卡在 CLAIMED）。
 * ⑨ 积分余额读 `GET /snap-manager/v1/statistics/plugin` 的
 *    `usageTotalPackageCredit.package_credit_remain`。**前缀必须带 `snap-manager`**
 *    （与 `/v1/ops/*` 相反，混用是此前 12 条候选路径全部扫不到的原因）。
 * ⑩ 可选头 `agent-type: PromptCenter` 用小写且参与签名 —— 大写的 `Agent-Type`
 *    在 APIG 眼里是系统头，不入签名会 401 APIG.0301（实测）。
 */

import { createHash, createHmac, randomBytes } from "node:crypto";

// ---------------------------------------------------------------------------
// 端点常量
// ---------------------------------------------------------------------------

const SNAP_HOST = "https://snap-access.cn-north-4.myhuaweicloud.com";
const CHAT_PATH = "/api/v2/chat/completions";
const OPENGW_HOST = "https://opengw.developer.huaweicloud.com";
const CLAIM_PATH = "/api/v1/benefit/claim";
const BALANCE_PATH = "/api/v1/user/tokens/balance";
/** 内置模型清单（snap 侧，与 IDE 模型下拉同一份数据）—— 见 fetchBuiltinModels。 */
const BUILTIN_MODELS_PATH = "/v1/model/builtin";

/**
 * snap 引擎上的「积分」这套账（与 opengw 的免费 token 池是两本并行的账）。
 *
 * 🔴 前缀是这个接口最容易踩的坑：这三条 `snap-manager` 前缀**必须带**，
 *    而 `/v1/ops/*` 那三条**必须不带** —— 混起来就是 `APIG.0101 The API does not
 *    exist or has not been published in the environment`（此前扫不到签到接口的根因）。
 */
const STATS_PATH = "/snap-manager/v1/statistics/plugin"; // 积分余额 / 套餐到期
const OPS_DELIVERY_PATH = "/v1/ops/delivery"; // 活动清单（签到状态预检）
const OPS_CLAIM_PATH = "/v1/ops/claim"; // 领取（积分此时即到账）
const OPS_CONFIRM_PATH = "/v1/ops/confirm"; // 确认（把 CLAIMED 推进到 CONFIRMED）

/**
 * 华为云 STS / IAM 只读身份接口（仅用于获取账号显示名，绝不加入 loader.fetch 的转发白名单）。
 * - STS `/v5/caller-identity`：华为云官方声明无需身份策略权限，AK/SK 签名直出 principal_urn / principal_id / account_id。
 * - IAM `/v3.0/OS-CREDENTIAL/credentials/{ak}` 与 `/v3.0/OS-USER/users/{id}`：补取可读用户名 / 手机号 / 邮箱。
 */
const STS_HOST = "https://sts.cn-north-4.myhuaweicloud.com";
const STS_CALLER_IDENTITY_PATH = "/v5/caller-identity";
const IAM_HOST = "https://iam.cn-north-4.myhuaweicloud.com";
const IAM_CREDENTIAL_PATH = (ak) => `/v3.0/OS-CREDENTIAL/credentials/${encodeURIComponent(ak)}`;
const IAM_USER_PATH = (userId) => `/v3.0/OS-USER/users/${encodeURIComponent(userId)}`;
const IAM_USER_V3_PATH = (userId) => `/v3/users/${encodeURIComponent(userId)}`;
const IDENTITY_TIMEOUT_MS = 4_000;
const IDENTITY_CACHE_TTL_MS = 6 * 60 * 60 * 1000;

/** 渠道：IDE = 码道客户端/插件（网页端用 WEB）。 */
const OPS_CHANNEL = "IDE";

/**
 * 每日签到活动的身份。`campaignId` 有时会变，所以**按 type 认**，
 * 只有 type 缺失时才回落到这个 id（见 pickDailyCampaign）。
 */
const DAILY_CAMPAIGN_TYPE = "USER_LOGIN";
const DAILY_CAMPAIGN_ID = 1;

/**
 * 「活动福利」里**不能自动领**的活动类型。
 *
 * 这两类要真实的「好友注册」「学生认证」事件才置 ELIGIBLE，服务端也拒绝直接 claim
 * （回 40001「该活动类型需要先通过触发接口激活」）。多账号自动刷邀请违反活动条款，
 * 所以一律不碰 —— 只保留人工领取。
 *
 * 反过来说，**其余类型**只要服务端自己把 status 置成 ELIGIBLE，就是「现在能领」：
 * 2026-11 的 Skill 创新大赛每日签到礼就是这样一条独立活动（campaignId 不是 1，
 * 每天 1000 积分），和常规每日签到的接口完全一样，没必要为它写死一个 type。
 */
const AUTO_CLAIM_DENY_TYPES = new Set(["INVITE_USER", "STUDENT_CERTIFIED"]);

/**
 * snap 侧的可选头。🔴 必须用小写 `agent-type` **并参与签名**：
 * 大写的 `Agent-Type` 在 APIG 眼里是系统头，不入 SignedHeaders 直接
 * 401 `APIG.0301 verify ak sk signature fail`（实测；小写不签也能过，
 * 但签上更稳，上游收紧策略时也不会把我们打成未签名请求）。
 */
const AGENT_TYPE_HEADER = { "agent-type": "PromptCenter" };

/**
 * snap 侧请求的单次超时。
 *
 * 🔴 这是**总预算**问题，不是单个请求的问题：宿主给 `auth.usage` / `auth.checkin`
 *    钩子的 context 只有 20 秒（`context.WithTimeout(ctx, 20*time.Second)`），而
 *    签到一次要串 2~3 个请求（delivery → claim → confirm），usage 一次要打两个账
 *    接口。opengw 那边给的 12 秒是单请求时代的余量，照抄到这里就会超预算：
 *    3 × 12 = 36 秒，宿主先放弃、插件后报错。
 *
 *    实测这一侧快得多（delivery 145~180ms、statistics 233~1440ms、claim/confirm 同量级），
 *    6 秒已有 4 倍余量；usage 的两个账接口改成并行，最坏也就一个超时。
 */
const SNAP_TIMEOUT_MS = 6_000;

/**
 * 单次 snap 请求的最小可用时间。
 *
 * 🔴 6 秒是**单个请求**的余量，不是**整条链**的余量：`snapEnvelope` 撞到
 *    APIG.0301 会去掉可选头重发一次，最坏就是 12 秒。签到串 3 步（delivery →
 *    claim → confirm）再加补确认，最坏能到 36 秒 —— 宿主 20 秒就放弃了。
 *    所以签到链改成**共用一条 deadline**：每次发请求前按剩余时间重新算超时，
 *    剩余不够就干脆不发（报预算错误，由上层决定是否还要动作）。
 */
const SNAP_MIN_TIMEOUT_MS = 1_000;

/**
 * 签到这一次调用的内部预算。
 *
 * 宿主给 20 秒，这里只用到 17 秒：留 3 秒给宿主自己的序列化/落库。
 * 超预算就不再「顺手补确认」（那是可选的收尾动作），但**一定会**把已经拿到的
 * 结论准时返回 —— 报出结果比多做一次写请求重要。
 */
const CHECKIN_BUDGET_MS = 17_000;

/**
 * 老套餐 / 内置（AgentCenter / codearts）模型 —— **黑名单语义**：
 * 上游 `benefit = model not in AGENT_MODELS`，即不在这个名单里的一律按 benefit 处理。
 * 只是云端拿不到清单时的兜底，运行时会被 `provider.models` 拉回的 channel 覆盖。
 */
const AGENT_MODELS = [
  "openpangu-2.0-pro",
  "openpangu-2.0-flash",
  "openpangu-2.1-pro",
  "GLM-5.2",
  "glm-5.3",
  "glm-5.3-flash",
  "glm-5.2-sft-harmony",
  "deepseek-v4.1-flash-1017",
  "kimi-k3",
  "kimi-k3.1-pro",
  "speed",
];

/**
 * 上游**已确认下线且不可用**的模型 —— 不再出现在清单里。
 *
 * 注：2026-11/12 实测 `glm-5.3-flash` 已恢复为 builtin 内置多模态模型，
 * 已从停用名单移除；仅保留确认两端均 404 的历史福利模型。
 */
const RETIRED_MODELS = new Set(["deepseek-v4-pro-0813", "deepseek-v4-flash-0731"]);

/** 这条模型还该不该出现在清单里。 */
function modelRetired(id) {
  return RETIRED_MODELS.has(String(id ?? "").trim().toLowerCase());
}

/**
 * 上游 `max_tokens` **参数的硬上限**（实测出来的，不是猜的）。
 */
const MAX_OUTPUT_TOKENS = 65536;

/**
 * 伪装官方 CodeArts Agent 内核的 User-Agent（不参与签名）。
 * 华为 WAF 会对 `magpie/<version>` 等调用方 UA 返回 `403 TM.00000001`（网络繁忙）。
 */
const CHAT_USER_AGENT = "ai-sdk/provider-utils/4.0.21 runtime/bun/1.4.4";

/** 网关 WAF 拒流码与官方客户端判定的「登录真正失效」错误码。 */
const GATEWAY_REFUSED = "TM.00000001";
const SIGN_IN_GONE = /^(APIG\.0613|DEV\.0000000[123])$/;

/** 内容安全审核拒答（非账号问题，转 400 content_filter 让宿主切换候选）。 */
const CONTENT_REFUSED = /InferHub\.ModelArts\.81011\b/;

/** APIG 签名体硬上限 12 MB；InferHub 单次对话体上限约 10 MB。 */
const MAX_SIGNED_BODY = 12 * 1024 * 1024;
const INFERHUB_BODY_LIMIT = 10 * 1000 * 1000;

/** 思考模式与 GLM 流式工具参数常量。 */
const ENABLE_THINKING = { type: "enabled" };
const DISABLE_THINKING = { type: "disabled" };
const NO_THINKING = new Set(["none", "off", "disabled"]);
const GLM_MODEL = /^glm-/i;

/**
 * 各模型实测支持的 `reasoning_effort` 档位（键统一小写）。
 * 传模型不支持的档位会触发 `400 InferHub.ModelArts.81001.400`；
 * `kimi-k3*` 在 `none` 下仍会思考，因此不声明 `none`。
 */
const REASONING_LEVELS = {
  "deepseek-v4.1-flash-1017": ["none", "low", "medium", "high", "xhigh", "max"],
  "deepseek-v4.1-flash": ["none", "low", "medium", "high", "xhigh", "max"],
  "glm-5.3-flash": ["none", "low", "high", "max"],
  "glm-5.3": ["none", "low", "medium", "high", "xhigh", "max"],
  "glm-5.2": ["none", "low", "medium", "high", "xhigh", "max"],
  "glm-5.2-sft-harmony": ["none", "low", "medium", "high", "xhigh", "max"],
  "openpangu-2.1-pro": ["none", "low", "medium", "high", "xhigh", "max"],
  "openpangu-2.0-pro": ["none", "low", "medium", "high", "xhigh", "max"],
  "openpangu-2.0-flash": ["none", "low", "medium", "high", "xhigh", "max"],
  speed: ["none", "low", "medium", "high", "xhigh", "max"],
  "kimi-k3": ["low", "medium", "high", "xhigh", "max"],
  "kimi-k3.1-pro": ["low", "medium", "high", "xhigh", "max"],
};

const reasoningLevelsOf = (model) => REASONING_LEVELS[String(model ?? "").trim().toLowerCase()] ?? [];

const reasoningVariants = (levels) =>
  Object.fromEntries(levels.map((level) => [level, { reasoningEffort: level }]));

/** 静态兜底清单 —— 只在 `provider.models` 拉云端清单失败时才会被用到。 */
const MODEL_META = {
  "glm-5.3-flash": { name: "GLM-5.3 Flash", context: 1048576, output: MAX_OUTPUT_TOKENS, benefit: false },
  "deepseek-v4-pro-0813": { name: "DeepSeek V4 Pro", context: 0, output: MAX_OUTPUT_TOKENS, benefit: true },
  "deepseek-v4-flash-0731": { name: "DeepSeek V4 Flash", context: 0, output: MAX_OUTPUT_TOKENS, benefit: true },
  "deepseek-v4.1-flash": { name: "DeepSeek V4.1 Flash", context: 1000000, output: MAX_OUTPUT_TOKENS, benefit: true },
  "deepseek-v4.1-flash-1017": { name: "DeepSeek-V4.1-Flash-1017", context: 1048576, output: MAX_OUTPUT_TOKENS, benefit: false },
  "openpangu-2.1-pro": { name: "openPangu-2.1-Pro", context: 524288, output: MAX_OUTPUT_TOKENS, benefit: false },
  "openpangu-2.0-pro": { name: "OpenPangu 2.0 Pro", context: 0, output: MAX_OUTPUT_TOKENS, benefit: false },
  "openpangu-2.0-flash": { name: "OpenPangu 2.0 Flash", context: 0, output: MAX_OUTPUT_TOKENS, benefit: false },
  "GLM-5.2": { name: "GLM-5.2", context: 202752, output: MAX_OUTPUT_TOKENS, benefit: false },
  "glm-5.3": { name: "GLM-5.3", context: 1048576, output: MAX_OUTPUT_TOKENS, benefit: false },
  "glm-5.2-sft-harmony": { name: "GLM-5.2-ArkTS-SPARK", context: 202752, output: MAX_OUTPUT_TOKENS, benefit: false },
  "kimi-k3": { name: "Kimi-K3", context: 1048576, output: MAX_OUTPUT_TOKENS, benefit: false },
  "kimi-k3.1-pro": { name: "Kimi-K3.1-Pro", context: 1048576, output: MAX_OUTPUT_TOKENS, benefit: false },
  speed: { name: "Speed", context: 1048576, output: MAX_OUTPUT_TOKENS, benefit: false },
};

/**
 * 实测支持图片输入的多模态模型 ID（小写，与 CodeArts 0.2.9+ 及 `/v1/model/builtin`
 * 的 `supports_images: true` 一致）。其余模型一律明确声明 `image: false`。
 */
const VISION_MODELS = new Set([
  "deepseek-v4.1-flash-1017",
  "glm-5.3-flash",
  "deepseek-v4.1-flash",
  "kimi-k3.1-pro",
  "kimi-k3",
]);

/**
 * 这个模型收不收图。
 * 优先采信实测名单 `VISION_MODELS`，也接受云端 builtin 明确返回的 `supports_images: true`
 *（排除 `-vl` 专用视觉模型）；其余明确返回 false，绝不留空。
 */
function imageCapable(id, supportsImages) {
  const key = String(id ?? "").trim().toLowerCase();
  if (!key) return false;
  if (VISION_MODELS.has(key)) return true;
  if (supportsImages === true && !/-vl(-|$)/i.test(key)) return true;
  return false;
}

/**
 * 模型条目里要合并的 `modalities` 字段 —— **只给配置钩子（`codeartsModels()`）用**。
 *
 * 宿主把 `modalities.input` 转成 `capabilities.input` 只发生在一个地方：
 * `internal/plugin/host.js` 的**配置钩子模型**合并循环里
 * （`...(m.modalities?.input ? { input: modalities(m.modalities.input) } : {})`）。
 * 而 `provider.models` 钩子的返回值是**原样采用**的（同一文件
 * `out.models = Object.fromEntries(...{ ...m, id: k, providerID: id })`），
 * 那条路上写 `modalities` 会被静默丢掉 —— 那边要用下面的 `capabilitiesField()`。
 *
 * **未知就一个键都不写** —— 写 `image: false` 会被宿主当成「明确说不收」而把带图
 * 请求整个跳过，写 `true` 又是撒谎。宁可退回「没说」（行为与 0.2.12 一致），
 * 也不编一个可能错的值。与 `context: 0`、`MAX_OUTPUT_TOKENS` 同一条原则。
 *
 * @param {unknown} image `MODEL_META[id].image`：布尔值才算说了
 * @returns {{ modalities?: { input: string[], output: string[] } }}
 */
function modalitiesField(image) {
  if (typeof image !== "boolean") return {};
  return { modalities: { input: image ? ["text", "image"] : ["text"], output: ["text"] } };
}

/**
 * 宿主认可的模态种类，顺序照抄 `internal/plugin/host.js` 的 `MODALITIES`。
 */
const MODALITIES = ["text", "image", "audio", "video", "pdf"];

/**
 * 把模态清单摊成宿主 `capabilities.input` / `.output` 要的形状。
 *
 * **这必须和宿主自己的 `modalities()` 逐字一致 —— 每个键都要在，值必须是布尔。**
 * 宿主判定「厂商有没有说」用的是：
 *
 *   `imageSaid: typeof m.capabilities?.input?.image === "boolean"`
 *
 * 所以省掉值为 false 的键不是「简洁」，是把「明确说不收」降级成「没说」：
 * `{ text: true }` 里根本没有 `image`，`typeof undefined !== "boolean"`，
 * `imageSaid` 依旧是 false —— 带图请求照旧发给这个纯文本模型。
 * （0.2.13 就是这么写错的，已在 0.2.14 修掉。）
 *
 * @param {string[]} list 该方向支持的模态
 * @returns {Record<string, boolean>}
 */
const modalities = (list) =>
  Object.fromEntries(MODALITIES.map((k) => [k, (list ?? ["text"]).includes(k)]));

/**
 * 模型条目里要合并的 `capabilities` 字段 —— **只给 `provider.models` 钩子用**。
 *
 * 与 `modalitiesField()` 是同一件事的两条路（原因见上面那段）。宿主最终读的是
 * `m.capabilities?.input?.image`，所以：
 *
 *   · `input: { …, image: true }`   → `image:true,  imageSaid:true`（会看图）
 *   · `input: { …, image: false }`  → `image:false, imageSaid:true`（**明确**不看）
 *   · 整个键不写                     → `image:false, imageSaid:false`（没说）
 *
 * 中间那条就是本函数存在的理由：只有显式写了 `image: false`，宿主才会在带图请求里
 * **跳过**这个模型。输出方向固定只有文本，与配置路径的默认值保持一致。
 *
 * @param {unknown} image `MODEL_META[id].image`：布尔值才算说了
 * @returns {{ capabilities?: { input: Record<string, boolean>, output: Record<string, boolean> } }}
 */
function capabilitiesField(image) {
  if (typeof image !== "boolean") return {};
  return {
    capabilities: {
      input: modalities(image ? ["text", "image"] : ["text"]),
      output: modalities(["text"]),
    },
  };
}

/** 对话端点的绝对地址（loader 里判断「这是不是对话请求」用）。 */
const CHAT_ABS = `${SNAP_HOST}${CHAT_PATH}`;

/**
 * 把宿主给的地址解析成真正要打的地址；不是本 provider 的主机则返回 null。
 *
 * 宿主（plugins.go 的 pluginFetch）用 `baseURL + strings.TrimPrefix(rest, "/v1")`
 * 拼地址：baseURL 已经是 `SNAP_HOST/api/v2` 时拼出来正好是对话端点。但如果宿主
 * 哪天换了拼法、只给出 `…/chat/completions`，请求会静默 404（APIG.0101）。
 * 这里补第二道保险：只对**对话路径**把缺掉的 `/api/v2` 补回来，其它路径一律
 * 按原样签名转发（例如 `/v1/model/builtin` 不属于 `/api/v2`）。
 */
function resolveTarget(asked) {
  if (!sameHost(asked, SNAP_HOST)) return null;
  try {
    const u = new URL(asked);
    if (u.pathname === "/chat/completions" || u.pathname === "/v1/chat/completions") {
      u.pathname = CHAT_PATH;
      return u.toString();
    }
  } catch {
    return null;
  }
  return asked;
}

/**
 * magpie 宿主塞进插件 fetch 的「仅供插件阅读」的交接头（host.js 的 MAGPIE_ONLY）：
 * 它们告诉插件调用方的工作目录/仓库，或是否有候选 fallback，**不是给上游厂商看的**。
 */
const MAGPIE_ONLY_HEADERS = ["x-magpie-work-dir", "x-magpie-work-git", "x-magpie-fallback"];
const FALLBACK_HEADER = "x-magpie-fallback";

/** 网关排队接口与账号级并发控制常量。 */
const TRACE_QUEUE_URL = (traceId) => `${SNAP_HOST}/api/v1/concurrency/trace-queues/${encodeURIComponent(traceId)}`;
const ACCOUNT_MAX_INFLIGHT = 3;
const SESSION_RETRY_DELAYS_MS = [2_000, 4_000, 6_000, 8_000, 10_000];
const SESSION_RETRY_BUDGET_MS = 150_000;
const QUEUE_BUDGET_MS = 300_000;
const PERMIT_MAX_HOLD_MS = 15 * 60 * 1000;
const QUEUE_REQUEST_TIMEOUT_MS = 15_000;

/**
 * 两个 URL 是否同一个主机。
 *
 * 用 origin 比较而不是 `startsWith(SNAP_HOST)`：字符串前缀会把
 * `https://snap-access.cn-north-4.myhuaweicloud.com.evil.example/…`
 * 当成自己的地址，把 AK/SK 签名送出去。URL 解析失败一律视为「不是」。
 */
function sameHost(a, b) {
  try {
    return new URL(a).origin === new URL(b).origin;
  } catch {
    return false;
  }
}

/**
 * 云端 channel 缓存：**按账号**存 modelId → "agent" | "benefit"。
 * 由 provider.models 写入，供 loader 判定通道。跨请求存活（模块级）。
 *
 * 两点必须按账号隔离：
 *   ① channel 跟着账号的订阅走，不同账号可能把同一个模型放在不同通道；
 *   ② 同一模型名在不同账号下可能属于不同套餐，串用会走错通道报
 *      `unsupported model`。
 * 所以缓存键是 `AK → (modelId → channel)`，每个账号拉到清单时只替换自己那一层。
 */
const channelCache = new Map();

/** 该账号的 channel 表（测试里也能用空账号名直接灌数据）。 */
function channelTable(ak = "") {
  const key = String(ak ?? "");
  let t = channelCache.get(key);
  if (!t) channelCache.set(key, (t = new Map()));
  return t;
}

/**
 * 通道判定：返回 true 表示走 benefit（免费额度）通道。
 * 优先用云端 channel（先按账号查，再看传进来的显式值）；否则按上游黑名单语义
 * —— 不在 AGENT_MODELS 里的一律 benefit。
 */
function isBenefitChannel(modelId, knownChannel = "", ak = "") {
  const id = String(modelId ?? "").trim();
  if (!id) return false;
  const ch = String(knownChannel || channelTable(ak).get(id.toLowerCase()) || "").toLowerCase();
  if (ch === "benefit") return true;
  if (ch === "agent") return false;
  // 无 channel 信息 → 黑名单：命中 AgentCenter 名单才算老套餐，其余按 benefit
  return !AGENT_MODELS.some((m) => m.toLowerCase() === id.toLowerCase());
}

/**
 * 福利通道的熔断表：`AK|modelId` → 到期时间戳。
 *
 * 🔴 2026-10-20 22:00 前后，上游把福利通道整个摘掉了（两个账号、四个福利模型
 *    全部复现）。任何此前属于「限时福利」的模型只要带上那三个头就回
 *      {"error_code":"4004","error_msg":"benefit not found"}      （非流式）
 *      data:{"error_code":"InferHub.4004.200","error_msg":"benefit not found"} （流式首帧）
 *    而**不带**这三个头时 `deepseek-v4.1-flash` 照常推理（实测 200）。
 *
 *    这三个头参与签名，所以「该不该带」只能在拿到响应之后才知道 —— 每次都先撞
 *    一次再重发，等于把每个请求的延迟翻倍。这里按「账号 + 模型」记一笔：撞到
 *    `benefit not found` 就在 TTL 内直接走普通通道，TTL 过后再试一次福利通道
 *    （上游把活动恢复时能自动切回去）。
 *
 *    按模型而不是按账号记账，是因为「福利没了」完全可能只发生在某个模型上
 *    （活动只续了其中几个），一刀切会让好用的模型也跟着降级。
 */
const BENEFIT_DOWN_MS = 10 * 60 * 1000;
const benefitDown = new Map();

const benefitKey = (ak, model) => `${String(ak ?? "")}|${String(model ?? "").trim().toLowerCase()}`;

/** 该账号这条模型的福利通道是否处于熔断期。 */
function benefitBroken(ak, model, now = Date.now()) {
  const until = benefitDown.get(benefitKey(ak, model));
  if (until === undefined) return false;
  if (until > now) return true;
  benefitDown.delete(benefitKey(ak, model)); // 过期就清掉，允许再试福利通道
  return false;
}

/** 记一笔「这账号这条模型的福利通道不通」，TTL 内不再带那三个头。 */
function markBenefitBroken(ak, model, now = Date.now()) {
  benefitDown.set(benefitKey(ak, model), now + BENEFIT_DOWN_MS);
}

/**
 * 上游「福利通道没了」的两种写法（非流式 `4004 benefit not found`、
 * 流式首帧 `InferHub.4004.200 benefit not found`）。
 *
 * 只认这个签名，不认错误码 —— `4004` 太宽，别把别的业务错误也当成福利下线
 * 而去掉签名头重发。
 */
function benefitGone(text) {
  return /benefit\s+not\s+found|InferHub\.4004\b/i.test(String(text ?? ""));
}

/**
 * 权益网关整体下线（余额 / 领取 / 清单三个接口同一句
 * `4000 invalid channel, group not found`，实测 2026-10-20）。
 *
 * 这类错误是**终局**，不是「这次没拉到」：调用方据此静默退回静态清单 / 报
 * `ineligible`，而不是一直重试并刷日志。服务端哪天恢复，这条判定自然不再命中。
 */
function gatewayRetired(err) {
  const msg = String(err?.message ?? err ?? "");
  return /invalid\s+channel|group\s+not\s+found/i.test(msg);
}

// ---------------------------------------------------------------------------
// 上游会话 ID（并发上限的钥匙）
// ---------------------------------------------------------------------------

/**
 * 该账号在上游的会话 ID —— **必须稳定复用**。
 *
 * 上游按请求头 `x-ot-session-id` 统计并发会话，每账号上限 3 个。不带这个头时，
 * 上游只能按每个请求各记一个新会话，几个并发（主任务 + 子任务 + 后台任务）就
 * 打满上限，返回 `TM.00001041 并发会话数已达上限(3个)`。
 *
 * 而这条错误会被 magpie **误判成额度用尽**：宿主 `internal/gateway/routing.go`
 * 的 `usedUpWords` 正则里含中文词 `上限`，`TM.00001041` 的文案「已达上限」正好
 * 命中 → 判为 `failQuota` → 账号被标「额度用尽」并休息 15 分钟。额度其实没用完。
 * 带上稳定的会话 ID 后并发会话恒为 1，从源头避免这条错误。
 *
 * 由 AK 派生：同一账号恒定不变（跨请求、跨重启），换账号自然换新 ID。
 * 纯函数、不缓存 —— 与上游 IDE 侧的做法一致。
 */
function upstreamSessionId(ak) {
  const key = String(ak ?? "").trim();
  if (!key) return "";
  return "ses_" + createHash("sha256").update(key).digest("hex").slice(0, 16);
}

/**
 * 会话请求头（参与签名）。IDE 同时发这两个名字，这里保持一致。
 * 无 AK 时返回空对象，调用方按「没有就不发」处理。
 */
function sessionHeaders(ak) {
  const sid = upstreamSessionId(ak);
  return sid ? { "x-ot-session-id": sid, "user-session-id": sid } : {};
}

// ---------------------------------------------------------------------------
// 华为云 SDK-HMAC-SHA256 签名
// ---------------------------------------------------------------------------

/** RFC3986 编码（safe = "-_.~"，与华为云 SDK 一致）。 */
function rfc3986(v) {
  return encodeURIComponent(String(v)).replace(/[!'()*]/g, (c) => "%" + c.charCodeAt(0).toString(16).toUpperCase());
}

/**
 * 构造带华为云 SDK-HMAC-SHA256 签名的请求头。
 * 参与签名的头：host / content-type / x-sdk-date（+ 业务附加头）。
 * host 只参与签名计算，实际由 fetch 自动发送（undici 不允许手动设置）。
 */
function sdkSignedHeaders(method, url, bodyStr, ak, sk, extraHeaders = {}) {
  const u = new URL(url);
  // 规范化 URI / 查询串**只从这里算**（`signingParts` 是唯一实现）：两处各写一遍，
  // 迟早只改一处 —— 测试盯着那边、请求走的是这边，看着绿其实错的。
  const { canonicalUri, canonicalQuery } = signingParts(method, url, bodyStr);

  const sdkDate = new Date().toISOString().replace(/[-:]/g, "").replace(/\.\d{3}/, "");
  const headers = {
    host: u.host,
    "content-type": "application/json",
    "x-sdk-date": sdkDate,
    ...extraHeaders,
  };
  const signedNames = Object.keys(headers).sort();
  const canonicalHeaders = signedNames.map((n) => `${n}:${String(headers[n]).trim()}\n`).join("");
  const signedHeaders = signedNames.join(";");
  // 规范化请求与待签串拆出来，测试才能单独复算（也才能在失败时把差异指出来）。
  const payloadHash = createHash("sha256").update(bodyStr ?? "").digest("hex");
  const canonicalRequest = `${method.toUpperCase()}\n${canonicalUri}\n${canonicalQuery}\n${canonicalHeaders}\n${signedHeaders}\n${payloadHash}`;
  const stringToSign = `SDK-HMAC-SHA256\n${sdkDate}\n${createHash("sha256").update(canonicalRequest).digest("hex")}`;
  const signature = createHmac("sha256", sk).update(stringToSign).digest("hex");

  const out = {};
  for (const n of signedNames) if (n !== "host") out[n] = headers[n];
  out.Authorization = `SDK-HMAC-SHA256 Access=${ak}, SignedHeaders=${signedHeaders}, Signature=${signature}`;
  return out;
}

/**
 * 只算签名**之前**的那些中间量（规范化 URI / 查询串 / 待签串），不发请求。
 *
 * 给测试用：签名算法如果只在测试里重算一遍，等于用同一份实现验证自己 ——
 * 实现里那个 bug 会被原样复制到断言里。真正的护栏是「钉死的已知答案」，
 * 这组中间量就是拿来跟手算结果逐段对照的。
 */
function signingParts(method, url, bodyStr) {
  const u = new URL(url);
  const canonicalUri = u.pathname.endsWith("/") ? u.pathname : `${u.pathname}/`;
  // 🔴 华为云 SDK 规范：查询串按 **key 再逐个比 value** 排序（两段比较）。
  //    只比 key 不是全序 —— 同一个 key 出现两次时（`?a=2&a=1`）顺序取决于
  //    浏览器给的原始顺序，而服务端会自己排一遍，两边算出的规范化请求就不一样，
  //    结果是 `401 APIG.0301`（看起来像 AK/SK 坏了）。今天签名的 URL 恰好都没有
  //    重复参数，所以这是个潜伏 bug：等哪天出现一个，排查成本极高。
  const params = [...u.searchParams.entries()].sort((a, b) =>
    a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0,
  );
  const canonicalQuery = params.map(([k, v]) => `${rfc3986(k)}=${rfc3986(v)}`).join("&");
  return { canonicalUri, canonicalQuery, method: method.toUpperCase(), body: bodyStr ?? "" };
}

// ---------------------------------------------------------------------------
// opengw 信封（error_code "0000" 成功，数据在 result）
// ---------------------------------------------------------------------------

// 🔴 默认别超过 magpie 的 20 秒。宿主给插件的 auth.usage / auth.checkin 钩子
//    `context.WithTimeout(ctx, 20*time.Second)`，从钩子被调起那一刻开始算。
//    这里原来给 30 秒 —— 上游一慢，宿主先放弃、插件后报超时，卡片上就是
//    「暂时无法获取最新额度」，签到则记成 failed。opengw 实测 p50 约 40ms。
async function envelope(path, { method = "GET", body, ak, sk, timeout = 12_000, fetcher = fetch }) {
  const url = `${OPENGW_HOST}${path}`;
  const bodyStr = body !== undefined ? JSON.stringify(body) : "";
  // 会话头只发给**对话端点**：并发上限是按对话会话算的，余额/签到这些
  // opengw 接口不是会话，多签一个头只是徒增「上游不认这个头」的风险
  // （登录就是靠余额接口做的，一旦它挂了整个插件都登不进来）。
  const headers = sdkSignedHeaders(method, url, bodyStr, ak, sk);
  let res, text;
  try {
    res = await fetcher(url, {
      method,
      headers,
      ...(bodyStr ? { body: bodyStr } : {}),
      signal: AbortSignal.timeout(timeout),
    });
    text = await res.text();
  } catch (cause) {
    throw Object.assign(new Error(`CodeArts 请求失败: ${redact(cause?.message ?? String(cause), ak, sk)}`), { cause });
  }
  let data;
  try { data = text ? JSON.parse(text) : undefined; } catch { data = undefined; }
  if (res.status !== 200 || !data) {
    throw new Error(`CodeArts ${path} HTTP ${res.status}: ${shorten(redact(text, ak, sk), 200)}`);
  }
  if (data.error_code !== undefined && !["0000", 0, null].includes(data.error_code)) {
    throw Object.assign(new Error(`CodeArts ${path} 业务错误 ${data.error_code}: ${redact(data.error_msg ?? "", ak, sk)}`), {
      errorCode: String(data.error_code),
    });
  }
  return data.result ?? {};
}

/**
 * snap 引擎的请求（积分账 / 活动 / 领取 / 确认都走这里）。
 *
 * 与 `envelope`（opengw）的三点不同，都是实测踩出来的：
 *   ① 带可选头 `agent-type`（小写，参与签名，见 AGENT_TYPE_HEADER）；
 *   ② 两种信封并存 —— `/v1/ops/*` 是 `{code, message, data}`（业务码走 HTTP 200），
 *      `/snap-manager/v1/statistics/plugin` 是**裸对象**。这里按顶层有没有 `code` 分派；
 *   ③ APIG 的失败是 HTTP 401/404 + `error_code`（APIG.0101 前缀错、APIG.0301 签名、
 *      APIG.0602 凭据过期），要连着 errorCode 一起抛出去给 checkinErrorOutcome 判。
 *
 * 🔴 APIG.0301 的兜底重发：这次抓到的是「大写 Agent-Type 未签名」会被拒。
 *    万一上游改成「小写也不许签」，我们去掉这个可选头再发一次就能自愈 ——
 *    它是可选头，去掉不影响语义。
 */
async function snapEnvelope(path, { method = "GET", body, ak, sk, query, timeout = SNAP_TIMEOUT_MS, deadline, fetcher = fetch } = {}) {
  const url = new URL(`${SNAP_HOST}${path}`);
  for (const [k, v] of Object.entries(query ?? {})) url.searchParams.set(k, String(v));
  const href = url.toString();
  const bodyStr = body !== undefined ? JSON.stringify(body) : "";
  // 剩余预算：传了 deadline 就按它算，没传就是单请求模式（整段 timeout 都归它）。
  const budgetLeft = () => (deadline === undefined ? timeout : Math.min(timeout, deadline - Date.now()));
  const send = (extra) => {
    const left = budgetLeft();
    // 🔴 预算见底就别发了：发出去也是被宿主先掐断，还会让上层误以为「网络错误」。
    if (left < SNAP_MIN_TIMEOUT_MS) {
      throw Object.assign(new Error(`CodeArts ${path} 超出本次调用预算，已跳过`), { errorCode: "BUDGET" });
    }
    const target = extra ? sdkSignedHeaders(method, href, bodyStr, ak, sk, extra) : sdkSignedHeaders(method, href, bodyStr, ak, sk);
    return fetcher(href, {
      method,
      headers: target,
      ...(bodyStr ? { body: bodyStr } : {}),
      signal: AbortSignal.timeout(left),
    });
  };
  let res, text;
  try {
    res = await send(AGENT_TYPE_HEADER);
    text = await res.text();
    // 重发也要按**剩余**预算算，不能各自再拿一份完整的 timeout —— 否则一次逻辑
    // 请求最坏就是 2 × timeout，签到三步下来直接冲破宿主的 20 秒。
    if (res.status === 401 && text.includes("APIG.0301") && budgetLeft() >= SNAP_MIN_TIMEOUT_MS) {
      res = await send(null);
      text = await res.text();
    }
  } catch (cause) {
    throw Object.assign(new Error(`CodeArts 请求失败: ${redact(cause?.message ?? String(cause), ak, sk)}`), {
      cause,
      // 预算耗尽是**我们自己**判的（errorCode "BUDGET"），不是网络故障：
      // 上层要能区分 —— 这种情况重试没意义，但也不该记成「上游挂了」。
      errorCode: cause?.errorCode,
    });
  }
  let data;
  try { data = text ? JSON.parse(text) : undefined; } catch { data = undefined; }
  if (res.status !== 200 || !data) {
    throw Object.assign(
      new Error(`CodeArts ${path} HTTP ${res.status}: ${shorten(redact(text, ak, sk), 200)}`),
      { errorCode: data?.error_code },
    );
  }
  // `/v1/ops/*` 信封：code 可能是数字 0 也可能是字符串 "0"（业务码一律走 HTTP 200）
  if (data.code !== undefined) {
    if (Number(data.code) !== 0) {
      throw Object.assign(new Error(`CodeArts ${path} 业务错误 ${data.code}: ${redact(data.message ?? "", ak, sk)}`), {
        errorCode: String(data.code),
      });
    }
    return data.data ?? {};
  }
  return data;
}

/** opengw 的 POST /api/v1/benefit/claim 旧路径已不再用于签到（见 README 0.2.17）。 */
async function claimStatus(ak, sk, opts = {}) {
  return envelope(CLAIM_PATH, { ak, sk, ...opts });
}

/** 免费额度余额：{total_quota, total_balance, used_amount, …}。 */
function fetchBalance(ak, sk, opts = {}) {
  return envelope(BALANCE_PATH, { ak, sk, ...opts });
}

// ---------------------------------------------------------------------------
// 账号身份与显示名（华为云 STS / IAM，best-effort，绝不阻塞登录或额度查询）
// ---------------------------------------------------------------------------

/** 按 AK 缓存已查询到的账号身份，避免每次刷新额度卡片都打一次 STS/IAM。 */
const identityCache = new Map();

/** 从华为云 principal_urn（如 iam::<domain>:user:<name>）提取 IAM 用户名；root 返回空串。 */
function parsePrincipalUrn(urn) {
  const s = bare(urn);
  if (!s) return "";
  const m = /^iam::[^:]+:user:(.+)$/i.exec(s);
  return m && m[1] ? m[1].trim() : "";
}

/** 手机号掩码（支持 0086-13800138000 / +86 138-0013-8000 / 13800138000 → 138****8000）。 */
function maskPhone(raw) {
  const s = bare(raw);
  if (!s) return "";
  const digits = s.replace(/[^\d]/g, "").replace(/^(?:00)?86(?=\d{11}$)/, "");
  if (digits.length >= 7) return `${digits.slice(0, 3)}****${digits.slice(-4)}`;
  return "";
}

/** 邮箱掩码（alice@example.com → a***@example.com）。 */
function maskEmail(raw) {
  const s = bare(raw);
  const at = s.indexOf("@");
  if (at <= 0 || at === s.length - 1) return "";
  return `${s[0]}***@${s.slice(at + 1)}`;
}

/** 判断是不是华为云自动生成的难读系统账号名（hid_... / hw_0086... / 32 位 hex）。 */
function isOpaqueAccountName(name) {
  const s = bare(name);
  if (!s) return true;
  if (/^hid_/i.test(s)) return true;
  if (/^hw_?(?:00)?86\d{7,}$/i.test(s)) return true;
  if (/^hw[0-9a-f]{10,}$/i.test(s)) return true;
  if (/^[0-9a-f]{32}$/i.test(s)) return true;
  return false;
}

/**
 * 选出给用户在 Magpie 中展示的账号名（绝不返回 API Key）：
 * 1. 可读用户名（自定义 IAM 用户名/账号名）优先；
 * 2. 若用户名是华为云系统自动生成的 hid_/hw_ 串，则优先显示掩码手机号或掩码邮箱；
 * 3. 若都没有，仍保留该用户名或凭据备注，总比 API Key 更具辨识度。
 */
function pickAccountLabel({ name, urnName, phone, email, description } = {}) {
  const rawName = bare(name) || bare(urnName);
  if (rawName && !isOpaqueAccountName(rawName)) return rawName.slice(0, 64);

  const maskedPhone =
    maskPhone(phone) ||
    (/^hw_?((?:00)?86\d{7,})$/i.test(rawName) ? maskPhone(rawName.replace(/^hw_?/i, "")) : "");
  if (maskedPhone) return maskedPhone;

  const maskedMail = maskEmail(email);
  if (maskedMail) return maskedMail;

  if (rawName) return rawName.slice(0, 64);
  const desc = bare(description);
  if (desc) return desc.slice(0, 64);
  return "";
}

async function signedJsonGet(url, { ak, sk, timeout = IDENTITY_TIMEOUT_MS, fetcher = fetch }) {
  try {
    const headers = sdkSignedHeaders("GET", url, "", ak, sk);
    const res = await fetcher(url, { method: "GET", headers, signal: AbortSignal.timeout(timeout) });
    if (!res?.ok) return null;
    const txt = await res.text();
    if (!txt) return null;
    const data = JSON.parse(txt);
    return data && typeof data === "object" ? data : null;
  } catch {
    return null;
  }
}

/**
 * 用 AK/SK 从华为云 STS / IAM 查询当前账号显示名与唯一 uid。
 * 全程 best-effort：失败、无权限或超时一律返回 null，绝不阻塞登录或额度查询。
 */
async function fetchAccountIdentity(ak, sk, { fetcher = fetch, timeout = IDENTITY_TIMEOUT_MS, useCache = false } = {}) {
  const key = bare(ak);
  if (!key || !bare(sk)) return null;
  if (useCache) {
    const hit = identityCache.get(key);
    if (hit && Date.now() - hit.at < IDENTITY_CACHE_TTL_MS) return hit.value;
  }

  let userId = "";
  let accountIdRaw = "";
  let urnName = "";
  let description = "";

  // ① 免权限 STS GetCallerIdentity：任意 AK/SK 均可调用
  const caller = await signedJsonGet(`${STS_HOST}${STS_CALLER_IDENTITY_PATH}`, { ak: key, sk, timeout, fetcher });
  if (caller) {
    userId = bare(caller.principal_id);
    accountIdRaw = bare(caller.account_id);
    urnName = parsePrincipalUrn(caller.principal_urn);
  }

  // ② 若 STS 不可用，回退 IAM 查 AK 归属的 user_id
  if (!userId) {
    const credRes = await signedJsonGet(`${IAM_HOST}${IAM_CREDENTIAL_PATH(key)}`, { ak: key, sk, timeout, fetcher });
    const cred = credRes?.credential && typeof credRes.credential === "object" ? credRes.credential : null;
    if (cred) {
      userId = bare(cred.user_id);
      description = bare(cred.description);
    }
  }

  // ③ 若已有清晰可读的 urnName（非 hid_/hw_ 乱码），直接结束无需多发请求；
  //    否则补查 IAM 用户详情获取可读用户名 / 手机号 / 邮箱。
  let user = null;
  if (userId && (!urnName || isOpaqueAccountName(urnName))) {
    const uRes =
      (await signedJsonGet(`${IAM_HOST}${IAM_USER_PATH(userId)}`, { ak: key, sk, timeout, fetcher })) ??
      (await signedJsonGet(`${IAM_HOST}${IAM_USER_V3_PATH(userId)}`, { ak: key, sk, timeout, fetcher }));
    if (uRes?.user && typeof uRes.user === "object") user = uRes.user;
  }

  const label = pickAccountLabel({
    name: user?.name,
    urnName,
    phone: user?.phone,
    email: user?.email,
    description: user?.description || description,
  });
  const uid = bare(user?.id) || userId || accountIdRaw || bare(user?.domain_id);
  const value = label || uid ? { label, uid } : null;
  identityCache.set(key, { at: Date.now(), value });
  return value;
}

/**
 * 积分账：`{remain, amount, used, expiring, packages[], endDate, packageName, isCreditPackage}`。
 *
 * 🔴 只认 `usageTotalPackageCredit` 这一个总数。`usageBasicPackageCredit` /
 *    `usageOnDemandPackageCredit` / `usageBonusPackageCredit` 是它的**构成明细**，
 *    相加即重复计算（实测：500 + 0 + 12000 = 12500 = 总数）。
 *    数值本身就是积分，不要再套「1 积分 = 10000 token」的折算 —— 那条只适用于
 *    每日 token 池，套到这里会把 12000 积分算成 1.2 亿。
 */
async function fetchCredits(ak, sk, opts = {}) {
  const r = await snapEnvelope(STATS_PATH, { ak, sk, ...opts });
  const metrics = (Array.isArray(r.metrics) ? r.metrics : []).filter((m) => m && typeof m === "object");
  const by = (name) => metrics.find((m) => m.name === name) ?? {};
  const total = by("usageTotalPackageCredit");
  const packages = [
    ["基础积分", "usageBasicPackageCredit"],
    ["按需积分", "usageOnDemandPackageCredit"],
    ["福利积分", "usageBonusPackageCredit"],
  ]
    .map(([name, key]) => {
      const m = by(key);
      return { name, amount: num(m.package_credit_amount), used: num(m.package_credit_used), remain: num(m.package_credit_remain) };
    })
    .filter((p) => p.amount !== undefined && p.amount > 0);
  return {
    remain: num(total.package_credit_remain),
    amount: num(total.package_credit_amount),
    used: num(total.package_credit_used),
    expiring: num(total.package_credit_expiring_amount),
    packages,
    endDate: typeof r.end_date === "string" ? r.end_date : undefined,
    packageName: r.package?.package_name_cn ?? r.package?.package_name_en,
    // 非积分账户（旧的 Token 计费）拿不到这一项，此时上面几个字段全是 undefined
    isCreditPackage: r.package?.is_credit_package !== false,
  };
}

/** 活动清单（含每日签到的 claimable / status，是幂等预检的唯一真相源）。 */
async function fetchCampaigns(ak, sk, opts = {}) {
  const d = await snapEnvelope(OPS_DELIVERY_PATH, { ak, sk, query: { channel: OPS_CHANNEL }, ...opts });
  // 🔴 「这次没拿到」与「确实没有活动」必须分开：
  //    items 是数组（哪怕空数组）= 上游明确告诉我们活动清单，按内容判；
  //    items 缺失 / null / 不是数组 = 上游降级或改了字段名，**这次是没查到**。
  //    后者若当成空清单，checkinPlan 会给出终局 ineligible，宿主当天就不再重试 ——
  //    一次后端抖动就白丢一天积分。抛错让它落到 failed（30 分钟后可重试）。
  if (!Array.isArray(d?.items)) {
    throw Object.assign(new Error("CodeArts 活动清单格式异常（缺 items），本次签到未判定"), { errorCode: "BAD_ITEMS" });
  }
  return d.items.filter((i) => i && typeof i === "object");
}

/**
 * 活动号必须是正整数才算可用。
 *
 * 🔴 两种坏值都必须挡住，否则会发出一个**会被静默丢弃字段**的写请求：
 *    undefined → `JSON.stringify({campaignId: undefined})` 里那个键直接消失，
 *    上游只看到缺参数；null → 发出去的是 `{"campaignId":null}`。
 *    两种都不是「业务失败」，而是我们自己造出来的畸形请求。
 */
function usableCampaignId(v) {
  const n = Number(v);
  return Number.isFinite(n) && n > 0 ? n : undefined;
}

/**
 * 挑出每日签到那一条：**按 type 认**，不按标题（标题会被上游改文案）。
 * campaignId 只在 type 缺失时兜底；没有可用活动号的一律不选（见 usableCampaignId）。
 */
function pickDailyCampaign(items) {
  const list = (Array.isArray(items) ? items : []).filter((i) => i && usableCampaignId(i?.campaignId) !== undefined);
  const wanted = DAILY_CAMPAIGN_TYPE.toUpperCase();
  const idOf = (i) => usableCampaignId(i?.campaignId);
  // 🔴 「第一条 type=USER_LOGIN」不等于「每日签到」。上游把一个季度里所有登录类活动
  //    都塞进 USER_LOGIN：常规签到（#34，100/天）、Skill 创新赛每日签到礼（#40，
  //    1000/天）、报名礼（#42，2000，一次性）。按顺序取第一条，线上会落到报名礼上 ——
  //    它一旦 CONFIRMED，整轮就变成「今日已签到 +2000」，而当天实际到账的是 100，
  //    宿主面板上的数字是假的（2026-11-16 线上实测：报 3100，实际 1100）。
  //    所以这里只取 campaignId 最小的那条（常规签到是最早的活动，id 最小、额度最低、
  //    天天都有），其余同类活动一律走 pickClaimableCampaigns 的「额外活动」分支。
  const candidates = list.filter((i) => String(i?.type ?? "").toUpperCase() === wanted).sort((a, b) => idOf(a) - idOf(b));
  return candidates[0] ?? list.find((i) => idOf(i) === DAILY_CAMPAIGN_ID) ?? null;
}

/**
 * 挑出这一轮该动的全部活动：每日签到（永远排第一）+ 其它「服务端说现在能领」的活动。
 *
 * 判据全部来自上游自己的字段，不猜标题、不猜 id：
 *   · status=ELIGIBLE 且 claimable !== false —— 服务端已经把它置成「今天可领」；
 *   · type 不在 AUTO_CLAIM_DENY_TYPES —— 靠真实事件触发的活动不碰。
 *
 * 🔴 这里**不按 type 白名单**挑。Skill 创新大赛的每日签到礼是一条独立活动，
 *    type / campaignId 都没有公开文档，写死任何一个都会在下次换活动时静默失效；
 *    而服务端只在「今天确实能领」时才置 ELIGIBLE，拿这个当唯一判据既准确又面向未来。
 *    每日签到仍按 type 认（pickDailyCampaign），它的文案/回退语义是单独一条线。
 */
function pickClaimableCampaigns(items, daily = pickDailyCampaign(items)) {
  const list = (Array.isArray(items) ? items : []).filter((i) => i && typeof i === "object");
  const out = daily ? [daily] : [];
  // 🔴 按 campaignId 去重，不是按对象身份（i === daily）：上游若把同一条活动下发成
  //    两行（type/文案不同、id 相同），按身份去重会让它被 claim 两次，而幂等键
  //    带毫秒时间戳、两次调用不保证落在同一毫秒，服务端拦不住。
  const seen = new Set(out.map((i) => usableCampaignId(i?.campaignId)).filter((v) => v !== undefined));
  for (const i of list) {
    if (i === daily) continue;
    const id = usableCampaignId(i?.campaignId);
    if (id === undefined || seen.has(id)) continue;
    if (AUTO_CLAIM_DENY_TYPES.has(String(i?.type ?? "").toUpperCase())) continue;
    if (String(i?.status ?? "").toUpperCase() !== "ELIGIBLE") continue;
    if (i?.claimable === false) continue;
    seen.add(id);
    out.push(i);
  }
  return out;
}

/** 领取（积分在 claim 这一步就到账，confirm 只推进状态）。 */
function opsClaim(ak, sk, campaignId, now = Date.now(), opts = {}) {
  const id = usableCampaignId(campaignId);
  if (id === undefined) throw new Error("CodeArts 活动号缺失或非法，无法领取");
  return snapEnvelope(OPS_CLAIM_PATH, {
    method: "POST",
    ak,
    sk,
    body: { campaignId: id, channel: OPS_CHANNEL, idempotentKey: `claim_${id}_${now}` },
    ...opts,
  });
}

/** 确认 —— 不带 channel、不带 idempotentKey（带了 channel 会 HTTP 400）。 */
function opsConfirm(ak, sk, campaignId, opts = {}) {
  const id = usableCampaignId(campaignId);
  if (id === undefined) throw new Error("CodeArts 活动号缺失或非法，无法确认");
  return snapEnvelope(OPS_CONFIRM_PATH, { method: "POST", ak, sk, body: { campaignId: id }, ...opts });
}

/**
 * 把「每日签到」与其余活动的结论合成一个 magpie 契约。
 *
 * 只有存在多余活动时才会走到这里；只有一条每日签到时 checkinFlow 直接返回它的结论，
 * 所以常规路径的 outcome / credit / message 与旧版逐字一致。
 *
 * 优先级是**故意**的：
 *   failed  > captcha > claimed > done > inactive > ineligible
 * 任何一条失败都要报 failed —— 宿主只对 failed 在 30 分钟后重试；报 claimed 会让
 * 「每日签到成功、活动领取失败」的当天直接丢掉那次活动。
 *
 * `inactive` 排在 done / claimed **之后**：它只描述某一条活动（比如「未开通该权益」），
 * 常规签到已经拿到手时不该把整轮结论改写成 inactive —— 宿主会把 inactive 当终态，
 * 连着那天签到的 100 积分一起从「已领」里抹掉。inactive 的说明仍会并进 message。
 *
 * credit 汇总 claimed 与 done 两种（done 的额度是今天已经到账的那份，旧版也照报），
 * failed / captcha 那几条不计数：钱没到账，不能写进余额。
 */
function mergeCheckin(daily, extras = []) {
  const parts = [daily, ...extras].filter(Boolean);
  const sumCredit = (list) => {
    let total;
    for (const p of list) {
      const c = num(p.credit);
      if (c !== undefined) total = (total ?? 0) + c;
    }
    return total;
  };
  const outcome = parts.some((p) => p.outcome === "failed")
    ? "failed"
    : parts.some((p) => p.outcome === "captcha")
      ? "captcha"
      : parts.some((p) => p.outcome === "claimed")
        ? "claimed"
        : parts.some((p) => p.outcome === "done")
          ? "done"
          : parts.some((p) => p.outcome === "inactive")
            ? "inactive"
            : "ineligible";
  const credit = sumCredit(parts.filter((p) => p.outcome === "claimed" || p.outcome === "done"));
  const messages = [];
  for (const p of parts) {
    if (!p.message) continue;
    // 额外活动的「没领到」也要说清楚：ineligible 是名额领完/活动下线，用户得知道原因，
    // 否则面板上看着像插件把这条活动忘了。
    if (p !== daily && !["claimed", "failed", "captcha", "inactive", "ineligible"].includes(p.outcome)) continue;
    if (!messages.includes(p.message)) messages.push(p.message);
  }
  return {
    outcome,
    ...(credit !== undefined ? { credit } : {}),
    message: messages.join("；"),
  };
}

/**
 * 走一遍签到：查活动 → 按状态决定 claim / confirm → 返回 magpie 契约。
 *
 * 2026-11 起「活动福利」里除了常规每日签到，还挂着 Skill 创新大赛的每日签到礼
 * （独立 campaignId、同样每天 1000 积分）。这类活动上游同样按天把 status 置
 * ELIGIBLE，claim/confirm 接口一模一样，所以一起领 —— 见 pickClaimableCampaigns。
 *
 * 顺手把其它卡在 CLAIMED 的活动补上 confirm（例如「新用户注册送 4000 积分」：
 * 上游是 AUTO_GRANT，发放后停在 CLAIMED，等客户端确认）。积分在 claim 时就已到账，
 * confirm 只是把状态推进到 CONFIRMED，所以这一步不会多发也不会少发；
 * 失败只忽略，不影响签到本身的结论。
 */
async function checkinFlow(ak, sk, fetcher = fetch) {
  const startedAt = Date.now();
  // 🔴 整条链共用一条 deadline，而不是每个请求各自拿一份 6 秒。
  //    snapEnvelope 的 401 重发也会按**剩余**时间算，所以最坏耗时不会超过它。
  const deadline = startedAt + CHECKIN_BUDGET_MS;
  const left = () => deadline - Date.now();
  const opts = { deadline, fetcher };
  const items = await fetchCampaigns(ak, sk, opts);
  const daily = pickDailyCampaign(items);
  // 这一轮我们会主动 claim 的活动。confirmStrays 要跳过它们（自己会补确认），
  // 免得对同一条活动发两次 confirm。
  const targets = pickClaimableCampaigns(items, daily);
  const targetIds = new Set(targets.map((i) => usableCampaignId(i?.campaignId)).filter((v) => v !== undefined));
  const confirmed = [];
  // 补确认是「顺手做的好事」，不能拖垮签到本身：只留够**一次** confirm 的余量，
  // 装不下就这轮不补，下一轮签到会再试（状态仍是 CLAIMED）。
  const canSpendOneMore = () => left() >= SNAP_MIN_TIMEOUT_MS;

  // 把结果按 magpie 契约裁齐（只留 outcome / credit / message）：
  // 宿主不认的字段不进契约，给用户看的信息一律并进 message。
  // 🔴 补确认只说「几个活动」，**不说积分数量**：那些活动本来就是 CLAIMED
  //    （= 积分在 claim 时已到账，只是缺一步确认），写出金额会被读成「多赚了 N」。
  const finish = (r) => {
    const suffix = confirmed.length ? `（另补确认 ${confirmed.length} 个待确认活动）` : "";
    return {
      outcome: r.outcome,
      ...(r.credit !== undefined ? { credit: r.credit } : {}),
      message: `${r.message ?? ""}${suffix}`,
    };
  };

  const confirmStrays = async () => {
    const strays = items.filter(
      (i) =>
        i &&
        !targetIds.has(usableCampaignId(i?.campaignId)) &&
        String(i.status ?? "").toUpperCase() === "CLAIMED" &&
        usableCampaignId(i?.campaignId) !== undefined,
    );
    for (const c of strays) {
      if (!canSpendOneMore()) break; // 预算用完就不补了，下一轮再试
      try {
        await opsConfirm(ak, sk, c.campaignId, opts);
        confirmed.push(c.campaignId);
      } catch {
        // 拿不到就不拿：这本来是客户端的收尾动作，失败了下次签到再补
      }
    }
  };

  const runDaily = async () => {
    const plan = checkinPlan(daily);

    if (plan.action === "claim") {
      let claimed;
      try {
        claimed = await opsClaim(ak, sk, daily.campaignId, Date.now(), opts);
      } catch (e) {
        // 领取被拒 ≠ 今天没签到。两种常见情形都该判成「已签」而不是 failed：
        //   · 同一账号刚在 IDE / 另一台机器上签过（我们把状态读早了，或者上一次
        //     claim 其实已经写进去、只是响应没回来）—— 状态现在是 CLAIMED 或
        //     CONFIRMED，再领当然被拒；
        //   · 上游对「今天已领」回的是业务码（40001 一类），本来就不是错误。
        // 已经能判死的错误码（40001/4006/40401）直接交出结论，不再多打一次接口；
        // 只剩 failed 时才重读一次活动清单（一次 GET，预算不够就不查），按真实
        // 状态收尾：已签就补确认 + done，仍是 ELIGIBLE 才把原来的错误交出去。
        const known = checkinErrorOutcome(e, plan, "claim");
        if (known.outcome !== "failed") return known;
        if (left() >= SNAP_MIN_TIMEOUT_MS) {
          const again = await fetchCampaigns(ak, sk, opts).then(pickDailyCampaign).catch(() => null);
          const after = again ? checkinPlan(again) : null;
          if (after?.action === "confirm") {
            // 我们这次 claim 其实成功了，只是没看到回执：把确认补掉，别让它卡在 CLAIMED。
            try {
              await opsConfirm(ak, sk, again.campaignId, opts);
            } catch {
              // 下一轮签到会按 CLAIMED 再补
            }
            await confirmStrays();
            return finish({ outcome: "done", credit: after.credit ?? plan.credit, message: "今日已签到（领取时上游已记账）" });
          }
          if (after?.action === "none" && after.outcome === "done") {
            await confirmStrays();
            return finish({ outcome: "done", credit: after.credit ?? plan.credit, message: "今日已签到" });
          }
        }
        return known;
      }
      // 领到之后**一律**补一次 confirm。上游确实会要求补（那时 data.id 非空），
      // 但 `id` 只是「服务端要求」的提示，不能当唯一依据：字段缺失时漏掉这一步，
      // 活动就卡在 CLAIMED（积分已到账但状态不是终态）。没有待确认记录时
      // confirm 回 40001「该活动没有可确认的权益记录」，属于正常，忽略即可。
      try {
        await opsConfirm(ak, sk, daily.campaignId, opts);
      } catch {
        // 积分在 claim 时已到账；确认失败下一轮签到会按 CLAIMED 再补
      }
      await confirmStrays();
      return finish({
        outcome: "claimed",
        credit: num(claimed?.benefitAmount) ?? num(claimed?.credit) ?? num(claimed?.credits) ?? plan.credit,
        message: "已领取今日签到积分",
      });
    }

    if (plan.action === "confirm") {
      try {
        await opsConfirm(ak, sk, daily.campaignId, opts);
      } catch (e) {
        return checkinErrorOutcome(e, plan, "confirm");
      }
      await confirmStrays();
      return finish({ outcome: "done", credit: plan.credit, message: "今日已签到（补确认）" });
    }

    // action === "none"：已签或不在活动期，仍然把别处卡住的确认补掉
    await confirmStrays();
    return finish({ outcome: plan.outcome, credit: plan.credit, message: plan.message });
  };
  const dailyPart = await runDaily();

  // 其余活动（Skill 创新大赛每日签到礼这类）：同一条 claim/confirm 流程，一条一条来。
  // 没有额外活动时直接交出每日签到的结论 —— 常规路径的返回值与旧版逐字一致。
  const extras = targets.filter((c) => c !== daily);
  if (!extras.length) return dailyPart;

  const extraParts = [];
  for (const c of extras) {
    const cp = checkinPlan(c);
    const title = String(c.title ?? "").trim() || `活动 ${usableCampaignId(c.campaignId)}`;
    if (cp.action !== "claim") {
      extraParts.push({ ...cp, title });
      continue;
    }
    if (!canSpendOneMore()) {
      // 时间不够就先不领；报 failed 让宿主下一轮（30 分钟后）接着领
      extraParts.push({ outcome: "failed", credit: cp.credit, title, message: `「${title}」时间预算不足，稍后重试` });
      continue;
    }
    try {
      const claimed = await opsClaim(ak, sk, c.campaignId, Date.now(), opts);
      const credit = num(claimed?.benefitAmount) ?? num(claimed?.credit) ?? num(claimed?.credits) ?? cp.credit;
      // 与每日签到同一条规矩：领到之后一律补一次 confirm（字段提示不可信）。
      // 🔴 confirm 失败**不能吞**：积分在 claim 时已到账，但活动会停在 CLAIMED（非终态），
      //    整轮若报 claimed，宿主就不会为它重试，活动要等到明天才可能被补确认。
      //    报 failed 让宿主下一轮再来：那时这条活动是 CLAIMED、不再是 ELIGIBLE，
      //    不会进 extras，而是落进 confirmStrays 被补确认 —— 正好收尾，不会重复发积分。
      let confirmErr = null;
      try {
        await opsConfirm(ak, sk, c.campaignId, opts);
      } catch (e) {
        confirmErr = e;
      }
      if (confirmErr) {
        const cOut = checkinErrorOutcome(confirmErr, { credit }, "confirm");
        if (cOut.outcome !== "done") {
          extraParts.push({
            outcome: "failed",
            title,
            message: `已领取「${title}」${credit === undefined ? "" : `${credit} 积分，`}确认未完成，稍后重试`,
          });
          continue;
        }
      }
      extraParts.push({
        outcome: "claimed",
        credit,
        title,
        message: credit === undefined ? `已领取「${title}」` : `已领取「${title}」${credit} 积分`,
      });
    } catch (e) {
      // 40001「未到刷新时间」按已领处理（同每日签到 —— 同一套码的两种含义见
      // checkinErrorOutcome 的注释）。但我们的判据是 claim 前的快照：别处（IDE /
      // 另一台机器）刚领过时，它现在是 CLAIMED，而它还在 targetIds 里，confirmStrays
      // 会跳过它 —— 所以这里自己补一次 confirm，把 CLAIMED 收尾掉（没有待确认记录时
      // 同样回 40001，无副作用）。
      const mapped = checkinErrorOutcome(e, cp, "claim");
      if (mapped.outcome === "done" && canSpendOneMore()) {
        try {
          await opsConfirm(ak, sk, c.campaignId, opts);
        } catch {
          // 下一轮签到按 CLAIMED 再补
        }
      }
      extraParts.push({ ...mapped, title, message: `「${title}」${mapped.message}` });
    }
  }
  return mergeCheckin(dailyPart, extraParts);
}

/**
 * 内置模型清单：`{count, builtinModels: [{model_id, model_name, model_category, enable,
 * display_enabled, provider, channel_source, supports_images, credit, …}]}`。
 *
 * 🔴 这是**唯一还活着的**模型清单来源（2026-10-21 实测 200）。
 *    opengw 的 `/api/v1/gateway/config` 自 2026-10-20 起固定回
 *    `4000 invalid channel, group not found`，再也拿不到任何模型 —— 用它等于让
 *    「重新获取模型」永远只是个摆设（每次刷新都静默退回静态清单）。
 *    snap 这条与 IDE 模型下拉用的是同一份数据，华为上新/下架会立刻反映出来。
 *
 * 🔴 失败**不吞**：吞成空数组会让调用方分不清「真的没有模型」和「这次没拉到」，
 * 进而把缓存清空、拿静态兜底清单去判定通道。网络/业务错误一律往上抛。
 */
async function fetchBuiltinModels(ak, sk, opts = {}) {
  const r = await snapEnvelope(BUILTIN_MODELS_PATH, { ak, sk, ...opts });
  // 「这次没拿到」与「确实没有模型」必须分开（同 fetchCampaigns 的 BAD_ITEMS）
  if (!Array.isArray(r?.builtinModels)) {
    throw Object.assign(new Error("CodeArts 内置模型清单格式异常（缺 builtinModels）"), { errorCode: "BAD_BUILTIN" });
  }
  // 上游数组里偶尔有 null / 非对象元素，不能让它打断整份清单
  return r.builtinModels.filter((m) => m && typeof m === "object");
}

// ---------------------------------------------------------------------------
// 工具
// ---------------------------------------------------------------------------

/**
 * 把一段文本里可能出现的 AK/SK 换成 `***`。
 *
 * 上游的错误体会**回显请求里的 Access Key**（例如
 * `the access key LTAI5t… is malformed`），而这条消息会进登录失败提示、
 * 提供商页的 listError、以及 magpie 的日志。凭据不该出现在这些地方。
 */
function redact(text, ak, sk) {
  let out = String(text ?? "");
  for (const secret of [sk, ak]) {
    const v = String(secret ?? "").trim();
    if (v.length >= 8) out = out.split(v).join("***");
  }
  return out;
}

/**
 * 截断到 n 个字符（配 redact 使用，**顺序不能反**）。
 *
 * 🔴 先 slice 再 redact 会漏：上游常把 AK 打在报错体里，若 AK 正好跨在截断位置，
 *    剩下的半截就匹配不上、原样漏进日志和登录提示。所以先脱敏、后截断。
 */
function shorten(text, n) {
  const s = String(text ?? "");
  return s.length > n ? `${s.slice(0, n)}…` : s;
}

function bare(v) {
  let t = String(v ?? "").trim();
  while (t.toLowerCase().startsWith("bearer ")) t = t.slice(7).trim();
  return t;
}

/**
 * 解析用户粘贴的凭据串为 {ak, sk}。
 * 接受形式：
 *   - "AK:SK" / "AK=SK" / "AK、SK" —— 组合串（推荐，宿主单框）
 *   - 纯 AK —— 仅当已从别处拿到 SK 时才够，否则报错
 * 华为云 AK 形如 20 位大写字母数字，SK 为 40 位。
 */
function parseCredential(raw) {
  const s = bare(raw);
  if (!s) return { ak: "", sk: "" };
  // 分隔符：中英文冒号、等号、逗号、分号、空白、顿号
  const m = s.match(/^([^:：=,，;；\s、]+)\s*[:：=,，;；\s、]\s*(\S+)$/);
  if (m) return { ak: m[1], sk: m[2] };
  return { ak: s, sk: "" };
}

/** 从登录凭据里取 AK/SK（兼容 type:"api" 保存格式与手动 metadata）。 */
function creds(auth) {
  const ak = bare(auth?.key ?? auth?.ak ?? auth?.access_key);
  let sk = bare(auth?.metadata?.sk ?? auth?.metadata?.secretKey ?? auth?.secret ?? auth?.sk);
  // 兜底：key 里存的是 "AK:SK" 组合串
  if (!sk && ak) {
    const p = parseCredential(ak);
    if (p.sk) return { ak: p.ak, sk: p.sk };
  }
  if (!ak || !sk) throw new Error("未登录或凭据不完整（需要 Access Key Id / Secret Access Key）");
  return { ak, sk };
}

function optNumber(v) {
  const n = Number(v);
  return Number.isFinite(n) && n > 0 ? n : undefined;
}

/**
 * `limit.output` 的取值：正数才有效，并且收敛到上游参数上限。
 * 云端给 393216（模型能力）→ 发布 65536（参数允许的最大值）。
 */
function outputLimit(v) {
  const n = optNumber(v);
  return n === undefined ? undefined : Math.min(n, MAX_OUTPUT_TOKENS);
}

/**
 * 消耗系数（IDE 模型下拉里那个「0.7x」）→ magpie 的 `rate`。
 *
 * 数据源是内置清单每条模型的 `credit[]`，取**第一档**的 `ratio_display`
 * （实测：GLM-5.2 0.7x、openpangu-2.0-flash 0.32x、glm-5.3 0.79x、
 * deepseek-v4.1-flash 0.18x）。`ratio` 是另一个量（0.05 这种），别拿它当系数；
 * 谷时段的第二档（`time_slot_id: off_peak`）也不取 —— `rate` 只有一个值，
 * 写最贵的那一档才不会让人低估成本。
 *
 * 拿不到就返回 0（调用方据此不写这个字段，宿主显示默认值）。
 */
function creditRate(m) {
  const tiers = Array.isArray(m?.credit) ? m.credit : [];
  const first = tiers.find((t) => t && typeof t === "object");
  const n = parseFloat(String(first?.ratio_display ?? first?.ratioDisplay ?? ""));
  return Number.isFinite(n) && n > 0 ? n : 0;
}

/** 余额字段取值：只有拿到有限数才算「有值」（0 合法，null / "" / NaN 不算）。 */
function num(v) {
  if (v === null || v === undefined || v === "") return undefined;
  const n = Number(v);
  return Number.isFinite(n) ? n : undefined;
}

/** 本插件在 magpie 里的 provider id（`config.provider.<id>` 的键）。 */
const PROVIDER_ID = "codearts";

/**
 * 去掉模型名上的 provider 前缀：`codearts/glm-5.3` → `glm-5.3`。
 * 不带前缀、或前缀不是本 provider 的，一律原样返回（别替别的 provider 改名）。
 * 不是字符串（数字、对象、缺字段）一律返回空串 —— 那种请求上游自己会报参数错，
 * 我们不改它的形状。
 */
function bareModelId(v) {
  if (typeof v !== "string") return "";
  const p = `${PROVIDER_ID}/`;
  return v.startsWith(p) ? v.slice(p.length) : v;
}

/**
 * 把 CodeArts 返回的日期（秒/毫秒时间戳、ISO、或无时区的东八区日期字符串
 * 如 `"2026-11-01"` / `"2026-11-01 00:00:00"`）解析成 UTC 毫秒时间戳；无法解析返回 undefined。
 */
function vendorDate(v) {
  if (typeof v === "number" && Number.isFinite(v) && v > 0) return v < 1e11 ? v * 1000 : v;
  if (typeof v !== "string" || !v.trim()) return undefined;
  const s = v.trim();
  if (/^\d+$/.test(s)) return vendorDate(Number(s));
  const local = /^(\d{4}-\d{2}-\d{2})(?:[ T](\d{2}:\d{2}(?::\d{2})?))?$/.exec(s);
  const at = local ? Date.parse(`${local[1]}T${local[2] ?? "00:00:00"}+08:00`) : Date.parse(s);
  return Number.isNaN(at) ? undefined : at;
}

/**
 * 清理 `stop` 参数：国内站拒绝任何非空 `stop`（报 `InferHub.001001005.400`），
 * 一律剥离；没有 `stop` 键时不动。返回是否发生了修改。
 */
function normalizeStop(body) {
  if (!body || !("stop" in body)) return false;
  delete body.stop;
  return true;
}

// ---------------------------------------------------------------------------
// 超长 MCP 工具名截断与无损还原（上游硬限 64 字符，超限报 InferHub.001001017.413）
// ---------------------------------------------------------------------------

const TOOL_NAME_LIMIT = 64;
const TOOL_NAME_KEEP = 55;

function cutToolName(name, salt) {
  let head = name.slice(0, TOOL_NAME_KEEP);
  // 避免把 UTF-16 代理对切开
  if (/[\uD800-\uDBFF]$/.test(head)) head = head.slice(0, -1);
  const hex = createHash("sha256").update(salt ? `${name}\u0000${salt}` : name).digest("hex");
  return `${head}_${hex.slice(0, 8)}`;
}

/** 收集请求体里所有会出现工具名的位置。 */
function toolNameSlots(body) {
  const slots = [];
  const slot = (obj, key) => {
    if (obj && typeof obj === "object" && typeof obj[key] === "string") slots.push({ obj, key });
  };
  for (const t of Array.isArray(body.tools) ? body.tools : []) slot(t?.function, "name");
  for (const f of Array.isArray(body.functions) ? body.functions : []) slot(f, "name");
  const choice = body.tool_choice;
  if (choice && typeof choice === "object") slot(choice.function, "name");
  if (body.function_call && typeof body.function_call === "object") slot(body.function_call, "name");
  for (const m of Array.isArray(body.messages) ? body.messages : []) {
    if (!m || typeof m !== "object") continue;
    for (const c of Array.isArray(m.tool_calls) ? m.tool_calls : []) slot(c?.function, "name");
    slot(m.function_call, "name");
    if (m.role === "tool" || m.role === "function") slot(m, "name");
  }
  return slots;
}

/**
 * 原地截断 body 里所有超过 64 字符的工具名；返回 `短名 → 原名` 的 Map，
 * 没有超长工具名时返回 null。
 */
function shortenToolNames(body) {
  const slots = toolNameSlots(body);
  if (!slots.some((s) => s.obj[s.key].length > TOOL_NAME_LIMIT)) return null;
  const taken = new Set(slots.map((s) => s.obj[s.key]).filter((n) => n.length <= TOOL_NAME_LIMIT));
  const short = new Map();
  const names = new Map();
  const long = [...new Set(slots.map((s) => s.obj[s.key]).filter((n) => n.length > TOOL_NAME_LIMIT))].sort();
  for (const name of long) {
    let cut = cutToolName(name, 0);
    for (let salt = 1; taken.has(cut) || names.has(cut); salt += 1) cut = cutToolName(name, salt);
    short.set(name, cut);
    names.set(cut, name);
  }
  for (const s of slots) {
    const cut = short.get(s.obj[s.key]);
    if (cut) s.obj[s.key] = cut;
  }
  return names;
}

/** 非流式 completion 里把截断后的工具名还原回 Agent 原名。 */
function restoreToolNames(completion, names) {
  if (!names) return completion;
  for (const choice of Array.isArray(completion?.choices) ? completion.choices : []) {
    const msg = choice?.message;
    if (!msg || typeof msg !== "object") continue;
    for (const c of Array.isArray(msg.tool_calls) ? msg.tool_calls : []) {
      const name = c?.function?.name;
      if (typeof name === "string" && names.has(name)) c.function.name = names.get(name);
    }
    if (msg.function_call && names.has(msg.function_call.name)) {
      msg.function_call.name = names.get(msg.function_call.name);
    }
  }
  return completion;
}

/**
 * 流式 SSE 中把截断的工具名还原回 Agent 原名（支持工具名被拆成多个 delta 分片）。
 * 没有改动的事件逐字节原样放行。
 */
function restoreToolNamesInStream(stream, names) {
  if (!names) return stream;
  const cuts = [...names.keys()];
  const calls = new Map();
  const enc = new TextEncoder();
  const dec = new TextDecoder();
  let pending = "";
  const named = (key, piece) => {
    const c = calls.get(key) ?? { got: "", sent: 0 };
    calls.set(key, c);
    if (names.has(piece)) {
      const own = names.get(piece);
      c.got = own;
      c.sent = own.length;
      return own;
    }
    c.got += piece;
    let out;
    if (names.has(c.got)) {
      const own = names.get(c.got);
      out = own.slice(c.sent);
      c.sent = own.length;
      c.got = own;
    } else if (c.got.length < TOOL_NAME_LIMIT && cuts.some((cut) => cut.startsWith(c.got))) {
      const upTo = Math.min(c.got.length, TOOL_NAME_KEEP);
      out = upTo > c.sent ? c.got.slice(c.sent, upTo) : "";
      c.sent = Math.max(c.sent, upTo);
    } else {
      out = c.got.slice(c.sent);
      c.sent = c.got.length;
    }
    return out;
  };
  const held = () => {
    const choices = [];
    for (const [key, c] of calls) {
      if (c.sent >= c.got.length) continue;
      const [ci, ti] = key.split(":").map(Number);
      choices.push({ index: ci, delta: { tool_calls: [{ index: ti, function: { name: c.got.slice(c.sent) } }] } });
      c.sent = c.got.length;
    }
    return choices.length ? `data: ${JSON.stringify({ choices })}\n\n` : "";
  };
  const rewriteLine = (l) => {
    const t = l.replace(/\r$/, "");
    if (!t.startsWith("data:")) return l;
    const payload = t.slice(5).trim();
    if (payload === "[DONE]") return held() + l;
    if (!payload.includes("tool_calls") && !payload.includes("function_call")) return l;
    let ev;
    try { ev = JSON.parse(payload); } catch { return l; }
    if (!ev || !Array.isArray(ev.choices)) return l;
    let changed = false;
    for (const [ci, choice] of ev.choices.entries()) {
      const delta = choice?.delta;
      if (!delta || typeof delta !== "object") continue;
      const index = Number.isInteger(choice.index) ? choice.index : ci;
      for (const [k, call] of (Array.isArray(delta.tool_calls) ? delta.tool_calls : []).entries()) {
        const fn = call?.function;
        if (!fn || typeof fn.name !== "string") continue;
        const out = named(`${index}:${Number.isInteger(call.index) ? call.index : k}`, fn.name);
        if (out !== fn.name) {
          fn.name = out;
          changed = true;
        }
      }
      if (delta.function_call && typeof delta.function_call.name === "string") {
        const out = named(`${index}:fc`, delta.function_call.name);
        if (out !== delta.function_call.name) {
          delta.function_call.name = out;
          changed = true;
        }
      }
    }
    return changed ? `data: ${JSON.stringify(ev)}${l.endsWith("\r") ? "\r" : ""}` : l;
  };
  const reader = stream.getReader();
  return new ReadableStream({
    async pull(controller) {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) {
          let rest = pending + dec.decode();
          pending = "";
          if (rest) rest = rewriteLine(rest);
          rest += held();
          if (rest) controller.enqueue(enc.encode(rest));
          controller.close();
          return;
        }
        pending += dec.decode(value, { stream: true });
        const cut = pending.lastIndexOf("\n");
        if (cut < 0) continue;
        const whole = pending.slice(0, cut);
        pending = pending.slice(cut + 1);
        controller.enqueue(enc.encode(whole.split("\n").map(rewriteLine).join("\n") + "\n"));
        return;
      }
    },
    cancel(reason) {
      return reader.cancel(reason);
    },
  });
}

/**
 * 完整整理对话请求体（返回 `{ body, fold, injected, names, toolStream }`；非对话体返回 null）：
 * - 去掉 `codearts/` 前缀；
 * - 截断超 64 字符的 MCP 工具名；
 * - 适配 `reasoning_effort` 与默认 `thinking: { type: "enabled" }`（`none/off` → `disabled`，不支持档位丢弃）；
 * - 对 GLM + tools 注入 `tool_stream: true` 防 60s 空闲断流；
 * - 收敛输出上限至 65536、剥离国内站拒收的 `stop`；
 * - 强制 `stream: true` 上行（调用方未要流式时记 `fold: true`，响应阶段折叠为 JSON）。
 */
function prepareChatBody(parsed, { thinking = true } = {}) {
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return null;
  if (typeof parsed.model !== "string" || !Array.isArray(parsed.messages)) return null;
  const body = JSON.parse(JSON.stringify(parsed));
  const bare = bareModelId(body.model);
  if (bare) body.model = bare;
  const names = shortenToolNames(body);

  const spoken = typeof body.reasoning_effort === "string" ? body.reasoning_effort.trim().toLowerCase() : "";
  const levels = reasoningLevelsOf(body.model);
  if (spoken !== "") {
    if (NO_THINKING.has(spoken)) {
      delete body.reasoning_effort;
      if (body.thinking === undefined) body.thinking = DISABLE_THINKING;
    } else if (levels.length === 0 || levels.includes(spoken)) {
      body.reasoning_effort = spoken;
    } else {
      delete body.reasoning_effort;
    }
  }
  const injected = thinking && spoken === "" && body.thinking === undefined;
  if (injected) body.thinking = ENABLE_THINKING;

  const toolStream =
    GLM_MODEL.test(String(body.model ?? "")) &&
    Array.isArray(body.tools) &&
    body.tools.length > 0 &&
    body.tool_stream === undefined;
  if (toolStream) body.tool_stream = true;

  for (const k of ["max_tokens", "max_completion_tokens", "max_output_tokens"]) {
    const n = Number(body[k]);
    if (Number.isFinite(n) && n > MAX_OUTPUT_TOKENS) body[k] = MAX_OUTPUT_TOKENS;
  }
  normalizeStop(body);

  const fold = body.stream !== true;
  body.stream = true;
  return { body, fold, injected, names, toolStream };
}

/**
 * 轻量请求体改写（保持导出兼容）：剥离 `codearts/` 前缀、收敛输出上限、剥离 `stop`、
 * 缺省 `stream` 补 `false`。生产对话转发请走 `prepareChatBody`（强制流式 + 折叠）。
 */
function normalizeChatBody(bodyStr) {
  if (!bodyStr) return null;
  let obj;
  try { obj = JSON.parse(bodyStr); } catch { return null; }
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) return null;
  let changed = false;
  const bare = bareModelId(obj.model);
  if (bare && bare !== obj.model) {
    obj.model = bare;
    changed = true;
  }
  for (const k of ["max_tokens", "max_completion_tokens", "max_output_tokens"]) {
    const n = Number(obj[k]);
    if (Number.isFinite(n) && n > MAX_OUTPUT_TOKENS) {
      obj[k] = MAX_OUTPUT_TOKENS;
      changed = true;
    }
  }
  if (normalizeStop(obj)) changed = true;
  if (!("stream" in obj)) {
    obj.stream = false;
    changed = true;
  }
  return changed ? JSON.stringify(obj) : null;
}

/** @deprecated 保留旧名，等价于 `normalizeChatBody`（测试与外部脚本用）。 */
const clampChatBody = normalizeChatBody;

/**
 * 从上游响应体里认出错误。
 *
 * 上游并不总是用 HTTP 状态码表达失败：`unsupported model` 这类是
 * **HTTP 200 + `{"error_code":"4005","error_msg":"unsupported model"}`**
 * （实测，非流式下就是原样 JSON）。magpie 的嗅探器只认 OpenAI 的
 * `{"error": …}` 形态，于是把它当成「一个没有 choices 的正常结束」——
 * 客户端收到 `HTTP 200 + content:null + 0 tokens`，错误彻底消失。
 *
 * 返回 `{code, message}`；不是错误时返回 null。
 */
function upstreamError(text) {
  let obj;
  try { obj = JSON.parse(text); } catch { return null; }
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) return null;
  const code = obj.error_code;
  const codeBad = code !== undefined && code !== null && !["0000", 0].includes(code);
  // 没有 choices 又没有正文，也视为错误（上游偶尔只给 error_msg）
  const noAnswer = !Array.isArray(obj.choices) && !obj.id && (obj.error_msg || obj.error);
  if (!codeBad && !noAnswer) return null;
  const message = String(obj.error_msg ?? obj.error?.message ?? obj.error ?? "upstream error");
  return { code: String(code ?? obj.error?.code ?? ""), message };
}

/**
 * 上游错误码 → 交给宿主的 HTTP 状态。
 *
 * 宿主的 failover 是按**状态码**做的：429 才代表「这个账号/这条模型现在挤不进去，
 * 换一个再试」。以前这里一律 400，于是额度耗尽、限流、并发满仓全被当成
 * 「请求本身有问题」—— magpie 直接把整组判失败，另一个账号明明还空着也不会被用上。
 *
 *   · 429：额度/限流（`InferHub.4291.200`、`8111x`、裸 `429`）与并发满仓
 *     （`TM.00001041`，上游按会话记并发，没有稳定会话 id 时一分钟三个请求就满）
 *   · 400：模型不存在、参数非法、通道不对 —— 换账号也没用，重试只是白撞
 *
 * 只认明确的码，猜不出来的一律留在 400（宁可少一次 failover，也不把真错误说成限流）。
 */
const SESSION_LIMIT_CODE = "TM.00001041";

function errorCodeOf(text) {
  const m = /"(?:error_code|code)"\s*:\s*"((?:[A-Za-z]+\.)*[A-Za-z]*[0-9][0-9A-Za-z.]*)"/.exec(String(text ?? ""));
  return m ? m[1] : "";
}

function errorMessageOf(text) {
  const m = /"(?:error_msg|message)"\s*:\s*"((?:[^"\\]|\\.)*)"/.exec(String(text ?? ""));
  if (!m) return "";
  try {
    return JSON.parse(`"${m[1]}"`);
  } catch {
    return m[1];
  }
}

function isBodyTooLarge(text) {
  return /body too large/i.test(String(text ?? ""));
}

function isOverInferHubLimit(bytes, codeOrText) {
  return bytes > INFERHUB_BODY_LIMIT && /InferHub\.001001005\b/.test(String(codeOrText ?? ""));
}

function bodyTooLargeResponse(bytes, code = "", limit = 12) {
  const mb = (bytes / (1024 * 1024)).toFixed(1);
  return new Response(
    JSON.stringify({
      error: {
        message: `CodeArts 网关只接受 ${limit} MB 以内的请求，这次请求有 ${mb} MB（通常是对话里的图片）。请新开会话、压缩上下文，或去掉较大的图片后再试${code ? ` (${code})` : ""}`,
        type: "invalid_request_error",
        code: code || "request_too_large",
      },
    }),
    { status: 413, statusText: "Payload Too Large", headers: { "content-type": "application/json" } },
  );
}

function isNotMultimodal(codeOrText) {
  return /InferHub\.001001020\.406|not multimodal/i.test(String(codeOrText ?? ""));
}

function isContentRefused(codeOrText) {
  return CONTENT_REFUSED.test(String(codeOrText ?? ""));
}

function contentRefusedError(code, text, prepare = (t) => t) {
  const said = errorMessageOf(text) || "CodeArts refused the request's content";
  return {
    error: {
      message: prepare(`${said} (${code || "InferHub.ModelArts.81011.403"})`),
      type: "content_filter",
      code: "content_filter",
    },
  };
}

function contentRefusedResponse(code, text, prepare = (t) => t) {
  return new Response(JSON.stringify(contentRefusedError(code, text, prepare)), {
    status: 400,
    statusText: "Bad Request",
    headers: { "content-type": "application/json", "X-Magpie-Sign-In": "kept" },
  });
}

/** 识别流式单行是否为 81011 内容审核事件（正文引用该码的不算）。 */
function refusedLineCode(line) {
  if (!String(line ?? "").includes("81011")) return "";
  const t = String(line).trim();
  let ev;
  try {
    ev = JSON.parse(t.startsWith("data:") ? t.slice(5).trim() : t);
  } catch {
    return "";
  }
  if (!ev || typeof ev !== "object" || Array.isArray(ev.choices)) return "";
  const code = errorCodeOf(JSON.stringify(ev));
  return isContentRefused(code) ? code : "";
}

function isGatewayBusy(code, text) {
  return code === GATEWAY_REFUSED || /网络繁忙/.test(String(text ?? ""));
}

function gatewayRefusedResponse(text, prepare = (t) => t) {
  const code = errorCodeOf(text) || GATEWAY_REFUSED;
  const msg = errorMessageOf(text) || "网络繁忙，请稍后重试";
  return new Response(
    JSON.stringify({
      error: { message: prepare(`${msg} (${code})`), type: "upstream_error", code },
    }),
    {
      status: 503,
      statusText: "Service Unavailable",
      headers: { "content-type": "application/json", "X-Magpie-Sign-In": "kept" },
    },
  );
}

function rebuildResponse(res, text, extraHeaders = {}) {
  const headers = cloneHeadersWithout(res.headers);
  for (const [k, v] of Object.entries(extraHeaders)) headers.set(k, v);
  return new Response(text, { status: res.status, statusText: res.statusText, headers });
}

function forbiddenResponse(res, text, prepare = (t) => t) {
  const code = errorCodeOf(text);
  if (SIGN_IN_GONE.test(code)) return rebuildResponse(res, prepare(text), { "X-Magpie-Sign-In": "expired" });
  if (isGatewayBusy(code, text)) return gatewayRefusedResponse(text, prepare);
  return rebuildResponse(res, prepare(text), { "X-Magpie-Sign-In": "kept" });
}

function errorStatus(code) {
  const c = String(code ?? "");
  if (c === SESSION_LIMIT_CODE) return 429;
  if (/4291|8111\d|(^|\.)429(\.|$)/.test(c)) return 429;
  return 400;
}

function errorResponse({ code, message }, prepare = (t) => t) {
  if (isContentRefused(code) || isContentRefused(message)) {
    const raw = JSON.stringify({ error_code: code, error_msg: message });
    return contentRefusedResponse(code, raw, prepare);
  }
  const status = errorStatus(code);
  const shown =
    String(code ?? "") === SESSION_LIMIT_CODE
      ? `并发会话数已满，请稍后重试（${SESSION_LIMIT_CODE}）`
      : message;
  const body = JSON.stringify({
    error: { message: prepare(shown), type: status === 429 ? "rate_limit_exceeded" : "codearts_error", code },
  });
  return new Response(body, {
    status,
    statusText: status === 429 ? "Too Many Requests" : "Bad Request",
    headers: { "content-type": "application/json" },
  });
}

/** 重写响应体时不能沿用的头（body 已不是原始字节）。 */
const REWRITTEN_HEADERS = ["content-length", "content-encoding", "transfer-encoding"];

/** 窥探流式首事件的时限与字节上限（只为认出「首个事件就是错误」这一种情况）。 */
const PEEK_MS = 3000;
const PEEK_BYTES = 64 * 1024;

function cloneHeadersWithout(headers) {
  const out = new Headers(headers);
  for (const k of REWRITTEN_HEADERS) out.delete(k);
  return out;
}

/**
 * 流式响应里，错误同样以 `data:{"error_code": …}` 的形式出现：
 *   · 作为**首个事件**（实测 `unsupported model` 就是这样）；
 *   · 或夹杂在正常分片中间（限流、额度类错误）。
 * 直接透传的话，OpenAI 客户端只会把它当未知分片丢掉，最后得到空回答。
 *
 * 两段处理：
 *   ① 先窥探首个 data 行；是错误就取消上游流，整条改成 400 JSON（最干净）；
 *   ② 不是错误就把已读分片补回，后续按行转发，并把途中出现的错误事件改写为
 *      OpenAI 形态 `{"error":{…}}` —— magpie 的嗅探器认这个，会据此把流标成失败。
 * 转发逐行进行，未改写的行原样重编码（UTF-8 往返无损），不会破坏分片边界。
 */
/**
 * 窥探流的首个 data 事件，只为认出「一上来就是错误」这一种情况。
 *
 * 🔴 `reader.read()` 在**上游一个字节都不发**时会一直挂着 —— 只检查
 *    `Date.now()` 是没用的，必须先和定时器竞速。超时后把那次**尚未完成**的
 *    read 原样交给后续转发（`pending`），不能丢掉，否则那一块的读取就漏了。
 */
async function peekStream(reader, dec) {
  let text = "";
  let pending = null;
  let err = null;
  const deadline = Date.now() + PEEK_MS;
  try {
    while (true) {
      const remaining = deadline - Date.now();
      if (remaining <= 0) break;
      const readP = pending ?? reader.read();
      pending = null;
      let timer;
      const raced = await Promise.race([
        readP.then((v) => ({ v })),
        new Promise((r) => { timer = setTimeout(() => r({ timeout: true }), remaining); }),
      ]);
      clearTimeout(timer);
      if (raced.timeout) {
        pending = readP; // 还没回来，交给转发那一侧接着等
        break;
      }
      const { value, done } = raced.v;
      if (done) break;
      text += dec.decode(value, { stream: true });
      const lines = text.split("\n");
      if (!text.endsWith("\n")) lines.pop(); // 最后一段可能不完整，先不看
      const line = lines.find((l) => {
        const t = l.startsWith("data:") ? l.slice(5).trim() : "";
        return t && t !== "[DONE]";
      });
      if (line) { err = upstreamError(line.slice(5).trim()); break; }
      if (text.length > PEEK_BYTES) break; // 不像错误流，别无限缓冲
    }
  } catch {
    // 读失败就按原样把已有分片交出去
  }
  return { text, pending, err };
}

async function rewriteStreamError(res, prepare = (t) => t) {
  const reader = res.body.getReader();
  const dec = new TextDecoder();
  const { text, pending, err } = await peekStream(reader, dec);
  if (err) {
    try { await reader.cancel(); } catch { /* 已经断了 */ }
    return errorResponse(err, prepare);
  }
  return new Response(streamWithErrorEvents(text, dec, reader, pending), {
    status: res.status,
    statusText: res.statusText,
    headers: cloneHeadersWithout(res.headers),
  });
}

/** 流式中途的错误事件 → OpenAI 的 `{"error": …}`（81011 内容审核转为 content_filter 并结束流），其余行原样。 */
function streamWithErrorEvents(prefix, dec, reader, firstRead = null, { prepare = (t) => t, onEnd } = {}) {
  const enc = new TextEncoder();
  let buf = prefix;
  let pending = firstRead;
  let closed = false;
  let ended = false;
  const finish = () => {
    if (ended) return;
    ended = true;
    onEnd?.();
  };
  const rewrite = (line) => {
    const t = line.startsWith("data:") ? line.slice(5).trim() : "";
    if (!t || t === "[DONE]") return { text: line, refused: false };
    const refusedCode = refusedLineCode(line);
    if (refusedCode) {
      return { text: `data: ${JSON.stringify(contentRefusedError(refusedCode, line, prepare))}\n`, refused: true };
    }
    const err = upstreamError(t);
    if (!err) return { text: line, refused: false };
    if (isContentRefused(err.code) || isContentRefused(err.message)) {
      const raw = JSON.stringify({ error_code: err.code, error_msg: err.message });
      return { text: `data: ${JSON.stringify(contentRefusedError(err.code, raw, prepare))}\n`, refused: true };
    }
    return {
      text: `data:${JSON.stringify({ error: { message: prepare(err.message), type: "codearts_error", code: err.code } })}`,
      refused: false,
    };
  };
  /** 把缓冲区里**已经完整**的行入队；返回 `{ count, refused }`。 */
  const drain = (controller) => {
    const lines = buf.split("\n");
    buf = lines.pop();
    if (!lines.length) return { count: 0, refused: false };
    const out = [];
    for (const l of lines) {
      const r = rewrite(l);
      out.push(r.text);
      if (r.refused) {
        controller.enqueue(enc.encode(out.join("\n") + "\n"));
        return { count: out.length, refused: true };
      }
    }
    controller.enqueue(enc.encode(out.join("\n") + "\n"));
    return { count: out.length, refused: false };
  };
  return new ReadableStream({
    start(controller) {
      const r = drain(controller);
      if (r.refused) {
        closed = true;
        buf = "";
        controller.close();
        finish();
        reader.cancel().catch(() => {});
      }
    },
    async pull(controller) {
      if (closed) return;
      try {
        for (;;) {
          const { value, done } = pending ? await pending : await reader.read();
          pending = null;
          if (done) {
            closed = true;
            if (buf) {
              controller.enqueue(enc.encode(rewrite(buf).text));
              buf = "";
            }
            controller.close();
            finish();
            return;
          }
          buf += dec.decode(value, { stream: true });
          const r = drain(controller);
          if (r.refused) {
            closed = true;
            buf = "";
            controller.close();
            finish();
            reader.cancel().catch(() => {});
            return;
          }
          if (r.count) return;
        }
      } catch (e) {
        closed = true;
        finish();
        controller.error(e);
      }
    },
    cancel(reason) {
      closed = true;
      finish();
      reader.cancel(reason).catch(() => {});
    },
  });
}

/** 从 SSE 文本中解析 JSON 事件（跳过 `[DONE]`）。 */
function parseSseEvents(text) {
  const events = [];
  for (const line of String(text ?? "").split(/\r?\n/)) {
    const s = line.trim();
    if (!s.startsWith("data:")) continue;
    const payload = s.slice(5).trim();
    if (!payload || payload === "[DONE]") continue;
    try {
      const parsed = JSON.parse(payload);
      if (parsed && typeof parsed === "object") events.push(parsed);
    } catch {
      /* 忽略非 JSON 事件 */
    }
  }
  return events;
}

/** 把流式 `choices[].delta` 分片折叠为一个 OpenAI `chat.completion` 对象（兼容同 index 多 tool_call）。 */
function completionFromChunks(events) {
  const first = events[0] ?? {};
  const content = [];
  const reasoning = [];
  const toolCalls = [];
  const open = new Map();
  let finish = null;
  let usage = null;
  let model = first.model;
  for (const ev of events) {
    if (ev.usage) usage = ev.usage;
    if (typeof ev.model === "string" && ev.model) model = ev.model;
    const choice = Array.isArray(ev.choices) ? ev.choices[0] : undefined;
    if (!choice) continue;
    if (choice.finish_reason != null) finish = choice.finish_reason;
    const delta = choice.delta && typeof choice.delta === "object" ? choice.delta : {};
    if (typeof delta.content === "string") content.push(delta.content);
    if (typeof delta.reasoning_content === "string") reasoning.push(delta.reasoning_content);
    for (const call of Array.isArray(delta.tool_calls) ? delta.tool_calls : []) {
      const idx = num(call.index) ?? 0;
      let slot = open.get(idx);
      const id = typeof call.id === "string" ? call.id : "";
      if (!slot || (id && slot.id && id !== slot.id)) {
        slot = { id: "", type: "function", function: { name: "", arguments: "" } };
        if (toolCalls[idx]) toolCalls.push(slot);
        else toolCalls[idx] = slot;
        open.set(idx, slot);
      }
      if (id) slot.id = id;
      if (typeof call.type === "string" && call.type) slot.type = call.type;
      if (typeof call.function?.name === "string") slot.function.name += call.function.name;
      if (typeof call.function?.arguments === "string") slot.function.arguments += call.function.arguments;
    }
  }
  const message = { role: "assistant", content: content.join("") };
  if (reasoning.length > 0) message.reasoning_content = reasoning.join("");
  const calls = toolCalls.filter(Boolean);
  if (calls.length > 0) message.tool_calls = calls;
  return {
    id: bare(first.id) || `chatcmpl-${randomBytes(12).toString("hex")}`,
    object: "chat.completion",
    created: num(first.created) || Math.floor(Date.now() / 1000),
    model,
    choices: [{ index: 0, message, finish_reason: finish ?? (calls.length ? "tool_calls" : "stop") }],
    ...(usage ? { usage } : {}),
  };
}

/** 调用方要求非流式 JSON 时，把上游 SSE 读完折叠为单个 `chat.completion`（同时捕获中途 81011 审核拒答与还原工具名）。 */
async function foldAnswer(res, prefix, dec, reader, firstRead = null, names = null, prepare = (t) => t) {
  let text = prefix;
  let pending = firstRead;
  if (reader) {
    for (;;) {
      const { value, done } = pending ? await pending : await reader.read();
      pending = null;
      if (done) break;
      text += dec.decode(value, { stream: true });
    }
    text += dec.decode();
  }
  for (const line of text.split("\n")) {
    const code = refusedLineCode(line);
    if (code) return contentRefusedResponse(code, line, prepare);
  }
  const headers = cloneHeadersWithout(res.headers);
  headers.set("content-type", "application/json");
  const events = parseSseEvents(text);
  if (events.some((ev) => Array.isArray(ev.choices) && ev.choices.length > 0)) {
    const completed = restoreToolNames(completionFromChunks(events), names);
    return new Response(JSON.stringify(completed), { status: res.status, statusText: res.statusText, headers });
  }
  let whole = null;
  try { whole = JSON.parse(text); } catch { whole = null; }
  if (Array.isArray(whole?.choices)) {
    const body = names ? JSON.stringify(restoreToolNames(whole, names)) : text;
    return new Response(body, { status: res.status, statusText: res.statusText, headers });
  }
  const err = upstreamError(text);
  if (err) return errorResponse(err, prepare);
  return new Response(
    JSON.stringify({ error: { message: prepare("CodeArts 网关返回空响应"), type: "codearts_error", code: "" } }),
    { status: 502, statusText: "Bad Gateway", headers: { "content-type": "application/json" } },
  );
}

// ---------------------------------------------------------------------------
// 账号级并发闸门、重试退避与网关排队（queue-status: queued）
// ---------------------------------------------------------------------------

function abortError(signal) {
  return signal?.reason instanceof Error ? signal.reason : new DOMException("The operation was aborted.", "AbortError");
}

function delay(ms, signal) {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(abortError(signal));
      return;
    }
    const onAbort = () => {
      clearTimeout(timer);
      reject(abortError(signal));
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

function retryDelayMs(attempt, delays = SESSION_RETRY_DELAYS_MS) {
  const base = delays[Math.min(attempt, delays.length - 1)] ?? 0;
  return Math.round(base * (0.8 + Math.random() * 0.4));
}

/** 账号级在途请求并发闸门（默认上限 3，与上游每账号并发会话上限一致）。 */
function createConcurrencyGate(limit = ACCOUNT_MAX_INFLIGHT) {
  let active = 0;
  const waiters = [];
  const grant = () => {
    active += 1;
    let held = true;
    const release = () => {
      if (!held) return;
      held = false;
      clearTimeout(timer);
      active -= 1;
      while (active < limit && waiters.length > 0) waiters.shift().admit();
    };
    const timer = setTimeout(release, PERMIT_MAX_HOLD_MS);
    timer.unref?.();
    return release;
  };
  return {
    get active() { return active; },
    get waiting() { return waiters.length; },
    acquire(signal) {
      if (signal?.aborted) return Promise.reject(abortError(signal));
      if (active < limit) return Promise.resolve(grant());
      return new Promise((resolve, reject) => {
        const onAbort = () => {
          const i = waiters.indexOf(waiter);
          if (i >= 0) waiters.splice(i, 1);
          reject(abortError(signal));
        };
        const waiter = {
          admit() {
            signal?.removeEventListener("abort", onAbort);
            resolve(grant());
          },
        };
        signal?.addEventListener("abort", onAbort, { once: true });
        waiters.push(waiter);
      });
    },
  };
}

function queueInfoOf(headers) {
  if (String(headers?.get("queue-status") ?? "").toLowerCase() !== "queued") return undefined;
  const traceId = headers?.get("trace-id");
  if (!traceId) return undefined;
  const after = Number(headers.get("retry-after") ?? 5);
  return { traceId, retryAfter: Number.isFinite(after) && after >= 0 ? after : 5 };
}

function withinMs(signal, ms) {
  const timeout = AbortSignal.timeout(Math.max(1, Math.min(ms, QUEUE_REQUEST_TIMEOUT_MS)));
  return signal ? AbortSignal.any([signal, timeout]) : timeout;
}

async function traceQueueCall(method, { ak, sk, session, traceId, fetcher = fetch, signal }) {
  const url = TRACE_QUEUE_URL(traceId);
  const headers = sdkSignedHeaders(method, url, "", ak, sk, session);
  headers["user-agent"] = CHAT_USER_AGENT;
  return fetcher(url, { method, headers, signal, redirect: "error" });
}

async function waitInQueue({ ak, sk, session, queued, fetcher = fetch, sleep = delay, signal, deadline }) {
  const leave = () =>
    void traceQueueCall("DELETE", {
      ak,
      sk,
      session,
      traceId: queued.traceId,
      fetcher,
      signal: AbortSignal.timeout(QUEUE_REQUEST_TIMEOUT_MS),
    }).catch(() => {});
  let retryAfter = queued.retryAfter;
  let failures = 0;
  try {
    for (;;) {
      if (Date.now() + retryAfter * 1000 > deadline) {
        leave();
        return "gone";
      }
      await sleep(retryAfter * 1000, signal);
      let body = null;
      try {
        const res = await traceQueueCall("GET", {
          ak,
          sk,
          session,
          traceId: queued.traceId,
          fetcher,
          signal: withinMs(signal, deadline - Date.now()),
        });
        const text = await res.text();
        try { body = text ? JSON.parse(text) : null; } catch { body = null; }
        if (!res.ok && !body?.status) throw new Error(`HTTP ${res.status}`);
      } catch (e) {
        if (signal?.aborted) throw e;
        if (++failures >= 3) {
          leave();
          return "gone";
        }
        continue;
      }
      const status = String(body?.status ?? "queued");
      if (status === "promoted") return "promoted";
      if (status === "not_found" || status === "error") return "gone";
      retryAfter = num(body?.retry_after) || retryAfter;
    }
  } catch (e) {
    leave();
    throw e;
  }
}

/**
 * 把「HTTP 200 里藏着的错误」翻成真正的错误响应，其余原样返回。
 * 只对对话端点调用（其它路径由宿主自己处理）。
 */
async function normalizeChatResponse(res, prepare = (t) => t) {
  if (!res || res.status !== 200 || !res.body) return res;
  const ct = String(res.headers.get("content-type") ?? "").toLowerCase();
  if (ct.includes("text/event-stream")) return rewriteStreamError(res, prepare);
  if (!ct.includes("application/json")) return res;
  let text;
  try { text = await res.text(); } catch { return res; }
  const err = upstreamError(text);
  if (err) return errorResponse(err, prepare);
  return new Response(text, {
    status: res.status,
    statusText: res.statusText,
    headers: cloneHeadersWithout(res.headers),
  });
}

/** 保留一位小数（百分比的展示精度）。 */
function round1(n) {
  return Math.round(Number(n) * 10) / 10;
}

/**
 * 对话应答的统一收尾：先窥探首帧判断「福利通道是不是没了」，再把响应规范化。
 *
 * 两种下线形态都要认（实测 2026-10-20）：
 *   · 非流式：HTTP 200 + `{"error_code":"4004","error_msg":"benefit not found"}`
 *   · 流式  ：HTTP 200 + SSE 首帧 `data:{"error_code":"InferHub.4004.200",…}`
 *
 * 🔴 **窥探与改写必须一次做完，绝不能分两层**。踩过的两个坑：
 *
 *    ① 用 `res.clone()` 窥探 —— clone 会把上游流 tee 成两支，取消窥探那一支
 *       会把另一支一起卡住（对真上游实测：卡在 `reader.cancel()` 上永不返回）。
 *    ② 先在这里 peek 一层、再让 `normalizeChatResponse` 包第二层 —— 同一次
 *       未完成的 `read()` 被两层流各挂一份，~15% 的流式请求永远不结束。
 *
 *    所以这里只拿一次 reader：读出首帧用于判定，然后把「已读到的字节 + 这个
 *    reader + 那次可能还没回来的 read」一起交给 `streamWithErrorEvents` 继续
 *    转发。命中时返回 `{gone:true}`，调用方丢掉这个响应、换个签名重发。
 *
 * 返回 `{gone:true, err}` 或 `{gone:false, res}`（res 已是规范化后的成品，
 * 调用方**直接**交出去，不要再包 normalizeChatResponse）。
 */
async function sniffBenefitGone(res, prepare = (t) => t) {
  if (!res || res.status !== 200 || !res.body) return { gone: false, res };
  const ct = String(res.headers.get("content-type") ?? "").toLowerCase();
  // 只有对话的两种应答形态值得看；别的一律不碰
  if (!ct.includes("application/json") && !ct.includes("text/event-stream")) return { gone: false, res };

  if (!ct.includes("text/event-stream")) {
    let text;
    try { text = await res.text(); } catch { return { gone: false, res } };
    if (benefitGone(text)) {
      try { await res.body?.cancel?.(); } catch { /* 已读完 */ }
      return { gone: true, err: upstreamError(text) ?? { message: "benefit not found" } };
    }
    // 与 normalizeChatResponse 的非流式分支同一套处理：藏起来的错误翻成 400
    const err = upstreamError(text);
    if (err) return { gone: false, res: errorResponse(err, prepare) };
    return {
      gone: false,
      res: new Response(text, {
        status: res.status,
        statusText: res.statusText,
        headers: cloneHeadersWithout(res.headers),
      }),
    };
  }

  const reader = res.body.getReader();
  const dec = new TextDecoder();
  const { text, pending, err } = await peekStream(reader, dec);
  if (benefitGone(text) || (err && benefitGone(err.message))) {
    try { await reader.cancel(); } catch { /* 已经断了 */ }
    return { gone: true, err: err ?? upstreamError(text) ?? { message: "benefit not found" } };
  }
  // 不是福利下线：把窥探结果原样接回去，剩下的照旧按行转发/改写
  return {
    gone: false,
    res: new Response(streamWithErrorEvents(text, dec, reader, pending), {
      status: res.status,
      statusText: res.statusText,
      headers: cloneHeadersWithout(res.headers),
    }),
  };
}

/**
 * 上游「今天」的 0 点（毫秒）。
 *
 * 🔴 上游的每日免费 Token 按**中国时区 24:00 清零**，所以天界必须按 UTC+8 算，
 *    不能按机器本地时区 —— 否则机器不在东八区时，签到判定与「今日已签」会差一天。
 *    中国无夏令时，固定偏移即可。
 */
const CN_OFFSET_MS = 8 * 60 * 60 * 1000;

function startOfTodayMs(now = Date.now()) {
  return Math.floor((now + CN_OFFSET_MS) / 86400000) * 86400000 - CN_OFFSET_MS;
}

/**
 * 每日签到的四态 → 该做什么。**纯函数**，写请求由调用方按 action 发起。
 *
 * 上游 `status` 是一个状态机，四个值各有各的动作（照抄客户端语义）：
 *   ELIGIBLE  → 还没领：claim（+ 服务端要 confirm 就补 confirm）
 *   CLAIMED   → **已领但未确认，不是终态**：只补 confirm，绝不能当「今天已签」跳过
 *   CONFIRMED / CONSUMED → 真已签：不碰写接口
 *   null / 其它 → 活动不在期（未开始、已过期、账号不在范围）
 * 漏掉中间那行，签到会永远卡在 CLAIMED —— 积分其实已到账，但活动一直显示没签完。
 */
function checkinPlan(daily) {
  if (!daily) return { action: "none", outcome: "ineligible", message: "上游没有每日签到活动" };
  const credit = num(daily.benefitAmount) ?? num(daily.amount);
  const status = String(daily.status ?? "").toUpperCase();
  if (status === "ELIGIBLE") {
    // claimable=false 而 status=ELIGIBLE：服务端自相矛盾（正常是已签才 false）。
    // 不猜、不硬领，交给宿主下一轮重试。
    if (daily.claimable === false) {
      return { action: "none", outcome: "failed", message: "签到可领但服务端标记不可领，稍后重试" };
    }
    return { action: "claim", credit };
  }
  if (status === "CLAIMED") return { action: "confirm", credit };
  if (status === "CONFIRMED" || status === "CONSUMED") {
    return { action: "none", outcome: "done", credit, message: "今日已签到" };
  }
  return { action: "none", outcome: "ineligible", message: "当前不在签到活动期内" };
}

/**
 * 写请求失败 → magpie checkin 契约。outcome 必须是
 * claimed | done | ineligible | inactive | captcha | failed 之一，非枚举值会被
 * 宿主归一成 failed 并附一句「the plugin answered no outcome」。
 *
 * 🔴 业务码一律走 HTTP 200，所以判定必须看 `errorCode`（snapEnvelope 已从
 *    信封的 `code` 或 APIG 的 `error_code` 里取出来），不能只看 HTTP 状态。
 *
 * 🔴 `40001` 是**同一个码两种含义**，必须按 `kind` 分开：
 *    claim  回 40001 = 「尚未到达权益刷新时间」= 今天这轮已经领过了 → done
 *    confirm 回 40001 = 「该活动没有可确认的权益记录」= 压根没有待确认的东西 → done
 *    混在一起写会把「确认失败」说成「已签到」，状态卡在 CLAIMED 而宿主不再重试。
 */
function checkinErrorOutcome(err, plan = {}, kind = "claim") {
  const code = String(err?.errorCode ?? "");
  const msg = String(err?.message ?? "");
  if (code === "40001") {
    return kind === "confirm"
      ? { outcome: "done", credit: plan.credit, message: "签到已确认（服务端无待确认记录）" }
      : { outcome: "done", credit: plan.credit, message: "今日已签到（未到下一轮刷新时间）" };
  }
  // 4006 名额领完 / 40401 运营事件不存在 → 都不必重试
  if (code === "4006" || /名额|抢完|领完/.test(msg)) {
    return { outcome: "ineligible", message: "签到名额已被领完" };
  }
  if (code === "40401" || /运营事件不存在/.test(msg)) {
    return { outcome: "ineligible", message: "签到活动已下线" };
  }
  // 确认失败不丢积分（claim 时已到账），但状态会停在 CLAIMED —— 报 failed 让宿主下一轮补
  if (kind === "confirm") {
    return { outcome: "failed", message: `签到确认未完成，稍后重试: ${msg.slice(0, 100)}` };
  }
  if (/未开通|未实名|not\s*(activated|enabled|realname)/i.test(msg)) {
    return { outcome: "inactive", message: "账号未开通该权益或未实名认证" };
  }
  if (/captcha|验证码|人机|robot/i.test(msg)) {
    return { outcome: "captcha", message: "需要人机验证，请到华为云控制台手动签到" };
  }
  if (code === "APIG.0602" || /Invalid token|token.*expired/i.test(msg)) {
    return { outcome: "failed", message: "凭据已失效，请重新登录" };
  }
  if (code === "APIG.0301" || /signature fail|验签/i.test(msg)) {
    return { outcome: "failed", message: "签名校验失败，请检查 AK/SK" };
  }
  if (err) return { outcome: "failed", message: `签到失败: ${msg.slice(0, 120)}` };
  return { outcome: "failed", message: "签到未生效，请重试或检查账号" };
}

// ---------------------------------------------------------------------------
// 模型清单
// ---------------------------------------------------------------------------

function codeartsModels() {
  const out = {};
  for (const [id, meta] of Object.entries(MODEL_META)) {
    if (modelRetired(id)) continue;
    const sees = imageCapable(id);
    const levels = reasoningLevelsOf(id);
    out[id] = {
      name: meta.name,
      id,
      limit: { context: meta.context, output: meta.output },
      reasoning: levels.length > 0,
      tool_call: true,
      attachment: sees,
      ...(levels.length > 0 ? { variants: reasoningVariants(levels) } : {}),
      ...modalitiesField(sees),
    };
  }
  return out;
}

// ---------------------------------------------------------------------------
// 插件
// ---------------------------------------------------------------------------

export default async function codeartsPlugin(input, options) {
  const fetcher = typeof options?.fetch === "function" ? options.fetch : undefined;
  const authClient = input?.client?.auth;
  const maxInflight =
    Number.isInteger(options?.maxInflight) && options.maxInflight > 0
      ? Math.min(options.maxInflight, ACCOUNT_MAX_INFLIGHT)
      : ACCOUNT_MAX_INFLIGHT;
  const retryBudgetMs = Number.isFinite(options?.retryBudgetMs)
    ? Math.max(0, options.retryBudgetMs)
    : SESSION_RETRY_BUDGET_MS;
  const retryDelays =
    Array.isArray(options?.retryDelays) && options.retryDelays.length
      ? options.retryDelays
      : SESSION_RETRY_DELAYS_MS;
  const queueBudgetMs = Number.isFinite(options?.queueBudgetMs)
    ? Math.max(0, options.queueBudgetMs)
    : QUEUE_BUDGET_MS;
  const defaultThinking = options?.thinking !== false;
  const clock = typeof options?.now === "function" ? options.now : Date.now;
  const sleep = typeof options?.sleep === "function" ? options.sleep : delay;
  const gates = new Map();
  const gateOf = (ak) => {
    let g = gates.get(ak);
    if (!g) gates.set(ak, (g = createConcurrencyGate(maxInflight)));
    return g;
  };

  return {
    config: async (cfg) => {
      cfg.provider ??= {};
      // 🔴 逐字段 `??=` + 合并 models，**不能**整块 `cfg.provider.codearts ??= {...}`。
      //    整块赋值时，用户只要手改过 codearts 块里的任何一个字段（哪怕只是改个
      //    显示名），整个默认对象（含 models）都会被跳过 —— 登录前模型选择器是空的，
      //    而 provider.models 只在**登录后**才有机会补回来。用户看到的是「这个
      //    provider 一个模型都没有」。
      //    合并顺序：先铺默认目录，再让用户自己写的条目覆盖（用户手加/微调的模型
      //    优先级最高）。社区的 codearts 插件同样是这个形状。
      const p = (cfg.provider.codearts ??= {});
      p.name ??= "CodeArts 码道 (Huawei)";
      p.npm ??= "@ai-sdk/openai-compatible";
      // 这里是 **base**，不是完整端点：宿主会把它当作 `baseURL + "/chat/completions"`
      // 的兜底基址（plugins.go 的 `firstOf(o.BaseURL, m.URL, pp.API, …)`）。
      // 写完整端点会让兜底路径拼出 `…/api/v2/chat/completions/chat/completions`。
      // 主机名部分对 `Provider.Origin()` 仍然正确。
      p.api ??= `${SNAP_HOST}/api/v2`;
      p.models = { ...codeartsModels(), ...(p.models ?? {}) };
    },

    auth: {
      provider: "codearts",
      maxConcurrency: maxInflight,
      methods: [
        {
          type: "api",
          label: "华为云访问密钥 AK/SK",
          placeholder: "AccessKeyId:SecretAccessKey",
          // 🔴 关键：AK 必须走 prompts 才拿得到（宿主的 key 框值不进 inputs）。
          // 用一个 prompt 收集 "AK:SK" 组合串，再自行拆分。
          prompts: [
            {
              type: "password",
              key: "credential",
              message: "粘贴「Access Key Id:Secret Access Key」（中间用冒号隔开）",
              placeholder: "例如 LTAI5txxxxxx:y8Qwxxxxxx",
              validate: (v) => {
                const { ak, sk } = parseCredential(v);
                if (!ak || !sk) return "需要「Access Key Id:Secret Access Key」两段，中间用冒号隔开";
                if (ak.length < 16) return "Access Key Id 太短（华为云通常 20 位）";
                if (sk.length < 20) return "Secret Access Key 太短（华为云通常 40 位）";
                return undefined;
              },
            },
          ],
          async authorize(inputs) {
            // 🔴 只读 inputs —— 宿主从不把 key 框的值并进来，不能依赖 inputs.key。
            const raw = String(inputs?.credential ?? inputs?.key ?? "").trim();
            const { ak, sk } = parseCredential(raw);
            if (!ak) return { type: "failed", error: "Access Key Id 不能为空" };
            if (!sk) {
              return {
                type: "failed",
                error: "Secret Access Key 不能为空。请按「Access Key Id:Secret Access Key」的格式粘贴（中间要有冒号）",
              };
            }
            // 验证 AK/SK：先打积分账（snap），**只在通道本身已知下线时**才回退到
            // opengw 余额接口。
            // 🔴 以前只打 opengw 的 /user/tokens/balance。该通道 2026-10-20 起固定回
            //    `4000 invalid channel, group not found`，于是**任何** AK/SK 都会被判
            //    成「验证失败」—— 老用户重新登录会看到一条与凭据无关的报错。
            //    积分账那条接口一直活着，而且正是签到攒积分的那本账，更适合当探针。
            //    （签到接口本身幂等，不在这里触发。）
            try {
              await fetchCredits(ak, sk, { fetcher });
            } catch (e) {
              // 老套餐 token 账户在积分账上可能没有指标，但**调用本身**是通的；
              // 只有「整条通道没了」才值得换一个探针再确认，否则 401 就该直接报。
              if (!gatewayRetired(e)) {
                return { type: "failed", error: `AK/SK 验证失败: ${redact(e?.message ?? String(e), ak, sk)}` };
              }
              try {
                await fetchBalance(ak, sk, { fetcher });
              } catch (e2) {
                return { type: "failed", error: `AK/SK 验证失败: ${redact(e2?.message ?? String(e2), ak, sk)}` };
              }
            }
            // 🔴 metadata 里必须把 `credential` 显式盖成空串。
            //    宿主 `save()` 的实现是 `md = { ...inputs, ...result.metadata }`
            //    （internal/plugin/host.js），而 inputs 里就带着 prompt 收集的
            //    原始 "AK:SK" 组合串。不盖的话这份**完整凭据**会被原样写进
            //    `plugin-auth.json` 的 `metadata.credential`，与 `key` 和
            //    `metadata.sk` 重复三份。返回同名键即可覆盖它（result 后合并、优先）。
            // 顺手查一次华为云 STS / IAM 获取账号显示名，供 Magpie 替代 API Key 展示
            // （best-effort：失败绝不影响登录）。
            const identity = await fetchAccountIdentity(ak, sk, { fetcher });
            const label = bare(identity?.label);
            const uid = bare(identity?.uid);
            // accountId 优先存稳定不变的 IAM uid（避免改名或 IAM 临时波动导致宿主重键），
            // 人类可读账号名放在 metadata.email / user 与 usage().user 里展示。
            const stableAccountId = uid || label;
            return {
              type: "success",
              key: ak,
              ...(stableAccountId ? { accountId: stableAccountId } : {}),
              ...(uid ? { uid } : {}),
              metadata: {
                sk,
                credential: "",
                ...(label ? { email: label, user: label } : {}),
                ...(uid ? { uid } : {}),
              },
            };
          },
        },
      ],

      async loader(getAuth) {
        const auth = await getAuth();
        if (auth?.type !== "api" || !auth.key) return {};
        const { ak, sk } = creds(auth);
        const session = sessionHeaders(ak);
        const gate = gateOf(ak);
        return {
          baseURL: `${SNAP_HOST}/api/v2`,
          async fetch(input, init) {
            const runFetch = fetcher ?? fetch;
            const asked = typeof input === "string" ? input : String(input?.url ?? "");
            const target = resolveTarget(asked);
            if (target === null) return runFetch(input, init);

            const req = typeof input === "string" ? null : input;
            const method = String(init?.method ?? req?.method ?? "GET").toUpperCase();
            const rawBody = init?.body ?? null;
            let bodyStr = "";
            if (typeof rawBody === "string") {
              bodyStr = rawBody;
            } else if (rawBody instanceof Uint8Array) {
              bodyStr = new TextDecoder().decode(rawBody);
            } else if (rawBody !== null && rawBody !== undefined) {
              return runFetch(input, init);
            } else if (req?.body) {
              bodyStr = await req.clone().text();
            }

            const baseHeaders = new Headers(req?.headers);
            new Headers(init?.headers).forEach((v, k) => baseHeaders.set(k, v));
            const fallback = baseHeaders.get(FALLBACK_HEADER) === "1";
            const signal = init?.signal ?? req?.signal;
            const prepare = (t) => redact(t, ak, sk);

            const isChat = target === CHAT_ABS || target.startsWith(`${CHAT_ABS}?`);
            let parsed = null;
            if (isChat && bodyStr) {
              try { parsed = JSON.parse(bodyStr); } catch { parsed = null; }
            }
            const chat = isChat ? prepareChatBody(parsed, { thinking: defaultThinking }) : null;
            if (chat) bodyStr = JSON.stringify(chat.body);
            else if (isChat) {
              const fixed = normalizeChatBody(bodyStr);
              if (fixed !== null) bodyStr = fixed;
            }

            const bodyBytes = () => Buffer.byteLength(bodyStr, "utf8");
            if (bodyBytes() > MAX_SIGNED_BODY) return bodyTooLargeResponse(bodyBytes());

            let model = "";
            if (chat) model = String(chat.body.model ?? "");
            else if (isChat && bodyStr) {
              try { model = String(JSON.parse(bodyStr).model ?? ""); } catch { /* 保持空 */ }
            }

            const send = async (withBenefit) => {
              const extra = withBenefit
                ? { ...session, maas_type: "benefit", "model-id": model, "model-name": model }
                : session;
              const headers = sdkSignedHeaders(method, target, bodyStr, ak, sk, extra);

              const merged = new Headers(baseHeaders);
              for (const [k, v] of Object.entries(headers)) merged.set(k, v);
              merged.delete("host");
              for (const k of MAGPIE_ONLY_HEADERS) merged.delete(k);
              for (const k of ["content-length", "transfer-encoding", "content-encoding"]) merged.delete(k);
              // 统一伪装官方 CodeArts Agent 内核 UA（不参与签名），避免透传宿主/CLI UA 触发 403 TM.00000001
              merged.set("user-agent", CHAT_USER_AGENT);

              const forwarded = bodyStr === "" ? undefined : bodyStr;
              return runFetch(target, {
                method,
                headers: merged,
                ...(forwarded !== undefined ? { body: forwarded } : {}),
                ...(signal ? { signal } : {}),
                redirect: "error",
              });
            };

            if (!isChat) {
              const res = await send(false);
              if (res.status === 403) return forbiddenResponse(res, await res.text().catch(() => ""), prepare);
              return res;
            }

            const release = await gate.acquire(signal);
            let handedOver = false;
            try {
              const started = clock();
              let withBenefit = isBenefitChannel(model, "", ak) && !benefitBroken(ak, model);
              let benefitFallbackErr = null;
              let queueDeadline = 0;

              for (let attempt = 0; ; attempt += 1) {
                const res = await send(withBenefit);

                if (res.status === 429) {
                  const queued = queueInfoOf(res.headers);
                  if (queued) {
                    void res.body?.cancel?.().catch(() => {});
                    if (fallback) {
                      void traceQueueCall("DELETE", {
                        ak,
                        sk,
                        session,
                        traceId: queued.traceId,
                        fetcher: runFetch,
                        signal: AbortSignal.timeout(QUEUE_REQUEST_TIMEOUT_MS),
                      }).catch(() => {});
                      const wait = Math.max(1, Math.ceil(queued.retryAfter));
                      return new Response(
                        JSON.stringify({
                          error: {
                            message: `CodeArts queued the request; try again in ${wait}s`,
                            type: "upstream_error",
                            code: null,
                          },
                        }),
                        {
                          status: 503,
                          statusText: "Service Unavailable",
                          headers: { "content-type": "application/json", "retry-after": String(wait) },
                        },
                      );
                    }
                    queueDeadline ||= Date.now() + queueBudgetMs;
                    if (
                      (await waitInQueue({
                        ak,
                        sk,
                        session,
                        queued,
                        fetcher: runFetch,
                        sleep,
                        signal,
                        deadline: queueDeadline,
                      })) === "promoted"
                    ) {
                      continue;
                    }
                    return new Response(
                      JSON.stringify({
                        error: {
                          message: "排队等待超时或已被移出队列，请稍后再试",
                          type: "rate_limit_exceeded",
                          code: null,
                        },
                      }),
                      { status: 429, statusText: "Too Many Requests", headers: { "content-type": "application/json" } },
                    );
                  }
                }

                let text = "";
                let code = "";
                let embeddedErr = null;

                if (res.ok && res.body) {
                  const ct = String(res.headers.get("content-type") ?? "").toLowerCase();
                  if (ct.includes("text/event-stream")) {
                    const reader = res.body.getReader();
                    const dec = new TextDecoder();
                    const { text: headText, pending, err } = await peekStream(reader, dec);
                    if (withBenefit && (benefitGone(headText) || (err && benefitGone(err.message)))) {
                      try { await reader.cancel(); } catch { /* 已断 */ }
                      markBenefitBroken(ak, model);
                      benefitFallbackErr = err ?? upstreamError(headText) ?? { code: "4004", message: "benefit not found" };
                      withBenefit = false;
                      continue;
                    }
                    if (!err) {
                      if (chat?.fold) {
                        return await foldAnswer(res, headText, dec, reader, pending, chat.names, prepare);
                      }
                      handedOver = true;
                      let stream = streamWithErrorEvents(headText, dec, reader, pending, { prepare, onEnd: release });
                      if (chat?.names) stream = restoreToolNamesInStream(stream, chat.names);
                      return new Response(stream, {
                        status: res.status,
                        statusText: res.statusText,
                        headers: cloneHeadersWithout(res.headers),
                      });
                    }
                    try { await reader.cancel(); } catch { /* 已断 */ }
                    text = headText;
                    code = err.code || errorCodeOf(headText);
                    embeddedErr = err;
                  } else if (ct.includes("application/json")) {
                    text = await res.text().catch(() => "");
                    if (withBenefit && benefitGone(text)) {
                      markBenefitBroken(ak, model);
                      benefitFallbackErr = upstreamError(text) ?? { code: "4004", message: "benefit not found" };
                      withBenefit = false;
                      continue;
                    }
                    const err = upstreamError(text);
                    if (!err) {
                      if (chat?.names) {
                        try {
                          const obj = JSON.parse(text);
                          text = JSON.stringify(restoreToolNames(obj, chat.names));
                        } catch { /* 原样 */ }
                      }
                      return new Response(text, {
                        status: res.status,
                        statusText: res.statusText,
                        headers: cloneHeadersWithout(res.headers),
                      });
                    }
                    code = err.code || errorCodeOf(text);
                    embeddedErr = err;
                  } else {
                    return res;
                  }
                } else if (res.ok) {
                  return res;
                } else {
                  text = await res.text().catch(() => "");
                  code = errorCodeOf(text);
                }

                const bytes = bodyBytes();
                if (isBodyTooLarge(text)) return bodyTooLargeResponse(bytes, code);
                if (isOverInferHubLimit(bytes, code || text)) return bodyTooLargeResponse(bytes, code, 10);
                if (isContentRefused(code || text)) return contentRefusedResponse(code, text, prepare);
                if (res.status === 403) return forbiddenResponse(res, text, prepare);

                // 插件自动注入的 thinking 被模型拒收 → 剥离后重试一次
                if (res.status === 400 && chat?.injected && /thinking/i.test(text)) {
                  chat.injected = false;
                  delete chat.body.thinking;
                  bodyStr = JSON.stringify(chat.body);
                  continue;
                }
                // 插件自动注入的 tool_stream 被模型拒收 → 剥离后重试一次
                if (res.status === 400 && chat?.toolStream && /tool_stream/i.test(text)) {
                  chat.toolStream = false;
                  delete chat.body.tool_stream;
                  bodyStr = JSON.stringify(chat.body);
                  continue;
                }
                // 福利通道不存在 → 熔断并降级到普通通道重试一次
                if (withBenefit && (benefitGone(text) || /InferHub\.APIG\.0101\.404/i.test(code || text))) {
                  markBenefitBroken(ak, model);
                  benefitFallbackErr = upstreamError(text) ?? { code: code || "4004", message: errorMessageOf(text) || "benefit not found" };
                  withBenefit = false;
                  continue;
                }
                // 降级到普通通道后若普通通道不认该模型，把最初的「福利没了」更可执行错误交回
                if (benefitFallbackErr && (res.status === 400 || res.status === 404 || embeddedErr)) {
                  if (embeddedErr || /not registered|unsupported model/i.test(text)) {
                    return errorResponse(benefitFallbackErr, prepare);
                  }
                }
                if (code === SESSION_LIMIT_CODE || text.includes(SESSION_LIMIT_CODE)) {
                  const wait = retryDelayMs(attempt, retryDelays);
                  if (clock() - started + wait <= retryBudgetMs) {
                    await sleep(wait, signal);
                    continue;
                  }
                  return errorResponse(
                    { code: SESSION_LIMIT_CODE, message: errorMessageOf(text) || "并发会话数已满，请稍后重试" },
                    prepare,
                  );
                }
                if (isNotMultimodal(code || text)) {
                  return errorResponse(
                    { code: code || "InferHub.001001020.406", message: errorMessageOf(text) || "The request model is not multimodal" },
                    prepare,
                  );
                }
                if (!res.ok) return rebuildResponse(res, prepare(text));
                return errorResponse(embeddedErr ?? { code, message: errorMessageOf(text) || "upstream error" }, prepare);
              }
            } finally {
              if (!handedOver) release();
            }
          },
        };
      },

      async usage(getAuth) {
        // 🔴 ak/sk 必须在 try **外面**声明：下面 catch 要用它们做脱敏。
        //    写成 try 内的 const 时，creds() 抛错（凭据不完整）会先跳出块，
        //    catch 里的 ak/sk 变成 TDZ 之外的未绑定标识符 —— 抛 ReferenceError，
        //    宿主拿到的是异常而不是「额度查询失败」的 error 字段。
        let ak = "";
        let sk = "";
        try {
          const auth = await getAuth();
          if (auth?.type !== "api" || !auth.key) return { error: "未登录", windows: [] };
          ({ ak, sk } = creds(auth));
          const windows = [];
          // ① 积分账（snap-manager）：这才是「每日签到 +1000 积分」攒起来的那本账，
          //    用户控制台上看到的 12000+ 就是它。
          // 🔴 两本账**并行**取：串行时最坏是「积分超时 + token 池超时」= 24 秒，
          //    超过宿主给钩子的 20 秒预算（见 SNAP_TIMEOUT_MS 的注释）。并行后
          //    最坏只等于单次超时。
          let credits = null;
          let creditsError = "";
          const hasAccountId = Boolean(bare(auth.accountId));
          const hasMetaEmail = Boolean(bare(auth.metadata?.email));
          const savedMetaUser = bare(auth.metadata?.email ?? auth.metadata?.user);
          const savedAccountId = bare(auth.accountId);
          const savedUser = savedMetaUser || (savedAccountId && !isOpaqueAccountName(savedAccountId) ? savedAccountId : "");
          const savedUid = bare(auth.uid ?? auth.metadata?.uid);
          const [creditsRes, bal, identity] = await Promise.all([
            fetchCredits(ak, sk, { fetcher }).then(
              (c) => ({ c }),
              (e) => ({ e }),
            ),
            fetchBalance(ak, sk, { fetcher }).catch(() => null),
            savedUser
              ? Promise.resolve(null)
              : fetchAccountIdentity(ak, sk, { fetcher, useCache: true }).catch(() => null),
          ]);
          const userLabel = savedUser || bare(identity?.label);
          const userUid = savedUid || bare(identity?.uid);
          // 🔴 老账号补全：绝不覆写已有的 accountId（避免重键），缺失时才优先写稳定 uid。
          if ((userLabel || userUid) && (!hasAccountId || (userLabel && !hasMetaEmail)) && typeof authClient?.set === "function") {
            const prevMeta = auth.metadata && typeof auth.metadata === "object" ? auth.metadata : {};
            const nextAccountId = savedAccountId || userUid || userLabel;
            const nextAuth = {
              ...auth,
              ...(nextAccountId ? { accountId: nextAccountId } : {}),
              ...(userUid ? { uid: userUid } : {}),
              metadata: {
                ...prevMeta,
                ...(userLabel ? { email: userLabel, user: userLabel } : {}),
                ...(userUid ? { uid: userUid } : {}),
              },
            };
            await authClient.set({ path: { id: PROVIDER_ID }, body: nextAuth }).catch(() => {});
          }
          if (creditsRes.c) credits = creditsRes.c;
          else creditsError = redact(creditsRes.e?.message ?? String(creditsRes.e), ak, sk);
          const clampRemain = (c) => {
            if (!c || c.remain === undefined) return undefined;
            if (c.amount === undefined || c.amount <= 0) return Math.max(0, c.remain);
            return Math.min(Math.max(0, c.remain), c.amount);
          };
          if (credits && credits.remain !== undefined) {
            const endAt = vendorDate(credits.endDate);
            const resetsAt = endAt ? new Date(endAt).toISOString() : undefined;
            // 先放各分桶明细（aside: true，只展示不参与账号暂停判定），再放总积分门控窗口
            for (const pkg of Array.isArray(credits.packages) ? credits.packages : []) {
              if (!pkg || pkg.amount === undefined || pkg.amount <= 0) continue;
              let pkgUsed = pkg.used;
              if (pkgUsed === undefined && pkg.remain !== undefined) pkgUsed = pkg.amount - pkg.remain;
              if (pkgUsed === undefined) pkgUsed = 0;
              if (pkgUsed < 0) pkgUsed = 0;
              if (pkgUsed > pkg.amount) pkgUsed = pkg.amount;
              const pkgRemain = clampRemain(pkg) ?? pkg.amount - pkgUsed;
              windows.push({
                name: pkg.name,
                used: round1((pkgUsed / pkg.amount) * 100),
                amount: round1(pkgUsed),
                limit: pkg.amount,
                unit: "积分",
                display: `剩余 ${round1(pkgRemain)} / ${pkg.amount}`,
                ...(pkg.name === "基础积分" && resetsAt ? { resetsAt } : {}),
                aside: true,
              });
            }
            const w = { name: "积分", used: 0, unit: "积分" };
            if (credits.amount !== undefined && credits.amount > 0) {
              let usedC = credits.used;
              if (usedC === undefined && credits.remain !== undefined) usedC = credits.amount - credits.remain;
              if (usedC === undefined) usedC = 0;
              if (usedC < 0) usedC = 0;
              if (usedC > credits.amount) usedC = credits.amount;
              w.used = round1((usedC / credits.amount) * 100);
              w.amount = round1(usedC);
              w.limit = credits.amount;
              const remainShown = clampRemain(credits) ?? credits.amount - usedC;
              w.display = `剩余 ${round1(remainShown)} / ${credits.amount}`;
            } else {
              w.display = `${round1(clampRemain(credits) ?? credits.remain)} 积分`;
            }
            if (resetsAt) w.resetsAt = resetsAt;
            if (credits.endDate) w.display += ` · ${credits.packageName ?? "套餐"} 到期 ${credits.endDate}`;
            if (credits.expiring !== undefined && credits.expiring > 0) {
              w.expiring = round1(credits.expiring);
              w.display += ` · 其中 ${round1(credits.expiring)} 即将过期`;
            }
            windows.push(w);
          } else if (credits && credits.isCreditPackage === false) {
            creditsError = "该账号是 Token 计费账户，没有积分余额";
          }
          // ② 每日免费 token 池（opengw）：另一本账，福利模型走它。
          //    2026-10-20 起上游整组下线，所以它现在是**可选**窗口 —— 拿得到才画。
          //    （请求在开头与积分账并行发出，见上面的 Promise.all。）
          let poolLeft;
          if (bal) {
            // 字段名在不同响应里不完全一致：优先 total_*，回退 daily_*，再回退互相反推
            const quota = num(bal.total_quota) ?? num(bal.daily_token_limit);
            let usedAbs = num(bal.used_amount) ?? num(bal.daily_tokens_used);
            let left = num(bal.total_balance);
            if (usedAbs === undefined && quota !== undefined && left !== undefined) usedAbs = quota - left;
            if (left === undefined && quota !== undefined && usedAbs !== undefined) left = quota - usedAbs;
            // 上游偶尔会给出「已用 > 总量」或负余额（跨天/统计滞后）。数值不能为负，
            // 否则宿主会把 used 画成负百分比、显示成「剩得比总量还多」。
            if (usedAbs !== undefined && usedAbs < 0) usedAbs = 0;
            if (left !== undefined && left < 0) left = 0;
            if (quota !== undefined && usedAbs !== undefined && usedAbs > quota) usedAbs = quota;
            const w = { name: "每日免费 Token", used: 0, unit: "tokens" };
            if (quota !== undefined && quota > 0 && usedAbs !== undefined) {
              w.used = round1((usedAbs / quota) * 100);
              w.amount = usedAbs;
              w.limit = quota;
              w.display = `${Math.round(usedAbs)} / ${Math.round(quota)}`;
            } else if (left !== undefined) {
              w.display = `${Math.round(left)} tokens`;
            }
            // 两本账：token 池（opengw）用光不代表账号不能用 —— 积分账还在，
            // 福利通道的模型才走这座池子。所以在**已经有积分窗口把关**时，把它标成
            // aside（只展示、不参与「账号用尽」判定），免得池子见底就把整个账号停掉。
            // 反过来，Token 计费账号（没有积分窗口）里它是唯一的额度，必须参与判定，
            // 否则宿主要等到上游报错才知道 —— 那一层不能省。
            if (windows.length) w.aside = true;
            windows.push(w);
            poolLeft = left;
          }
          if (!windows.length) {
            return {
              error: creditsError ? `额度查询失败: ${creditsError}` : "额度接口无数据（积分账与 token 池都取不到）",
              windows: [],
            };
          }
          return {
            ...(credits?.packageName ? { plan: credits.packageName } : {}),
            ...(userLabel ? { user: userLabel } : {}),
            signIn: "renewed",
            balance:
              credits?.remain !== undefined
                ? `${round1(clampRemain(credits) ?? credits.remain)} 积分`
                : poolLeft !== undefined
                  ? `${Math.round(poolLeft)} tokens`
                  : "已登录",
            windows,
          };
        } catch (e) {
          return { error: `额度查询失败: ${redact(e?.message ?? String(e), ak, sk)}`, windows: [] };
        }
      },

      async checkin(getAuth) {
        try {
          const auth = await getAuth();
          if (auth?.type !== "api" || !auth.key) return { outcome: "inactive", message: "未登录" };
          const { ak, sk } = creds(auth);
          // 签到 = snap 侧的「活动」三步（查活动 → claim → confirm），
          // 不再碰 opengw 的福利通道 —— 那是另一本账（免费 token 池），
          // 而且 2026-10-20 起已经整组下线（见 README 0.2.17）。
          return await checkinFlow(ak, sk, fetcher);
        } catch (e) {
          return checkinErrorOutcome(e);
        }
      },
    },

    provider: {
      id: "codearts",
      async models(provider, { auth }) {
        let ak, sk;
        try {
          ({ ak, sk } = creds(auth ?? {}));
        } catch {
          // 没登录：给静态清单，不算错误
          return provider.models;
        }
        try {
          const rows = await fetchBuiltinModels(ak, sk, { fetcher });
          // 只替换**本账号**那一层：channel 跟账号走，留着别的账号的判定会串通道；
          // 但也不能整体清空，否则另一个账号的缓存会被这次拉取抹掉。
          // 空清单同样要替换 —— 否则本账号的旧记录会一直生效。
          const table = channelTable(ak);
          table.clear();
          // 空清单当「这次没拉到」处理，别把用户的模型选择器清空
          if (!rows.length) return provider.models;

          // 🔴 云端清单是**权威**，不是叠加：华为下架的模型必须从选择器里消失。
          //    留着它 = 让宿主继续轮询一个 404，而 magpie 对不带额度关键词的 400/404
          //    不 failover（整组直接失败）—— RETIRED_MODELS 就是手工补这个洞的。
          //    只保留本插件没管过的条目（用户自己往配置里加的），别一起抹掉。
          const managed = new Set(Object.keys(MODEL_META).map((k) => k.toLowerCase()));
          const out = {};
          for (const [id, m] of Object.entries(provider.models ?? {})) {
            if (!managed.has(id.toLowerCase())) out[id] = m;
          }

          for (const m of rows) {
            const id = String(m.model_id ?? m.modelId ?? m.id ?? "").trim();
            if (!id) continue;
            if (modelRetired(id)) continue; // 福利没了、普通通道也不认（见 RETIRED_MODELS）
            // 上游自己下架/隐藏的不要发布：`enable:false` 是停用，`display_enabled:false`
            // 是 IDE 下拉里根本不显示（现在那两个 VL 模型就是这样）。
            // 发布一个 IDE 都不给的模型 = 让用户选中一个上游不认的 id。
            if (m.enable === false || m.display_enabled === false) continue;
            // 隐藏 `-vl` 专用视觉模型（不支持工具调用，不适合作为通用对话/Agent 模型）
            if (/-vl(-|$)/i.test(id)) continue;

            const key = id.toLowerCase();
            const src = String(m.channel_source ?? "").trim().toLowerCase();
            const channel = src === "codearts" || src === "agent" ? "agent" : src === "benefit" ? "benefit" : "";
            if (channel) table.set(key, channel);

            const free = channel === "benefit" && !benefitBroken(ak, id);
            const rate = creditRate(m);
            const sees = imageCapable(id, m.supports_images);
            const levels = reasoningLevelsOf(id);
            const thinks = levels.length > 0;
            const caps = capabilitiesField(sees);

            out[id] = {
              name: String(m.model_name ?? m.modelName ?? m.name ?? id),
              id,
              limit: {
                context: optNumber(m.context_window ?? m.contextWindow) ?? optNumber(provider.models?.[id]?.limit?.context) ?? 0,
                output: outputLimit(m.max_tokens ?? m.maxTokens) ?? optNumber(provider.models?.[id]?.limit?.output) ?? MAX_OUTPUT_TOKENS,
              },
              reasoning: thinks,
              tool_call: true,
              attachment: sees,
              ...(levels.length > 0 ? { variants: reasoningVariants(levels) } : {}),
              ...(free ? { free: true } : {}),
              ...(!free && rate > 0 ? { rate } : {}),
              capabilities: {
                ...caps.capabilities,
                attachment: sees,
                toolcall: true,
                ...(thinks ? { reasoning: true } : {}),
              },
            };
          }
          return out;
        } catch (e) {
          // 拉取失败：**不清缓存**（旧判定仍然是对这个账号最靠谱的信息），
          // 并把原因抛给宿主 —— 宿主会记 listError，在提供商页显示出来。
          // 静态清单仍由配置钩子给出，所以刷新失败不会让选择器变空。
          throw new Error(`CodeArts 模型清单获取失败: ${redact(e?.message ?? String(e), ak, sk)}`);
        }
      },
    },
  };
}

/** 测试辅助（宿主不会把它当插件调用）。 */
export const _internal = {
  rfc3986, sdkSignedHeaders, signingParts, envelope, snapEnvelope, creds, bare, parseCredential, redact,
  claimStatus, fetchBalance, fetchBuiltinModels,
  fetchAccountIdentity, parsePrincipalUrn, maskPhone, maskEmail, isOpaqueAccountName, pickAccountLabel, identityCache,
  STS_HOST, STS_CALLER_IDENTITY_PATH, IAM_HOST, IAM_CREDENTIAL_PATH, IAM_USER_PATH, IAM_USER_V3_PATH,
  fetchCredits, fetchCampaigns, pickDailyCampaign, usableCampaignId, opsClaim, opsConfirm,
  checkinPlan, checkinErrorOutcome, checkinFlow, pickClaimableCampaigns, mergeCheckin,
  startOfTodayMs, isBenefitChannel, codeartsModels, clampChatBody,
  upstreamSessionId, sessionHeaders, num, round1, optNumber, outputLimit, CN_OFFSET_MS, vendorDate,
  creditRate, bareModelId, errorStatus, SESSION_LIMIT_CODE, errorResponse, PROVIDER_ID,
  channelCache, channelTable, MODEL_META, VISION_MODELS, AGENT_MODELS, MAX_OUTPUT_TOKENS,
  RETIRED_MODELS, modelRetired,
  CHAT_USER_AGENT, GATEWAY_REFUSED, SIGN_IN_GONE, CONTENT_REFUSED, MAX_SIGNED_BODY, INFERHUB_BODY_LIMIT,
  ENABLE_THINKING, DISABLE_THINKING, NO_THINKING, GLM_MODEL, REASONING_LEVELS, reasoningLevelsOf, reasoningVariants,
  TOOL_NAME_LIMIT, cutToolName, shortenToolNames, restoreToolNames, restoreToolNamesInStream,
  prepareChatBody, normalizeStop,
  errorCodeOf, errorMessageOf, isBodyTooLarge, isOverInferHubLimit, bodyTooLargeResponse,
  isNotMultimodal, isContentRefused, contentRefusedError, contentRefusedResponse, refusedLineCode,
  isGatewayBusy, gatewayRefusedResponse, forbiddenResponse,
  parseSseEvents, completionFromChunks, foldAnswer,
  createConcurrencyGate, delay, retryDelayMs, queueInfoOf, traceQueueCall, waitInQueue,
  TRACE_QUEUE_URL, FALLBACK_HEADER, ACCOUNT_MAX_INFLIGHT,
  benefitBroken, markBenefitBroken, benefitGone, gatewayRetired, benefitDown, BENEFIT_DOWN_MS,
  modalitiesField, capabilitiesField, imageCapable,
  normalizeChatBody, upstreamError, normalizeChatResponse, rewriteStreamError, PEEK_MS,
  sniffBenefitGone,
  SNAP_HOST, CHAT_PATH, OPENGW_HOST,
  STATS_PATH, OPS_DELIVERY_PATH, OPS_CLAIM_PATH, OPS_CONFIRM_PATH, OPS_CHANNEL,
  BUILTIN_MODELS_PATH,
  DAILY_CAMPAIGN_TYPE, DAILY_CAMPAIGN_ID, AUTO_CLAIM_DENY_TYPES, AGENT_TYPE_HEADER,
};
