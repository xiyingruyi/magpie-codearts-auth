# magpie-codearts-auth

[magpie](https://usemagpie.ai) / [OpenCode](https://opencode.ai) provider 插件：**华为云码道 CodeArts 代码智能体**。

| 能力 | 说明 |
|---|---|
| 授权 | 华为云访问密钥 **AK/SK**（华为云官方 SDK-HMAC-SHA256 签名），登录时自动验证有效性，并通过华为云 STS/IAM 自动读取账号名（Magpie 显示账号名而非 API Key） |
| **每日签到** ⭐ | 实现 magpie 原生 `auth.checkin` 钩子（magpie ≥ v0.1.1083）——Settings → Usage → Plugins 打开 **Daily check-in**，每天每账号自动签到领 **1000 积分**（`/v1/ops/delivery` → `claim` → `confirm`，四态状态机）；「活动福利」里其它当天可领的活动（如 **Skill 创新赛每日签到礼** 1000 积分/天）一并领掉 |
| **积分余额** | `auth.usage` 显示**积分**（控制台上那个 12000+ 就是它）：已用/总量 + 套餐到期日 + 即将过期的那部分 |
| ~~免费 Token 池~~ | **2026-10-20 官方已结束**（论坛公告 + 活动 PDF 目录移除 + 实测 `4000 invalid channel, group not found`），只剩积分一本账 |
| 对话 | `POST snap-access /api/v2/chat/completions`（OpenAI 形态），按模型自动选通道 |
| 模型 | 点「重新获取模型」实时拉 `snap-access /v1/model/builtin`（与 IDE 模型下拉同源），华为上新/下架**无需改插件**；失败才回退内置列表。每个模型带**消耗系数**（IDE 的「0.7x」）与**免费**标记。**逐模型实测声明收不收图**（见 [图片能力](#图片能力0215-定论codearts-全线不收图)） |

## 安装

```sh
magpie plugin add github:liuxigreen/magpie-codearts-auth   # 上游原版
magpie plugin add github:xiyingruyi/magpie-codearts-auth   # 本 fork（含 0.2.17 修复）
magpie plugin login codearts
magpie quota
```

## 登录（重要：粘贴格式）

插件只需**一个输入框**，请按下面的格式粘贴：

```
AccessKeyId:SecretAccessKey
```

例如 `LTAI5tABCDEFGHIJKLMN:y8QwERtyuiopASDfghjKLzxcvbnm1234567890Ab`。

分隔符支持 `:` `：` `=` `,` `，` `;` `；` 或空白。填错格式会当场提示。

**AK/SK 从哪来**：华为云控制台 → 右上角「我的凭证」→「访问密钥」→ 新增访问密钥（下载 `credentials.csv`，`Access Key Id` / `Secret Access Key` 在里面）。

> **为什么不拆成两个框？** magpie 宿主的 `api` 类型登录方法只会给一个「key」输入框，而这个框的值**不会被并进插件 `authorize(inputs)` 收到的 `inputs`**（宿主源码：`apiKey()` 里执行的是 `m.authorize(inputs ?? {})`，用户填的 key 只作为 `save()` 的兜底 `apiKey` 参数）。所以任何依赖 `inputs.key` 的插件都拿不到值。
> 唯一可靠的做法是让需要的字段都走 `method.prompts` —— 宿主 `nextPrompt()` 会把 prompts 里各项依次问完并合并进 `inputs`。这正是本插件采用单框粘贴组合串的原因。

## 每日签到（0.2.17 重写：签到领的是**积分**）

码道有**两本互不相通的账**，插件以前把它们混成了一本：

| 账 | 上游接口 | 单位 | 谁用 |
|---|---|---|---|
| **积分账** | `GET /snap-manager/v1/statistics/plugin` | 积分（CREDIT） | 系统内置模型（GLM-5.2 / OpenPangu 等） |
| ~~每日免费 Token 池~~ | ~~`GET opengw /api/v1/user/tokens/balance`~~ | ~~tokens（1000 万/日，0 点清零）~~ | **2026-10-20 已结束**（见下） |

### 每日免费 Token 池：官方确认已于 2026-10-20 结束

这不是「接口搬家」，是活动本身下线。2026-10-21 查证到的官方证据：

| 证据 | 内容 |
|---|---|
| 华为云开发者论坛活动帖底部「温馨提醒」 | **「华为云码道每日领千万 token 限时活动已于 2026 年 10 月 20 日结束，本活动页面已同步下线相关福利部分。」** |
| 官方《活动》PDF（**文档版本 01，发布日期 2026-10-20**） | 目录只剩 4 篇：Skill 创新大赛、每日签到得积分、完成学生认证得积分、邀请新用户得积分 —— **全文 0 次出现 Token** |
| 帮助中心 `llms.txt` 的「活动」索引 | 同上 4 篇；原 `codeartsagent_offers_0001.html`《限时领取Tokens》**已从索引里删除**，直接访问返回站点 404 |
| 实测（本机两账号） | `GET opengw /api/v1/user/tokens/balance` 与 `/api/v1/gateway/config` 一律 `200 {"error_code":"4000","error_msg":"invalid channel, group not found"}`（**这正是 0.2.22 换掉模型清单来源的原因**）；不带鉴权则是 `401 APIG.0301`（说明**路由还在、鉴权也还在，是后端那个 channel 分组没了**） |

⚠️ 不要被 `activity.huaweicloud.com/codearts_agent.html` 误导：它仍在线、仍写「每日 1,000 万免费
Token、0 点清零」，但那是 **2026-09-02 的缓存版本**，页面从未写结束日期（只有一句「保留随时终止或
调整的权利」）—— 属于没及时下架的营销页，不能当作活动仍在的依据。

**替代品就是积分**：现行免费来源全在积分账上，且都有明确有效期。

| 来源 | 额度 | 有效期 | 活动截止（UTC+8） |
|---|---|---|---|
| 每日签到 | 1000 积分/天 | 发放起 **30 天** | 2026-12-31 00:00 |
| 新用户注册 | 4000 积分（一次） | 30 天 | 2026-12-31 00:00 |
| 学生认证 | 4000 积分（一次） | **90 天** | 2026-12-31 00:00 |
| 邀请新用户 | 邀请人 1000 / 被邀请人 6000 | 1 个月，上限 5 万 | 2026-11-15 23:59:59 |
| 套餐积分 | 体验版 500/月；标准 2000、高级 4000、旗舰 10000 | 按计费周期刷新，**未用不结转** | —— |

> 体验版（免费）积分用尽后**不能买积分包、不能继续发起请求** —— 所以那 1000/天的签到对
> 免费账号是真的有用，不是可有可无。

来源：[每日签到得积分](https://support.huaweicloud.com/offers-codeartsagent/codeartsagent_offers_0004.html)、
[个人订阅](https://support.huaweicloud.com/price-codeartsagent/codeartsagent_billing_0029.html)、
[积分计费模式](https://support.huaweicloud.com/price-codeartsagent/codeartsagent_billing_0028.html)、
[活动 PDF（2026-10-20）](https://support.huaweicloud.com/offers-codeartsagent/codeartsagent-offers-pdf.pdf)。

「**每日签到领 1000 积分**」进的是**积分账**，走 snap 引擎上的活动接口，三步：

```
① GET  /v1/ops/delivery?channel=IDE   看活动状态（幂等预检，唯一真相源）
② POST /v1/ops/claim                  {campaignId, channel:"IDE", idempotentKey:"claim_<id>_<毫秒>"}
③ POST /v1/ops/confirm                {campaignId}          ← 只在服务端要求时补
```

- **前缀是这套接口最大的坑**：`/v1/ops/*` **不能**带 `snap-manager`，而
  `/snap-manager/v1/statistics/plugin` **必须**带。混用一律 `APIG.0101 The API does not
  exist or has not been published in the environment` —— 这正是此前 12 条候选路径全部
  扫不到签到接口的原因。
- **可选头小写 `agent-type: PromptCenter` 且参与签名**。大写的 `Agent-Type` 在 APIG
  眼里是系统头，不入 SignedHeaders 直接判 401 `APIG.0301`（实测）。插件还在 401
  APIG.0301 时去掉这个可选头自动重发一次。
- **活动状态是四态**，照抄客户端语义：`ELIGIBLE` → claim（+ 按需 confirm）；
  `CLAIMED` = **已领但未确认，不是终态** → 只补 confirm（漏了它活动会永远卡在
  CLAIMED）；`CONFIRMED` / `CONSUMED` → 已签，不碰写接口；`status: null` → 不在活动期。
- **顺带补确认**：其它卡在 `CLAIMED` 的活动（例如「新用户注册送 4000 积分」，上游是
  `AUTO_GRANT`，发放后等客户端确认）也会被一起 confirm。积分在 claim 时就已到账，
  confirm 只推进状态，不会多发也不会少发；失败只忽略，不影响签到结论。结果里只写
  「另补确认 N 个待确认活动」，**不写金额** —— 那些积分本来就在余额里，报数字会被读成「多赚了」。
- 业务码一律走 **HTTP 200**，所以判定看 `code` 不看状态码：`40001` 尚未到达权益刷新
  时间（= 今天这轮已领）按 `done` 处理；`4006` 名额领完、`40401` 运营事件不存在 → `ineligible`。
- **调度**：Settings → Usage → Plugins 的 Daily check-in 开关（默认关）打开后，每天每
  账号自动签一次（启动 2 分钟后首查、每 30 分钟轮询，`failed` 30 分钟后重试）。签到状态
  由 **magpie 宿主**显示（`SubscriptionQuota.checkin`，来自 `plugin-checkin.json` 里插件
  钩子的真实回答），插件不再自己画一行状态。

> **旧版（≤ 0.2.16）为什么错**：它把 `POST opengw /api/v1/benefit/claim` 当成了签到 ——
> 那是**免费 token 池**的领取，不是积分。0.2.12 起虽然不再从 `create_time` 推导状态，
> 但「福利网关 2026-10-20 整组下线」之后签到就跟着报 `ineligible`（「福利活动结束，无需
> 签到」）—— 而**积分签到一直都在**，只是我们从没打对过接口：它挂在 snap 引擎上，前缀
> 规则还和余额接口相反发展。上游也确有一个接口能读到签到状态，即 `/v1/ops/delivery`。

### 一次签到领的不止一条活动（0.2.25）

「活动福利」面板里同时挂着多条活动，它们**共用同一组 `/v1/ops/*` 接口**，只是
`campaignId` / `type` 不同。0.2.24 及以前只认 `USER_LOGIN` 那一条，于是面板上后来出现的
**「Skill 创新赛每日签到礼」**（独立活动、同样每天 1000 积分，活动期
2026-11-11 → 2026-12-05，积分有效期至 2026-12-26）每天都要手工点一次。

0.2.25 改成「**这一轮能领的全领**」，判据只取上游自己的字段：

1. 每日签到仍按 `type=USER_LOGIN` 认，同类里取 `campaignId` 最小那条（常规签到是最早的活动；
   同类下还挂着赛事签到礼、报名礼，见下面 0.2.28 的实测），
   结论、文案、金额口径全部不变；
2. 其余活动只要 `status=ELIGIBLE` 且 `claimable !== false` 就一起领 —— 服务端只在**今天确实
   能领**时才置 `ELIGIBLE`，比维护一份 type 白名单准确，也不会因为上游换活动名/换 id 而静默失效；
3. `INVITE_USER` / `STUDENT_CERTIFIED` **硬排除**：它们要真实的「好友注册 / 学生认证」事件才
   置 `ELIGIBLE`，服务端也拒绝直接 claim（`40001 该活动类型需要先通过触发接口激活`）。
   多账号自动去领等于刷邀请，活动条款明令禁止 —— 这两类只保留人工领取，有单测锁定。

领取动作与每日签到完全同一条规矩：`claim`（积分到账）→ 一律补一次 `confirm`（推进状态），
幂等键 `claim_<id>_<毫秒>`；同一 `campaignId` 在清单里出现多行也只领一次。结论合并：

| 情形 | outcome | credit |
|---|---|---|
| 全部领到 | `claimed` | 各条 `claim` 回执金额之和 |
| 有一条失败 | `failed`（宿主 30 分钟后重试，已领到的不会重复发） | 只算已到账的那部分 |
| 都在今天已签 | `done` | 每日签到那一条的额度 + 本轮真领到的额外活动（**已签的额外活动不重复计**：它们连 `ELIGIBLE` 都不是，压根不进本轮） |
| 需要人机验证 | `captcha` | 已到账的那部分 |

**为什么失败要压过成功**：宿主只对 `failed` 重试。若「每日签到成功、赛事礼失败」报
`claimed`，当天那次赛事礼就再也补不上了；报 `failed` 后下一轮重试时，已签的那条会走
`CONFIRMED → done`，失败那条再领一次，不会重复发积分。

插件向 magpie 返回的标准 outcome：

| outcome | 触发条件 |
|---|---|
| `claimed` | 本次真的领到了（`credit` = 上游给的 `benefitAmount`，实测 1000） |
| `done` | 今天已签（`CONFIRMED`/`CONSUMED`，或 claim 回 `40001` 尚未到达刷新时间） |
| `ineligible` | 活动不在期、活动已下线、名额领完 |
| `inactive` | 账号未开通该权益或未实名 / 未登录 |
| `captcha` | 需要人机验证，提示到控制台手动签到 |
| `failed` | 网络/超时/签名或凭据问题（宿主 30 分钟后重试） |

## Usage 卡片字段语义（实测定论）

magpie 的 `usage()` window 字段，本插件按宿主源码逐条对齐：

| 字段 | 含义 | magpie 如何渲染 |
|---|---|---|
| `used` | **已用百分比**（0~100+，可超 100） | 直接显示为 `N%`，`>=98` 染成「spent」红条 |
| `amount` | 该窗口的**已用**绝对量 | 与 `limit` 组合成 `amount / limit` |
| `limit` | 绝对值总量（0 / 缺省 = 不设限） | 同上；`limit > 0` 才显示括号数字 |
| `unit` | 计量单位文案 | 拼在数字后（积分窗口是 `积分`，token 池是 `tokens`） |
| `aside` | `true` = 只展示，**不参与路由、不参与「用尽」判定** | 侧栏一行 |

**积分窗口的 `display`** 还会带上 「套餐到期日」与「其中 N 即将过期」（上游
`package_credit_expiring_amount`，已含在 `remain` 里，所以只写文案、不动 `used` ——
否则同一笔积分会被算两次）。**Token 池只有在积分窗口也在时才标 `aside`**：两本账里
积分才是把关的那本；Token 计费账号没有积分窗口，池子是唯一额度，标成只展示就等于
账号永不判用尽。

**踩坑记录一（0.2.2）**：`used` 被填成绝对值 `299530`，`magpie quota` 显示成 `299530%`。
受控实验（`used:50 → 50%`）定论：**`used` 是百分比**。

**踩坑记录二（0.2.3，仍在）**：`amount` 被填成**剩余**（`total_balance`），而宿主
`quotaCount()` 是按 `amount / limit` 当「已用」渲染的。于是明明只用了 21.8%，
卡片却显示 `7819948 / 10000000`——看起来像「用掉了 78%」。0.2.4 改为填已用。

**踩坑记录三（0.2.3，0.2.17 修正）**：`total_quota = 10,000,000` 是**每日免费 Token**
（官方口径：每位用户每日 1000 万 Tokens，当日 24:00 清零，**不与积分包互通**）。当年由此
得出「控制台里那一万多积分插件没有接口去读」——**这个结论是错的**：接口一直都在，只是
余额有两本账，积分那本在 `GET /snap-manager/v1/statistics/plugin`，前缀必须带
`snap-manager`（而 `/v1/ops/*` 不能带），扫候选路径时正好绕过了它。0.2.17 起两本账分开
展示：**积分**优先（那是用户真正在控制台上看到的那个数），token 池拿得到才多画一个窗口。

### 显示成「额度用尽」的真凶（0.2.4 修复）

代码里没有一处会返回「已用尽」——这个标记是 **magpie 宿主**贴上去的。

上游对每个账号有 **3 个并发会话**的上限，超了返回：

```
400 {"error_code":"TM.00001041","error_msg":"并发会话数已达上限(3个)，请关闭部分会话后重试。"}
```

这条**并发**错误里的「已达**上限**」命中了宿主 `internal/gateway/routing.go` 的
`usedUpWords` 正则（含中文词 `上限`），于是被判成 `failQuota`，账号被标「额度用尽」
并休息 15 分钟（`quotaRest`）—— 而此时额度可能一格都没少。
（0.2.23 从 magpie 的 app 二进制里直接确认了这条正则的词表：
`(?i)quota|insufficient|balance|credit|…|余额|额度|欠费|限流|频率|套餐|用量|上限`。
所以插件**任何**给宿主的文案都不该出现这些词 —— 除非它真的是额度问题。）

**证据**：宿主的路由日志里有一条 `used: 0, amount: 10000000`（额度满格）的账号
仍被标 `fail: "quota"`；某天 78 条 `TM.00001041` 中有 55 条 `rest.why = "quota"`。

**修法**：所有对话请求带上稳定的 `x-ot-session-id` / `user-session-id`（由 AK 派生，
同一账号恒定），上游就会把它们算作同一个会话，从源头避免这条错误。
会话 ID 只发给对话端点，额度/签到等接口不带。⚠️ 0.2.19 起**登录探针已换成积分账**
（`/snap-manager/v1/statistics/plugin`），不再是 opengw 的余额接口 —— 后者 2026-10-20
起固定回 `4000 invalid channel, group not found`，拿它当探针会让任何 AK/SK 都登录失败。

### 实测（2026-10-18，单账号流式并发）

`scripts/probe-session.mjs`，两轮之间留 100–120 秒让上游回收会话，避免上一轮
残留把下一轮一起带进上限：

| 并发 | 不带会话头 | 带稳定会话头 |
|---|---|---|
| 3 | ok×2 **CONCURRENCY×1** | ok×3 |
| 4 | ok×2 **CONCURRENCY×2** | ok×4 |
| 8 | ok×2 **CONCURRENCY×6** | ok×8 |
| 16 | ok×2 **CONCURRENCY×14** | ok×16 |

三点结论：
1. 上游的「3 个并发会话」是按**会话**计数 —— 不带会话头时每个请求各算一个，
   所以第 3 个之后全部 `TM.00001041`；
2. 复用同一个会话 ID 后，**会话内并发不受这个上限约束**（16 并发全过）；
3. 这也是为什么不必再把 magpie 的「并发上限」调低 —— 那个设置是另一回事。

### 其它两处顺手修掉的问题

- **静态兜底清单不再猜 context/output**：magpie 的 `limit` 是**硬上限**，
  写死 200000/32000 会真的把长上下文请求截断（上游实测 1M 上下文 / 384k 输出）。
  兜底的 `context` 留 0（= 不设限），**`output` 统一用 `MAX_OUTPUT_TOKENS`（65536）**
  —— 那是上游 `max_tokens` 的硬上限，写更大会被拒、写更小会白白截断。
  两者的真实值都由云端 `context_window` / `max_tokens` 填回（输出仍收敛到 65536）。
- **签到状态行不再刷满**：未签到时原来的 `used: 1, limit: 1` 是恰好 100%，
  虽然 `aside` 已让它不参与路由，但满格红条仍会被误读成「额度用尽」。
  现在它是纯状态行，不带 `limit`、`used` 恒为 0。

> **宿主的责任仍在**：把并发错误归类成 `failQuota` 是 magpie 的判定缺陷，
> 插件只能避开它、不能改它。0.2.23 起这条错误回的是 **429 + 不含额度词的文案**
> （宿主据此换另一个账号重试，而不是把账号歇 15 分钟）。若你用的是别的 CodeArts
> 插件，仍会遇到同样的问题。

## 对话通道（重要）

上游 `/api/v2/chat/completions` 有**两条严格区分的通道**：

| 通道 | 判定 | 附加请求头（参与签名） |
|---|---|---|
| 福利（benefit） | **不在** AgentCenter 名单里的一律按此处理 | `maas_type: benefit`、`model-id`、`model-name` |
| 老套餐（AgentCenter） | 命中 `openpangu-2.0-pro` / `openpangu-2.0-flash` / `GLM-5.2` | 无（带了反而报 unsupported model） |

> **上游是黑名单，不是白名单。** 上游 `server.py` 的判定是 `benefit = model not in AGENT_MODELS`，且 `AGENT_MODELS` 由模型缓存里 `channel == "agent"` 的项动态构建。因此**新上线的免费模型默认走 benefit 通道**。本插件的 `isBenefitChannel()` 优先采用云端判定（0.2.22 起是 `/v1/model/builtin` 的 `channel_source`，之前是 opengw 的 `channel`），无该字段时按黑名单语义回退，不会因为硬编码白名单而把新模型判错通道。

请求体为标准 OpenAI chat completions 形态（`model` / `messages` / `stream` 等），原样转发，支持流式与工具调用。

## 开发与测试

```sh
node --check index.mjs            # 语法检查
node --test tests/index.test.mjs  # 纯函数 + 钩子单测（除 authorize 会真发一次请求外不走网络，Node ≥ 18）
```

可测辅助函数经 `_internal` 导出。涉及真实上游的并发验证可跑（凭据只从环境变量读）：

```sh
CODEARTS_AK=... CODEARTS_SK=... node scripts/probe-session.mjs <模式> [并发数]
```

`<模式>`：`nosid` 只跑不带会话头、`sid` 只跑带的、`both`（默认）先 `nosid` 再
冷却 90 秒跑 `sid`。**一次只跑一种模式很重要** —— 上游按*活跃*会话计数，
上一轮的流式连接若还没被回收，会把下一轮一起带进上限（这一点踩过）。

## 与官方骨架版（0.1.0）的差异

本仓库起自一份社区骨架，修掉了三个会实际影响使用的问题：

1. **登录不可用（致命）** —— 骨架版 `authorize()` 读 `inputs.key`，而宿主从不把 key 框的值并进 `inputs`，导致 AK 永远为空、100% 登录失败。本版改为单框粘贴 `AK:SK` 并在插件内拆分，AK/SK 均经 `prompts` 进入 `inputs`。
2. **通道判定方向反了** —— 骨架版用硬编码白名单判定 benefit，与上游的黑名单语义相反，云端新模型会走错通道报 `unsupported model`。
3. **丢弃云端 `channel` 字段** —— 该字段正是上游构建 `AGENT_MODELS` 的依据；本版保留并写入运行期缓存。

此外补齐了 `ineligible` / `captcha` / `inactive` 三种签到 outcome（骨架版遇到会落到 `failed` 并每 30 分钟无意义重试）。

## 0.2.28（2026-11-16：三条都是 `USER_LOGIN`，别把报名礼当成「每日签到」）

2026-11-16 01:10 用 0.2.27 对 TQ8X 真跑，清单是：

```
#42 USER_LOGIN CONFIRMED claimable=false 2000「Skill创新赛报名礼」
#40 USER_LOGIN ELIGIBLE  claimable=true  1000「Skill创新赛每日签到礼」
#34 USER_LOGIN ELIGIBLE  claimable=true   100「每日签到领100积分」
```

`claimed` 结果对，但**报的额度是 `3100`，当天实际只进 1100**。原因在
`pickDailyCampaign`：它取「第一条 `type=USER_LOGIN`」，线上那条是报名礼 `#42`。报名礼
昨天就 CONFIRMED 了，于是本轮被当成「今日签到已完成 / +2000」，再加上 `#40` 的 1000 和
归一化后并进来的 `#34` 的 100 —— 数字是拼出来的，不是到账的。

| 改动 | 说明 |
|---|---|
| `pickDailyCampaign` 改为「同类里取 `campaignId` 最小」 | 常规签到是最早那条（`#34`，额度最低、天天有），报名礼（`#42`）与赛事签到礼（`#40`）一律走额外活动分支 |
| 类型判据仍是 `DAILY_CAMPAIGN_TYPE`，`claimable` / `status` 判据不变 | 只是同类里不再按上游下发顺序取第一条 |
| 新增 4 条测试 | 真实形态挑 `#34`、全 CONFIRMED 仍挑 `#34`（不能报 2000）、真实形态一轮领 `#40`+`#34` 且 `credit=1100`、三条全领过时 `done`/`100` 且零 POST |

实跑复核（同一份线上清单）：`pickDailyCampaign -> 34`、`pickClaimableCampaigns -> 34`、
`checkinFlow -> {"outcome":"done","credit":100,"message":"今日已签到"}`。#40 与 #34 在这轮
之前已经领到手，所以这里是 `done`；明天 00:00 之后 #40 回到 `ELIGIBLE` 就会是一次
`claimed` / `1100`。测试 255 → 259。

## 0.2.27（2026-11-15：恢复 0.2.25 / 0.2.26 —— 并补上当时没验证成的那半边）

0.2.25、0.2.26 上线当天被整批 revert（`844c6ab`），理由是「snap 网关一直 503，拿不到一次活动
清单，判据没法验证」。**那个理由是错的**：当时所有探测都拿 `plugin-providers.json` 里账号的
`key` 当 AK 用，而它只是**引用名**（`codearts`、`codearts#55h4uo` …），真 AK/SK 在
`plugin-auth.json` 的 `key` + `metadata.sk`。签出来的是 `ak="codearts"`、`sk=""`，上游对这种
签名的回应不是 401 而是：

```
HTTP 503 {"error_code":"APIG.0613","error_msg":"The IAM service is currently unavailable: system error"}
```

看着像网关故障，实际是「这个 AK 我不认识」。换成真凭据，同一条请求当场 200。

用真凭据补做的验证（账号 TQ8X，其余五个账号没碰）：

| 事实 | 证据 |
|---|---|
| 赛事礼就是一条普通活动，`campaignId=40`、`type=USER_LOGIN`、1000 积分 | `GET /v1/ops/delivery?channel=IDE` 返回 `#40 USER_LOGIN claimable=true「Skill创新赛每日签到礼」benefitAmount=1000` |
| 报名礼是 `#42`、同为 `USER_LOGIN`、2000、一次性 | 同上，`#42「Skill创新赛报名礼」` |
| 常规签到是 `#34`、同为 `USER_LOGIN`、100 | 同上 |
| 三条只能靠 `campaignId` 分 —— 按 type 认每日签到永远只领一条 | 上面三行 |
| 当天领过的活动再 claim，回 `40001「尚未到达权益刷新时间，暂时无法领取」`，映射 `done` 正确 | `POST /v1/ops/claim {campaignId:40, channel:"IDE", idempotentKey:...}` |
| claim 后 confirm 回完整记录，`claimChannel:"IDE"`、`expireAt:2026-12-26` | `POST /v1/ops/confirm {campaignId:40}` |

恢复方式：`git revert 844c6ab`，代码与 0.2.26 逐字一致（`git diff d9ff858` 为空），测试仍是 255 绿。
版本号照常往前走到 0.2.27，好让装了的宿主认得出这次更新。

## 0.2.26（2026-11-14：0.2.25 的四处收尾 —— 多活动路径的重复领取与卡住 CLAIMED）

0.2.25 落地后跑了一轮对抗式评审（3 个维度找问题、每条再由独立 agent 试图反驳，12 条
成立），修的都是**只存在于「一次领多条」这条新路径**上的问题。单条签到的旧行为一条没动。

| # | 问题 | 改法 |
|---|---|---|
| 1 | `pickClaimableCampaigns` 只按**对象身份**去重：上游若把同一条活动下发成两行（id 相同、type/文案不同），会被 claim 两次；幂等键带毫秒时间戳，两次调用未必落在同一毫秒，服务端拦不住 | 改按 `campaignId` 去重（`seen` 集合），同一 id 一轮只领一次 |
| 2 | 额外活动 `claim` 成功、`confirm` 失败时被空 `catch` 吞掉，整轮仍报 `claimed` —— 宿主只重试 `failed`，那条活动就停在 `CLAIMED`（积分已到账、状态非终态）直到第二天 | `confirm` 失败按 `checkinErrorOutcome(..., "confirm")` 判：不是「没有待确认记录」就报 `failed`，文案写明「已领取 N 积分，确认未完成」；下一轮它已不是 `ELIGIBLE`，会落进 `confirmStrays` 被补确认 |
| 3 | 额外活动 `claim` 回 `40001`（别处刚领过）时只报 `done`，不补 `confirm`；而它在 `targetIds` 里，`confirmStrays` 会跳过它 —— 若实际是 `CLAIMED` 就没人收尾 | `40001` 之后顺手补一次 `confirm`（没有待确认记录时同样回 `40001`，无副作用） |
| 4 | `mergeCheckin` 把 `inactive` 排在 `claimed`/`done` 之上：某条额外活动「未开通该权益」会把整轮结论改写成 `inactive`，当天的签到成绩被抹掉；`ineligible`（名额领完/活动下线）的说明则被直接丢掉 | 优先级改为 `failed > captcha > claimed > done > inactive > ineligible`；额外活动的 `ineligible` 文案也并进 `message`，面板上能看出它为什么没领到 |

测试 249 → 255（新增：同 id 两行只领一次、`status` 判据钉死（`claimable=true` 但 `CONFIRMED`
不领）、`confirm` 失败报 `failed`、`40001` 后补确认、`inactive` 不压过已领、`ineligible`
文案不吞）。

## 0.2.25（2026-11-14：签到不再只领一条 ——「活动福利」里其它当天可领的活动一并领）

**背景**：Skill 创新大赛（2026-11-11 → 12-05）给**报名账号**每天额外 1000 积分，入口仍然是
码道「活动福利」面板（卡片文案「Skill创新赛每日签到礼 / 每日签到领取1000积分」）。官方规则：
报名赠 2000、报名后首次开通码道再加 3000、**每日签到礼 1000/天**，积分有效期至 2026-12-26
（[帮助中心](https://support.huaweicloud.com/offers-codeartsagent/codeartsagent_offers_0008.html)、
[赛事页](https://developer.huaweicloud.com/competition/information/1300000350/html1)）。
它在接口上是**一条独立 campaign** —— 和常规每日签到同一组 `/v1/ops/*`，只是 `campaignId` /
`type` 不同。0.2.24 只按 `type=USER_LOGIN` 挑一条，所以这份每天要手工点一次。

| # | 改动 | 为什么 |
|---|---|---|
| 1 | 新增 `pickClaimableCampaigns`：每日签到（`USER_LOGIN`，回落 `campaignId=1`）排第一，其余 `status=ELIGIBLE` 且 `claimable !== false` 的活动按上游顺序一起领 | **不维护 type 白名单**：赛事礼的 type 没有公开文档，上游下次换活动名/换 id，白名单就会静默失效。服务端只在「今天确实能领」时置 `ELIGIBLE`，拿它当判据既准确又面向未来 |
| 2 | `INVITE_USER` / `STUDENT_CERTIFIED` 硬排除（`AUTO_CLAIM_DENY_TYPES`） | 这两类要真实的「好友注册 / 学生认证」事件，服务端回 `40001 该活动类型需要先通过触发接口激活`；多账号自动去领等于刷邀请，条款明令禁止。单测锁定「即使 ELIGIBLE 也不发写请求」 |
| 3 | 新增 `mergeCheckin`：**失败压过成功**；`credit` 只汇总 `claimed` / `done` 两条路径 | 宿主只对 `failed` 重试：「每日签到成功、赛事礼失败」若报 `claimed`，当天那次就再也补不上；报 `failed` 后下一轮重试时已签的走 `CONFIRMED → done`，失败那条再领一次，不会重复发 |
| 4 | 额外活动 `claim` 之后**同样**补一次 `confirm`，幂等键仍为 `claim_<id>_<毫秒>` | 与每日签到同一套状态机：少这一步会永远卡在 `CLAIMED`（积分已到账但状态不是终态） |
| 5 | 没有额外活动时 `checkinFlow` 直接返回每日签到的原结论 | 权威路径（单条签到）的 outcome / credit / message 逐字不变。既有用例里唯一按旧语义写的那条（「多条每日活动只取第一条」）本来就是这个改动的目标行为，已改写成「都领」 |

文案上额外活动只说「已领取「Skill创新赛每日签到礼」1000 积分」这类**带标题**的句子 ——
不写死在代码里的活动名会被上游改文案，标题直接取活动清单里的 `title`。

测试 241 → 249（新增：赛事礼一并领 + 积分合计、失败压过成功、已签不重复计、`claimable=false`
不硬领、邀请/学生认证不碰、`pickClaimableCampaigns` 顺序、`mergeCheckin` 逐字回归）。

## 0.2.24（2026-10-21：对比工作流跑完后的第二批 —— 配置合并、签名全序、测试可注入）

上一版（0.2.23）用的是对比工作流的**部分**结果。工作流 71 个 agent 全跑完后共 74 条发现
（23 条确证、41 条被反驳、24 条「我们更好」），其中还有三处值得动手，本版处理掉：

| # | 改动 | 为什么 |
|---|---|---|
| 1 | `config` 钩子改成**逐字段 `??=` + 合并 models** | 以前是整块 `cfg.provider.codearts ??= {…}`：用户只要手改过这个块里的任何一个字段（例如只加一个 `name`），整套默认值——**包括 `models`**——全部被跳过。而 `provider.models` 只在登录后才会跑，所以登录前这个 provider 一个模型都没有。现在是「默认目录铺底 + 用户条目覆盖」，与社区版同形 |
| 2 | 规范化查询串改成 **key → value 两段排序** | 华为云 SDK 规范要求全序。只按 key 排时，同一个 key 出现两次（`?a=2&a=1`）的顺序取决于原始书写，服务端会自己再排一遍 —— 两边算出的规范化请求不同 = `401 APIG.0301`，表现却像「AK/SK 坏了」。今天签名的 URL 都没有重复参数，所以是**潜伏** bug。顺手把「规范化 URI / 查询串」收成 `signingParts()` 一处实现，签名和测试共用，避免只改一边 |
| 3 | 插件工厂接受**注入的 `fetch`**（`mod.default({}, { fetch })`） | 宿主本来就把 runner 的 `fetch` 挂在第二参上，我们以前 `void options` 直接丢了。测试因此只能改 `globalThis.fetch`（91 处手写 try/finally）：任何一处中途抛错，stub 会漏给后面所有用例，失败看上去还像逻辑 bug。现在关键路径都走注入的 fetcher，并加了 `afterEach` 护栏：谁忘了复原，就指名道姓报出来 |

顺手修掉两处测试本身的缺陷（都是对比中「他们更好」的点）：

- **一条在真打网络的测试**：`authorize: 只靠 inputs.credential…` 没装 stub，断言却只要求
  「验证失败」——有网绿、没网也绿（最长挂到 12 秒超时），凭据流程根本没被验证。现在用注入的
  fetcher 断言它**确实用那份 AK 签了名**，另加一条「网络不通时报验证失败」。
- **一条永远为真的断言**：`a.SignedHeaders === b.SignedHeaders`，两边都没有这个属性
  （`undefined === undefined`）。改成直接断言规范化 URI，以及同一组参数换书写顺序后待签串一致。

**明确不采纳**（工作流里也确认了）：

- **`magpie.options` 做成真实配置面**：我们没有需要用户调的旋钮，凭空加一个只会增加维护面。
- **本地签到账本**（他们用它反推积分到期日）：上游 `package_credit_expiring_amount`
  直接给，读它比自己在本地记账更准。
- **额度分项画成 `aside` 窗口**：分项是总数的构成明细，画出来只会重复同一笔钱
  （README 0.2.17 那段已记录过这个坑）。
- **凭据刷新 / token 过期 401 / `accountId` 去重**：全都建立在 OAuth 临时凭证上，
  维持 AK/SK 就用不上。

测试 232 → 241 条。17 个突变（含本版新增的 5 个：查询串只排 key / 整块覆盖 config /
models 不合并 / usage 与 checkin 忽略 fetcher）全部被杀。

## 0.2.23（2026-10-21：逐条对比社区插件 `magpie-community/plugins` 的 codearts 实现后吸纳的几处）

对照 [magpie-community/plugins → packages/codearts](https://github.com/magpie-community/plugins)
（`@magpie-community/opencode-codearts-auth` 0.2.0，2264 行 / 91 条测试）读完两边的实现，
**它强在 OAuth 登录与请求内重试，本插件强在签到状态机、通道熔断与模型清单**。
本版只吸纳**验证过确实更好**的部分，其余保持原样并写明原因。

### 吸纳的 6 处

| # | 改动 | 为什么 |
|---|---|---|
| 1 | 对话体里的 `model` **剥掉 `codearts/` 前缀** | 实测 `codearts/glm-5.3` 原样发上去是 `404 InferHub.002002009.404 The model is not registered`，裸 id 才是 200（本条已直连复验：带前缀现在返回 200）。OpenCode / Cherry Studio 这类客户端都会把「provider/model」整串写进 body。顺带修好通道判定 —— 之前带前缀的 id 在 channel 表里查不到，会掉进黑名单兜底，把 agent 通道的模型误判成 benefit 通道（多带三个签名头 → 4004） |
| 2 | 额度/限流类错误改回 **429** | 宿主只按状态码 failover：以前一律 400，于是「这台额度用完、另一台空着」也不会换账号，整组直接失败。现在 `InferHub.4291.*` / `8111x` / 裸 `429` / 并发满仓全部 429 |
| 3 | 并发满仓的文案**避开「上限」** | 宿主判断「额度用尽」是对错误文案跑正则（从 app 二进制里确认，词表含 `额度\|用量\|套餐\|上限\|限流\|频率\|余额`），命中就把账号标成额度用尽、休息 15 分钟。上游原文「并发会话数已达**上限**」正好踩中，而它与额度无关 —— 改写成「并发会话数已满，请稍后重试（TM.00001041）」，错误码保留 |
| 4 | 每日免费 Token 池标 `aside`（**仅当已有积分窗口时**） | 两本账：池子见底不代表账号不能用。但 Token 计费账号没有积分窗口，那时池子是唯一额度，标成「只展示」等于账号永不判用尽 —— 所以按「有没有积分窗口」决定，不无脑标 |
| 5 | 签到 **claim 失败后复查一次活动清单** | 「被拒」≠「今天没签」：claim 可能已经写进去只是回执丢了（那时状态是 CLAIMED，补 confirm 收尾），或者刚在 IDE 里签过（CONFIRMED）。以前直接报 failed，宿主 30 分钟后再来，活动卡在 CLAIMED。复查只有一次、预算不够就不查，仍是 ELIGIBLE 才把原错误交出去 |
| 6 | 模型条目发布 `rate`（消耗系数）与 `free` | 都是宿主模型 schema 里的真实字段（`plugin-providers.json` 里存的形状可证）。`rate` 取内置清单 `credit[0].ratio_display`（实测 GLM-5.2 0.7x、openpangu-2.0-flash 0.32x、glm-5.3 0.79x、deepseek-v4.1-flash 0.18x）；`free` 只给福利通道、且**熔断中的不算**（那时它其实在扣积分）。两者互斥。顺手把 `package_credit_expiring_amount`（即将过期积分）写进积分窗口的 display |

`rate` / `free` 这两个字段不改变任何行为，只让界面显示得更准 —— 它们不影响路由。

### 明确**不**采纳的 4 处

- **并发闸门 + `maxConcurrency: 3`**：社区插件把并发压到 3 再排队。实测本插件的稳定
  `x-ot-session-id` 让 **16 路并发**全部通过（上游按**会话**记并发，我们的会话 id 由 AK
  派生、恒定），压到 3 是纯降级。
- **强制 `stream: true` 再折叠回非流式**：他们这么做是因为「只有流式才会被上游记账/出内容」。
  实测本插件非流式请求**扣 0 积分**（同一模型流式扣 0.02），保持现状对用户更省。
- **`provider.models` 失败静默返回旧清单**：他们的 `catch { return provider.models }`。
  本插件刻意上抛给宿主显示 `listError` —— 0.2.22 的 bug 正是「静默回退」造成的。
- **OAuth PKCE + DPoP 登录**：这是他们最大的体验优势（不用手贴 AK/SK），也是
  **唯一值得后续单独做**的一项：需要内嵌 `codearts.cn-north-4` 的 client id、
  DPoP 密钥对与 token 刷新，改动面远大于本版其余全部。AK/SK 路径继续保留。

另外他们有、但本插件已验证**用不上**的：agent-center `agents/detail` 取真实上下文窗口 ——
本账号该接口一律 `400 HDN.1000 "id : unknown exception"`（`agent_id` 与 `build`/`CodeAgent`
都试过），他们的 `parseAgentModel` 也因此在本账号静默失效。上下文窗口继续用
`context: 0`（不设限），不猜。

测试 216 → 232 条。14 个突变（不剥前缀 / 一律 400 / 满仓不算 429 / 不改满仓文案 /
池子永远 aside / 池子永不 aside / 不显示即将过期 / 领失败不复查 / 复查只认 done /
已知结论也复查 / free 不看熔断 / rate 读错字段 / free 也写 rate / 剥任意前缀）
逐个验证都能让测试变红。

## 0.2.22（2026-10-21：修好「重新获取模型」—— 它此前根本拿不到新模型）

用户问：以后华为更新模型，插件的「重新获取模型」能不能拿到最新列表？

**答案此前是「不能」，而且不会报错。** `provider.models` 拉的是
`opengw /api/v1/gateway/config`，而那个接口 2026-10-20 起固定回
`4000 invalid channel, group not found`；`catch` 里对这条错误**静默退回硬编码清单**。
结果就是：点一辈子刷新，看到的永远是当初写死的那几个 —— 0.2.21 补的
`glm-5.3` / `glm-5.2-sft-harmony` 正是这么被漏掉、要靠人工探测才发现。

改用 **`GET snap-access /v1/model/builtin`**（与 IDE 模型下拉同一份数据，实测 427ms、
两账号结果一致）。字段映射：

| 上游字段 | 用途 |
|---|---|
| `model_id` / `model_name` | 模型 id 与显示名 |
| `display_enabled` | **必须为 true 才发布**。两个 VL 模型是 `false` —— IDE 下拉里根本不显示，放出来只会让用户选中一个上游不认的 id |
| `enable` | `false`（停用）同样跳过 |
| `channel_source` | `codearts` → agent 通道（**不能**带福利三头，带了回 4004）；`benefit` → 福利通道 |
| `supports_images` | **不采信**。它说的是「模型本身多模态」，不是「这条通道收 magpie 的图」——0.2.13/0.2.15 实测走 magpie 的图片格式一律 406。图片能力仍只由 `VISION_MODELS`（实测过才加）决定 |

两个语义变化，都是有意的：

1. **云端清单从「叠加」改成「权威」。** 上游下架的模型必须从选择器里消失，否则
   宿主会继续轮询一个 404，而 magpie 对不带额度关键词的错误**不 failover**（整组直接失败）
   —— `RETIRED_MODELS` 就是手工补这个洞的产物，现在让云端自己说了算。用户自己加进
   配置、不归本插件管的条目仍原样保留。
2. **失败不再静默。** 缺 `builtinModels` 字段（与 `fetchCampaigns` 的 `BAD_ITEMS` 同一个坑：
   「这次没拿到」≠「确实没有」）、业务错误、网络错误，全部上抛给宿主记 `listError`，
   在提供商页显示出来。静态清单仍由配置钩子给出，所以刷新失败不会让选择器变空。

内置清单**不带** `context_window` / `max_tokens`，所以 `limit` 沿用静态兜底
（`context: 0` 不设限、`output: 65536` 参数上限），绝不拿云端数字去猜一个会截断上下文的硬上限。

测试 207 → 216 条。8 个突变（换回旧接口 / 不过滤 `display_enabled` / 改回叠加 /
采信 `supports_images` / 缺字段当空清单 / 忽略 `channel_source` / 不沿用静态 limit ×2 /
错误静默吞掉）逐个验证都能让测试变红。

## 0.2.21（2026-10-21：补上两个上游已显示的内置文本模型）

用户发现插件只列出 4 个模型。直连 `/v1/model/builtin` 后确认上游实际有 8 个：

- **6 个文本模型**里插件只列了 4 个，漏了 `glm-5.3`（GLM-5.3）和
  `glm-5.2-sft-harmony`（GLM-5.2-ArkTS-SPARK）—— 它们都是 `channel_source=codearts`
  的内置 agent 模型，不带 benefit 头直接 200，带反而 4004。
- 另 2 个是 VL 多模态（`Qwen3-VL-235B` / `kimi-k2.6-vl`），上游自己标了
  `display_enabled=false`，**不该放出来**（本插件也不支持发图）。

修法：把两个文本模型加进 `AGENT_MODELS` + `MODEL_META`（`benefit: false`），
插件清单从 4 → 6 个。补一条回归测试并做了变异验证。测试 206 → 207 条。

## 0.2.20（2026-10-21：四路审查后的修复）

对 0.2.18 做了一轮四维度审查（运行时正确性 / 健壮性 / 文档一致性 / 测试有效性），
28 条候选、对抗性核验后 21 条成立。下面是**改了代码**的那些：

| 问题 | 影响 | 修法 |
|---|---|---|
| `loader.fetch` 把调用方的 `content-length` 原样转发 | body 被 `normalizeChatBody` 改写过，长度对不上时 undici 挂到超时（实测可复现） | 发请求前删掉 `content-length` / `transfer-encoding` / `content-encoding`，按实际 body 重算 |
| 签到链每个请求各拿一份 6s，401 还要再发一次 | 最坏 3 × 12s = 36s，越过宿主 20s → 用户看到「签到失败」而积分已到账 | `snapEnvelope` 支持 `deadline`，重发按**剩余**时间算；`checkinFlow` 全链共用一条 17s deadline |
| 积分窗口把「套餐名 · 到期日」写进 `aside` | 宿主的 `aside` 是布尔（`aside: !!w.aside`）：文案丢失，且把这个**唯一**额度窗口标成「不参与用尽判定」 | 并进 `display`，`aside` 不再出现 |
| 积分 `remain` 没夹取 | `display` / `balance` 会画出「12510 / 12500」「倒欠」 | 新增 `clampRemain`，display 与 balance 都用它 |
| `delivery` 缺 `items` 被当成「没有活动」 | 后端抖一次 → `ineligible`（终局）→ 当天不再重试 | `items` 不是数组时抛错 → `failed`（可重试）；只有空数组才是 `ineligible` |
| 先 `slice` 再 `redact` | AK 若跨在截断处，半截漏进日志 | 改成先脱敏再 `shorten` |
| 对话端点把上游 `error_msg` 原样写进 400 | 上游会回显 Access Key | `errorResponse` 接受 `prepare` 脱敏器，四条出口统一过 `redact` |

**补的回归测试**（193 → 206）：预算见底不再补确认、delivery 缺 items 判 failed、
`content-length` 必须删、福利流式首帧必须原样交回、云端 `channel:"agent"` 经
provider.models → loader 的端到端链路、签到金额取自 claim 响应、provider.models
是叠加不是替换、`snapEnvelope` 的 deadline 重发、积分 remain 夹取。
其中 6 条都做了**变异验证**（把实现改坏 → 测试确实会红）。

**文档对齐**：三处与代码相反的表述已改（未知模型是显式 `image:false` 而非「没说」、
静态兜底 `output` 是 65536 而非 0、登录探针已换成积分账），并修正一个失效锚点。

## 0.2.19（2026-10-21：修掉「老凭据无法重新登录」）

**问题**：`authorize` 用 `GET opengw /api/v1/user/tokens/balance` 当 AK/SK 探针。该通道
2026-10-20 起固定回 `4000 invalid channel, group not found`，于是**任何** AK/SK 都会得到
「AK/SK 验证失败」—— 老用户重新登录、或换机器重装时会被挡在门外，而报错内容跟凭据毫无关系。

> 为什么一直没发现：插件是**已登录**状态，`authorize` 只在新增/重新登录时才走。这次复查
> 用两个真实账号各跑了一遍才暴露。

**修法**：探针改打积分账 `GET snap-manager /snap-manager/v1/statistics/plugin`（这条一直活着，
而且正是签到攒积分的那本账）。只有**整条通道被判定下线**（`gatewayRetired`）时才回退到旧的
余额接口；签名错（401）直接报，不换接口瞎试。

实测：两个真实账号均 `type: "success"`；伪造 AK 仍是 `401 APIG.0301 the access key … is not found`
（且已脱敏）。测试 195 条。

## 0.2.18（2026-10-21：确认免费 Token 池已结束，文档对齐）

起因是用户追问「每日免费池还在吗」。文档与注释按官方结论改写；随后复查又修掉一个**登录**上的真问题（见下），代码因此有一处改动。

**结论：2026-10-20 官方已结束，不是接口搬家。** 证据见上文
[每日免费 Token 池：官方确认已于 2026-10-20 结束](#每日免费-token-池官方确认已于-2026-10-20-结束)：

- 华为云开发者论坛活动帖的「温馨提醒」原文写明 **2026 年 10 月 20 日结束**；
- 2026-10-20 发布的官方《活动》PDF（文档版本 01）目录里已**整篇移除**《限时领取Tokens》，全文 0 次 Token；
- 帮助中心 `llms.txt` 的「活动」索引同步删掉了该篇，直连返回站点 404；
- 实测两账号：`opengw` 的 `/user/tokens/balance`、`/gateway/config` 仍是 `200 + 4000 invalid channel, group not found`
  （不带鉴权是 `401 APIG.0301`，路由与鉴权都在，**是后端那个 channel 分组没了**）。

**唯一容易看错的地方**：`activity.huaweicloud.com/codearts_agent.html` 还挂着「每日 1,000 万免费 Token」，
但那是 **2026-09-02 的缓存版本**、从未写结束日期 —— 营销页没下架，不代表活动还在。

**替代品是积分**，四个免费来源都有明确有效期（签到 1000/30 天、注册 4000/30 天、
学生认证 4000/90 天、邀请 1000+6000/1 个月），活动多在 2026-12-31 00:00 截止；
体验版套餐每月 500 积分且用尽后不可买积分包。README 的能力表与账本表已按此改写。

## 0.2.17（2026-10-21：签到/余额搬回 snap 侧，两本账分开展示）

**起因**：用户指出「每日签到领 1000 积分一直都在，我账户积分余额 12000 多」——0.2.16
把 opengw 福利网关下线当成了「签到活动结束」，结论完全错了。

**根因：码道有两本互不相通的账，插件把 token 池当成了积分。**

| 账 | 接口 | 前缀 | 实测数值 |
|---|---|---|---|
| **积分账** | `GET /snap-manager/v1/statistics/plugin` | **必须带** `snap-manager` | 12500 总额 / 12162.78 剩余 |
| 每日 token 池 | `GET opengw /api/v1/user/tokens/balance` | —— | 2026-10-20 起 `4000 invalid channel, group not found` |

**实测（本机两账号，2026-10-21）**：

| 请求 | 结果 |
|---|---|
| `GET /snap-manager/v1/statistics/plugin`（头 `agent-type: PromptCenter`） | **200**，`metrics[]` 里 `usageTotalPackageCredit` = 12500 / 已用 337.22 / **剩 12162.78**，另有 `usageBasicPackageCredit` 500、`usageBonusPackageCredit` 12000 两个分项；`end_date` 2026-11-12 是**套餐到期日**（积分用不完作废） |
| `GET /snap-manager/v1/current/user` | 200，`domain_name: xi930214890` |
| `GET /v1/ops/delivery?channel=IDE` | **200**，`campaignId:1 "每日签到领1000积分"` type `USER_LOGIN`，账号 A `status:CONFIRMED`（今天已签）、账号 B `status:ELIGIBLE` `claimable:true` `pendingTotalAmount:1000`（今天还没签） |
| 同路径**不带** `snap-manager`（`/v1/statistics/plugin`、`/v1/current/user`） | 404 `APIG.0101 The API does not exist or has not been published` |
| `/v1/ops/*` **带上** `snap-manager` | 同上 404（两套前缀方向相反） |
| 可选头写成大写 `Agent-Type` 且不入签名 | 401 `APIG.0301 verify ak sk signature fail`；小写 `agent-type` **入签名或不发**都能过 |
| `POST /v1/ops/claim {campaignId:987654, channel:"IDE", idempotentKey:…}` | 200 `{"code":40401,"message":"运营事件不存在: 987654"}` —— 形状对，业务上不存在 |
| 同请求**不带** `channel` | 400 `PROMPTCENTER.00000001 "channel : 参数无效"` —— `channel` 是必填 body 字段 |
| `POST /v1/ops/confirm {campaignId:987654}` | 200 `{"code":40001,"message":"该活动没有可确认的权益记录"}` |

**修法**：

1. **签到改为 snap 侧三步**：`GET /v1/ops/delivery?channel=IDE` 预检 → 按四态决动作
   （`ELIGIBLE` claim、`CLAIMED` 只补 confirm、`CONFIRMED`/`CONSUMED` 不动、`null` 不在期）
   → `POST /v1/ops/claim` → 服务端要求时 `POST /v1/ops/confirm`。`credit` 报上游给的
   `benefitAmount`（1000），不再是「不编造所以不报」。
2. **顺带补确认**其它卡在 `CLAIMED` 的活动（新用户注册 4000 积分是 `AUTO_GRANT`，发放后
   停在 CLAIMED 等确认）。claim 时积分即到账，confirm 只推进状态 —— 不会多发也不会少发。
3. **`auth.usage` 改读积分账**：窗口 `积分`，`amount/limit` = 已用/总额，`aside` 写
   「体验版 · 到期 2026-11-12」。token 池降级为**可选**窗口（拿得到才画），两本账不折算、
   不混进一个数字里。
4. **新增 `snapEnvelope`**：认两种信封（`/v1/ops/*` 是 `{code,message,data}`，统计接口是
   **裸对象**），把 APIG 的 `error_code` 与业务 `code` 都带成 `errorCode` 抛出去；
   401 `APIG.0301` 时去掉 `agent-type` 可选头自动重发一次。
5. **`checkinOutcome` → `checkinPlan` + `checkinErrorOutcome`**（都是纯函数，写请求由
   `checkinFlow` 按 action 发起）：业务码走 HTTP 200，所以判定看 `code`——
   `40001` 按 `done`（今天这轮已领）、`4006`/`40401` → `ineligible`、`APIG.0602` 提示重新登录。
   **`40001` 是同一个码两种含义**，按 claim/confirm 分开判（claim 那侧是「未到刷新时间」，
   confirm 那侧是「没有待确认记录」）；confirm 的其它错误报 `failed` 让宿主下一轮补，
   否则状态会卡在 CLAIMED 而没人再试。
6. `claimToday` / `claimStatus` 两个 opengw 函数从签到路径上摘掉（`fetchBalance` 仍保留，
   喂 token 池那个可选窗口）。

**对抗式复核（4 个维度独立找茬 + 逐条反驳）修掉的几处**：

- **不再拿 `data.id` 猜「要不要 confirm」**：领到之后**一律**补一次 confirm，失败就忽略
  （没有待确认记录时上游回 40001，属正常）。原写法把 `id` 当唯一依据，字段缺失时活动就
  卡在 CLAIMED（积分已到账但状态非终态）。
- **活动号必须是正整数**：`campaignId` 为 `undefined` 时 `JSON.stringify` 会把那个键整个
  丢掉，`null` 时会发出 `{"campaignId":null}` —— 两种都是我们自己造的畸形写请求。
  `usableCampaignId()` 在 `pickDailyCampaign` 与 `opsClaim`/`opsConfirm` 三层都挡。
- **积分窗口也做夹取**：上游退积分/统计回滚会给负已用或「剩余 > 总额」，不夹的话宿主
  会画成 `-0.1%` 和倒欠（token 池那段本来就有这个防守，新路径漏了）。
- **预算**：`SNAP_TIMEOUT_MS = 6s`（实测这一侧 p50 40ms、最慢 1.4s），usage 的两本账**并行**
  取，签到内部 17s 预算用完就不再「顺手补确认」—— 宿主给钩子只有 20s，原来的
  12s × 3 串行最坏 36s，会先被宿主放弃。

**实测（0.2.17 通过 magpie 网关）**：`auth.usage` 返回
`balance: 12162.8 积分`、窗口 `{"name":"积分","used":2.7,"amount":337.2,"limit":12500,"aside":"体验版 · 到期 2026-11-12"}`；
第二个账号 `7475.7 积分`（到期 2026-11-17）。`magpie accounts checkin codearts` 实跑：

```
✓ CodeArts 码道 (Huawei) API key …1XCY checked in today +1000
✓ CodeArts 码道 (Huawei) API key …BJ0C checked in today +1000 · already
```

第二个账号余额 7475.7 → **8475.7**（额度上限 7500 → 8500），`plugin-checkin.json` 记
`outcome: claimed, credit: 1000`。测试 193 条。

## 0.2.16（2026-10-20 晚：上游把福利通道摘了）

**现象**：所有福利模型（`deepseek-v4.1-flash` / `deepseek-v4-pro-0813` /
`glm-5.3-flash` / `deepseek-v4-flash-0731`）突然 400：

```
{"code":"InferHub.4004.200","message":"CodeArts 码道 (Huawei): benefit not found", …}
```

**根因**（直连实测，两个账号四模型全复现）：上游把「限时福利」分组整个下线了。

| 请求 | 结果 |
|---|---|
| 带 `maas_type: benefit` + `model-id` + `model-name`（三个头参与签名） | **四个福利模型全部** `4004 benefit not found` |
| 不带这三个头 | `deepseek-v4.1-flash` 正常推理（非流式 / 流式 / 带工具 / `max_tokens=65536` 全 200）；其余三个回 `InferHub.002002009.404 model is not registered` |
| `opengw` 的 `/gateway/config`、`/user/tokens/balance`、`/benefit/claim` | 一律 `4000 invalid channel, group not found`（权益网关本身下线，签到与余额一并失效） |

**修法**：

- 撞到 `benefit not found`（非流式 `4004`、流式首帧 `InferHub.4004.200`）就**去掉那三个头重发一次**（同一 body，签名随头重算）。普通通道能跑就用它；跑不了（`model is not registered`）就把「福利没了」这条可行动的错误报给调用方，而不是把两个错误都糊掉。
- 加 `benefitDown` 熔断表（按 **账号+模型**，10 分钟）：撞过一次之后 TTL 内直接走普通通道，不再每次先撞一次白花一倍延迟；TTL 过后自动重试福利通道，活动恢复后能自己切回去。
- `auth.checkin`：`invalid channel / group not found` → `ineligible`（不是 `failed`），否则宿主每 30 分钟重试一次必死的请求；`usage` 卡片给出可读原因。
- **退役模型**（`RETIRED_MODELS`）：`deepseek-v4-pro-0813` / `glm-5.3-flash` / `deepseek-v4-flash-0731` 福利头没了之后，不带头的普通通道回 `404 model is not registered` —— **两条通道都不通**。它们仍留在清单里的话，magpie 轮询到就得到一个不带额度关键词的 400，而 magpie 对这种 400 **不 failover**（实测 `group/auto-deepseek-v4-pro` 4 次挂 1 次）。所以从清单里摘掉，云端清单里出现时也同样过滤。
- 名单钩子在「权益网关永久下线」时**静默退回静态清单**，不再每次刷新都刷一条 `listError`；网络类临时错误仍照旧上抛。

**同时修掉的两个流式缺陷**（都不是这次引入的，是压测时才暴露）：

| # | 问题 | 修法 |
|---|---|---|
| ㉘ | `streamWithErrorEvents` 的 `pull()` 在下游缓冲区里**还没有完整一行**时直接返回。上游把 `data:` 和后面的内容分成两个 chunk 时（实测很常见），这一轮什么都没入队就返回 → Node 的 `ReadableStream` 在 `pull` 空手而归后**不会再调用 `pull`**，而客户端的那次 read 永远挂着：**20 次压测挂 3~4 次**，表现是「回答永远不结束」（0.2.15 也有，只是此前没压测到） | `pull` 里循环读到**至少一整行**才返回；`done`/出错时置 `closed`，避免重复收尾 |
| ㉙ | 用 `res.clone()` 窥探首帧会 tee 上游流：取消窥探那一支时另一支一起卡死（实测 `reader.cancel()` 永不返回） | 窥探只用**一个** reader，判定完把「已读字节 + reader + 还没回来的那次 read」一并交给转发层，全程只有一层流 |

测试 140 条。

## 0.2.4 – 0.2.15（本 fork）

在 0.2.3 基础上的改动，逐条都有单测覆盖：

| # | 问题 | 修法 |
|---|---|---|
| ① | 不带 `x-ot-session-id`，撞上游「每账号 3 个并发会话」上限 → `TM.00001041` → 被 magpie 判成**额度用尽**并休息 15 分钟 | 所有对话请求带稳定会话 ID（由 AK 派生） |
| ② | `amount` 填的是**剩余**，宿主当**已用**渲染 → 「只用了 21.8%」显示成 `7819948 / 10000000` | `amount` 改填已用 |
| ③ | 窗口把每日免费 **Token** 标成「积分」，与控制台积分是两种货币 | 改名「每日免费 Token」、`unit: "tokens"` |
| ④ | 静态兜底的 `context: 200000 / output: 32000` 是猜的，而 `limit` 是**硬上限**，会截断长上下文 | 兜底一律 0（不设限），真实值取云端 |
| ⑤ | 签到窗口未签到时 `used: 1 / limit: 1` = 恰好 100%，满格红条像「用尽」 | 改成不带 `limit` 的纯状态行 |
| ⑥ | 天界按**机器本地时区**算，机器不在东八区时「今日已签」判定差一天 | 固定按 UTC+8（上游 24:00 清零） |
| ⑦ | loader 里 `init.body` 非字符串时被 `String()` 成 `"[object Object]"`，签名与实际 body 不一致；`Request` 对象的 method/body 被忽略；调用方的 `accept: text/event-stream` 等头被丢弃 | 按实际 URL/方法/body 签名，保留调用方其它头，非本 provider 地址原样转发 |
| ⑧ | 云端 `channel` 缓存跨账号串用 | 改为**按账号**分层缓存（`AK → modelId → channel`），只替换本账号那一层，键统一小写 |
| ⑨ | **对话端点少一段 `/api/v2`**：宿主 `pluginFetch` 用 `baseURL + TrimPrefix("/v1/chat/completions","/v1")` 拼地址，`baseURL` 只写主机名就会打到 `…/chat/completions`，上游返回 `APIG.0101 The API does not exist or has not been published` | `baseURL` / `config.api` 都改为 **base** `…/api/v2`；loader 另加 `resolveTarget()` 兜底，来地址只有 `…/chat/completions` 时补回 `/api/v2` |
| ⑩ | 同主机判断用 `startsWith`：`https://…myhuaweicloud.com.evil.example/` 会被当成自家地址，**AK/SK 签名外泄** | 改用 `new URL().origin` 精确比较 |
| ⑪ | 宿主给插件读的 `x-magpie-work-dir` / `x-magpie-work-git`（工作目录、仓库地址）被原样转给上游厂商 | loader 转发前显式删除；不依赖宿主自己擦 |
| ⑫ | 探针脚本打印 AK 首尾各 4 位（仍是凭据片段） | 改用不可逆指纹 |
| ⑬ | 模型清单拉取失败被 `catch` 吞成空数组 → 缓存被清空、静默退回静态清单，提供商页也不报错 | 拉取失败**不清缓存、向上抛**，由宿主记 `listError` 显示出来 |
| ⑭ | 上游 `models[]` 里有 `null` / 非对象元素时读 `.model_id` 抛错，**整份清单作废** | 逐项过滤非对象元素 |
| ⑮ | 签到 POST 成功后回读状态失败 → 被判成 `ineligible`；宿主把非 `failed` 的 outcome 当作「今天已结算」，**当天再也不重试** | 回读失败报 `failed`（30 分钟后由宿主重试确认）；只有「回读成功且时间戳确实没推进」才判 `ineligible` |
| ⑯ | 把云端 `max_tokens`（393216 / 384000）直接发布成 `limit.output`，而上游**参数**上限是 65536：客户端照着要 393216 → 上游 400 `RANGE_VALIDATOR` → magpie 包成 **HTTP 200 的空流**，看起来「成功但没内容」 | 新增 `MAX_OUTPUT_TOKENS = 65536`（实测值，非猜测），云端值与静态兜底都收敛到它 |
| ⑰ | 签到只看 POST 之后那次 GET：POST 自己带回的 `create_time` 被丢弃，GET 若返回 200 但没有 `result` 就判成**终局 `ineligible`**（宿主当天不再重试、UI 显示「不参与活动」，而积分其实已到账） | POST 的返回体作为第一手证据；GET 仅作回退；两者都拿不到时间戳时报 `failed`（可重试） |
| ⑱ | 上游错误体会**回显 Access Key**（`the access key LTAI5t… is malformed`），而这条消息会进登录失败提示、提供商页 `listError` 与 magpie 日志 | 新增 `redact()`，所有错误路径出站前把 AK/SK 换成 `***`；原因（malformed / 业务码）保留 |
| ⑲ | 宿主只在**路由组内**按成员上限收敛 `max_tokens`，组外只有用户手设「Max output」才下降。所以裸模型 `codearts/x` 收到 393216 时上游照旧 400 → 200 空流 | loader 在**签名前**把 `max_tokens` / `max_completion_tokens` / `max_output_tokens` 收敛到 65536，签名对应改写后的 body |
| ⑳ | 请求体**不带 `stream` 字段**时，上游默认按 **SSE** 应答；而 SSE 里的错误是 `{"error_code","error_msg"}`，magpie 嗅探器只认 OpenAI 的 `{"error"}`，于是「模型不存在」「参数非法」全被吞成 **HTTP 200 + `content:null` + 0 tokens**，客户端看到的是「成功但没有回答」 | loader 在签名前补 `stream: false`（OpenAI 语义里缺省就是 false）；已经写了 `stream` 的请求一律不动，避免破坏 magpie 的流式翻译路径 |
| ㉑ | 即使带了 `stream: false`，`unsupported model` 这类错误上游仍返回 **HTTP 200 + `error_code`**（实测），同样会被当成空回答 | loader 看响应：JSON 200 里认出 `error_code` → 改成 **400 + OpenAI 错误形态**；流式则窥探首事件，是错误就整条改 400，途中的错误事件改写成 `{"error":…}`（magpie 认这个）。正常流**逐字节透传**（有单测保证） |
| ㉒ | 宿主 `save()` 的实现是 `md = { ...inputs, ...result.metadata }`，prompt 收集的原始 `AK:SK` 组合串会落到 `metadata.credential`，与 `key`、`metadata.sk` **重复三份**明文凭据 | `authorize` 返回 `metadata: { sk, credential: "" }` 覆盖掉它（同名键、result 优先合并） |
| ㉓ | `usage()` 的 `catch` 引用了 `try` 块内的 `const ak/sk`：凭据不完整时 `creds()` 抛错 → catch 再抛 `ReferenceError`，宿主拿到异常而非「额度查询失败」 | `ak/sk` 提到 `try` 外声明，catch 照常脱敏并返回 error |
| ㉔ | 流式窥探若直接 `await reader.read()`：上游长思考时可能数秒不发一个字节，宿主就一直拿不到响应头（只判时间戳是拦不住的） | 窥探与 3 秒定时器竞速；超时放弃窥探，把那次**未完成**的 read 交给后续转发，一个字节都不丢 |

| ㉕ | 插件从不声明模型收不收图，magpie 只能记成**「没说」**（`imageSaid:false`）→ 带图请求照样被发给空文本成员，上游 406 `The request model is not multimodal`、账号被 backoff 60 秒（额度一个 token 没动，所以卡片照旧满格） | 给每个模型**明确**声明收不收图：配置钩子路径写 `modalities`、`provider.models` 钩子路径写 `capabilities` —— 宿主对这两条路的处理**不同**，写错会被静默丢掉 |
| ㉖ | 云端路径把「明确说不收图」写成了 `capabilities: { input: { text: true } }` —— **省掉值为 `false` 的键**。而宿主的 `imageSaid` 判的是 `typeof m.capabilities?.input?.image === "boolean"`，`undefined` 不是布尔 → 又退回「没说」，等于㉕白修（配置钩子那 3 个模型是对的，只有云端那 4 个没生效） | `capabilitiesField()` 照抄宿主自己的 `modalities()`：**每个模态键都在、值都是布尔**。补一条断言 `typeof input.image === "boolean"` 的单测钉死 —— 这条断言就是原来缺的那一条 |
| ㉗ | **㉕㉖ 的方向整体判错了**：探针绕过了插件自己的通道判定（benefit 通道要 `maas_type: benefit` + `model-id`/`model-name` 三个头并参与签名），于是把「模型未注册」的 404 和「格式不对」的 406 误读成能力差异，给 `deepseek-v4-pro-0813` 标了 `image: true` —— 等于**请宿主把图片发给一个必然 406 的模型** | 用正确通道头重测：codearts **全线不收图**。改为默认全 `false`，例外走 `VISION_MODELS` 名单（当前为空）。清单里没有的模型也明确声明 `false`（原来是「不写键」，会被照发图片） |

测试从 45 条增到 129 条，覆盖上述每一条以及「`used` 永不为 NaN」「空响应不抛错」
「余额字段为 0 不被 `||` 吞掉」等边界。

### 图片能力（0.2.15 定论：codearts 全线不收图）

**结论：codearts 没有任何模型能通过 magpie 的图片格式收图**，所以插件给每一个模型
（包括云端新上、清单里没有的）都**明确声明** `image: false`。这样 magpie 在带图请求里
会跳过 codearts，改派给路由组里能看图的成员（workbuddy / loomy / qoder 等），
你最初遇到的 406 和随之而来的 60 秒 backoff 就不会再出现。

**三个独立证据**（2026-10-20）：

1. **直连实测**（同一端点、同一 benefit 通道头，只改有没有图）：

   | 请求 | 结果 |
   |---|---|
   | `deepseek-v4-pro-0813` 纯文本 | **200** ✓（说明端点与头都对） |
   | `deepseek-v4-pro-0813` 带图 | **406** `InferHub.001001020.406 The request model is not multimodal` |
   | `deepseek-v4.1-flash` 带图 | 406 |
   | `glm-5.3-flash` 带图 | 406 |

   试过 OpenAI 的 `image_url`(data URI / 裸 base64)、`input_image`、`image`、
   `source{base64}` 等多种形状，以及 64×64 纯色图与 512×512、256×256 噪声图，
   **没有一种被接受**。
2. **AgentCenter**（`/v1/agent-center/agents/detail`，老套餐通道）**确实提供
   `supports_images` 字段** —— 该账号下 5 个模型（`GLM-5.2` / `glm-5.2-sft-harmony` /
   `openpangu-2.0-pro` / `openpangu-2.0-flash` / `glm-5.3`）**全是 `false`**。
3. **免费额度网关**（`/api/v1/gateway/config`，0.2.22 之前本插件用的那条）**不含任何能力信息** ——
   只有 `model_id` / `model_name` / `context_window` / `max_tokens` / `sort` 五个字段；
   社区参考实现 codearts2api 对这条通道同样硬编码 `supports_images: False`。
   现在改用的 `/v1/model/builtin` **有** `supports_images`，但**不采信**（理由见 0.2.22 节）。

⚠️ **凌晨日志里 `deepseek-v4-pro-0813`「成功服务 18 次带图请求」是假象**：那是第 30 轮的
长对话，图片出现在早前轮次，宿主已用「识图模型转文字描述」把原图换成了文字，模型收到
的是纯文本所以 200。不要去信「它接过带图请求且成功」这种二手证据 ——
**判定能力必须自己直连发一张图，并且要有纯文本对照**。

**为什么要声明成 `false` 而不是留空**：宿主 `internal/plugin/host.js` 把能力读成三态 ——

```js
image:     !!m.capabilities?.input?.image,                     // 会不会看图
imageSaid: typeof m.capabilities?.input?.image === "boolean",  // 厂商有没有说
```

| 怎么写 | 宿主读出 | 语义 | 带图请求 |
|---|---|---|---|
| 一个键都不写 | `image:false, imageSaid:false` | **没说** | 照发（会撞 406） |
| `input.image = false` | `image:false, imageSaid:true` | **明确说不收** | **跳过** ✓ |
| `input.image = true` | `image:true, imageSaid:true` | 收图 | 可以派给它 |

实测证据：同一个 `raccoon/sn-deepseek-v4-1-flash`（`image:false, imageSaid:true`）一天里
纯文本请求被尝试 160 次、**带图请求 0 次**；而「没说」的 codearts 被尝试了 20 次，
里面就有那两次 406。**`imageSaid` 要的是真的布尔，所以值为 `false` 的键不能省。**

⚠️ **两条路径写的字段不一样，这是最容易踩的坑**（都有单测盯着）：

| 产出模型的地方 | 走宿主的哪条路 | 要写的字段 |
|---|---|---|
| `codeartsModels()`（配置钩子） | 配置模型合并循环 —— 宿主**自己**用 `modalities` 重建 `capabilities`，模型对象里原生的 `capabilities` 键反而不被采纳 | `modalities: { input: [...], output: [...] }` |
| `provider.models` 钩子的云端清单 | 返回值被**原样采用**（`{ ...m, id, providerID }`），**不做**任何 `modalities` 转换 | `capabilities: { input: {…}, output: {…} }`，照抄宿主的 `modalities()` |

「照抄宿主的 `modalities()`」的意思是**五个模态键（`text/image/audio/video/pdf`）一个不落、
值全是布尔**。0.2.13 在云端路径上写成了 `{ text: true }`，少了 `image: false`，
于是一路静默失效到线上才被发现（㉖）。

**将来华为真支持了怎么办**：把模型 id 加进 `VISION_MODELS`（`index.mjs` 里那个集合），
两条路径会自动把它声明成 `image: true`。加之前**必须直连实测过**：同一端点、同一通道头、
只改有没有图，且**纯文本对照必须是 200**（否则你连端点选错了都不知道 —— ㉗ 就是这么翻车的）。

**维护提示**：`image` 和 `context: 0`、`MAX_OUTPUT_TOKENS` 一样是**实测值不是猜的** ——
上游模型能力变了（或新模型进清单）要跟着改。表里查不到的模型按 **`image: false`**
处理 —— 这是 0.2.15 的定论：magpie 把「没说」当成「能收图」照发，上游回 406，
所以这里宁可显式声明不收图（用户想发图时能在模型列表里一眼看出来），
也不留空让对方猜。要放开某个模型，把它加进 `VISION_MODELS`。

### 第四轮实测（2026-10-19）

工具调用（流式 / 非流式）、5 万 token 长上下文、`max_tokens=1` 截断、错误分类、
两个账号的额度换算、七个模型的通道判定全部通过；上面 ⑳㉑㉒㉓ 就是这轮挖出来的。

修完后又复测了一轮（0.2.11）：8 并发流式 / 8 并发非流式全 200、流式工具调用
`{"city":"北京"}` 能正确拼回、未知模型与空 messages 在**非流式**下也如实返回 400、
Anthropic 协议（`/v1/messages`，流式与非流式）翻译路径不受影响。⑳ 修好后，
「思考型模型 + 小 `max_tokens` 时正文为空」仍然存在 —— 直连上游同样如此
（`max_tokens=1500` 时 2817 reasoning / 34 content），是模型把预算花在思考上，
不是插件缺陷；给足 `max_tokens`（实测 3000）即正常出正文。

> **为什么要改 `baseURL` 而不是在 fetch 里硬编码端点**：0.2.3 的 `fetch` 无视宿主给的
> 地址、直接打 `SNAP_HOST + /api/v2/chat/completions`，看着能用，但它同时把宿主的
> 路由语义（`plugin://<id>/v1`)绕开了：任何非对话路径、任何宿主拼法变更都会出错，
> 而且 `config.api` 里那条完整端点一旦被宿主当基址用，就会拼成
> `…/chat/completions/chat/completions`。现在的写法是「base 交给宿主拼、插件只做
> 签名与兜底补正」，两条路径都对。

## 致谢与免责声明

本插件的协议实现基于社区开源逆向成果（MIT）：

- [codearts2api](https://cnb.cool/itq5/codearts2api)（Go，多账号 OpenAI 兼容代理，签到/登录/额度架构）
- [Johnsheng1/codearts2api](https://github.com/Johnsheng1/codearts2api)（Python，`benefit.py` 签到实现与签名算法）

在此致谢。本项目为**非官方**社区插件，与华为云 / CodeArts 无任何关联；使用本插件产生的账号风险（含违反上游服务条款的限制）由使用者自行承担；上游协议变更可能导致插件随时失效。

本 fork（`xiyingruyi/magpie-codearts-auth`）同样以 MIT 发布，保留原作者署名。

## License

MIT
