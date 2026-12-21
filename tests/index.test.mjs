import { test, afterEach } from "node:test";
import assert from "node:assert/strict";
import { createHash, createHmac } from "node:crypto";
import { readFileSync } from "node:fs";

const mod = await import("../index.mjs");
const {
  rfc3986, sdkSignedHeaders, envelope, snapEnvelope, creds, parseCredential, num, round1,
  checkinPlan, checkinErrorOutcome, checkinFlow, pickClaimableCampaigns, mergeCheckin,
  fetchCredits, fetchCampaigns, opsClaim, opsConfirm, pickDailyCampaign, usableCampaignId,
  startOfTodayMs, isBenefitChannel, codeartsModels, redact, clampChatBody,
  outputLimit, MAX_OUTPUT_TOKENS, normalizeChatBody,
  upstreamError, normalizeChatResponse, PEEK_MS,
  upstreamSessionId, sessionHeaders, CN_OFFSET_MS,
  channelCache, channelTable, MODEL_META, VISION_MODELS, AGENT_MODELS, RETIRED_MODELS, modelRetired,
  benefitBroken, markBenefitBroken, benefitGone, gatewayRetired, benefitDown, BENEFIT_DOWN_MS,
  modalitiesField, capabilitiesField, imageCapable, signingParts,
  errorResponse, errorStatus, SESSION_LIMIT_CODE, creditRate, bareModelId,
  SNAP_HOST, CHAT_PATH, OPENGW_HOST,
  STATS_PATH, OPS_DELIVERY_PATH, OPS_CHANNEL, AGENT_TYPE_HEADER, BUILTIN_MODELS_PATH,
  fetchAccountIdentity, parsePrincipalUrn, maskPhone, maskEmail, isOpaqueAccountName, pickAccountLabel, identityCache,
  STS_HOST, STS_CALLER_IDENTITY_PATH, IAM_HOST,
  CHAT_USER_AGENT, REASONING_LEVELS, reasoningLevelsOf, reasoningVariants,
  TOOL_NAME_LIMIT, cutToolName, shortenToolNames, restoreToolNames, restoreToolNamesInStream,
  prepareChatBody, normalizeStop, completionFromChunks, createConcurrencyGate,
  queueInfoOf, TRACE_QUEUE_URL, FALLBACK_HEADER, vendorDate,
} = mod._internal;

/**
 * 🔴 全局 fetch 的护栏：每个用例结束后核对它被复原了。
 *
 * 以前 91 处直接改 `globalThis.fetch`，靠手写 try/finally 复原 —— 只要有一个用例
 * 在赋值与 finally 之间抛错（或忘了写 finally），stub 就会漏给后面所有用例，
 * 那种失败看上去像逻辑 bug，排查成本极高。这条 afterEach 把「漏了」变成一条
 * 指名道姓的失败。新写的用例优先用 `mod.default({}, { fetch })` 注入（见 0.2.24）。
 */
const REAL_FETCH = globalThis.fetch;
afterEach(() => {
  assert.equal(globalThis.fetch, REAL_FETCH, "上一个用例没有把 globalThis.fetch 复原");
});

const AK = "LTAI5tABCDEFGHIJKLMN";
const SK = "y8QwERtyuiopASDfghjKLzxcvbnm1234567890Ab";

/** 造一个带凭据的插件实例。 */
const pluginWith = () => mod.default({}, {});

/** 用给定的 fetch 实现跑一次 usage()。 */
async function usageWith(respond, ak = AK, sk = SK) {
  const plugin = await pluginWith();
  const real = globalThis.fetch;
  globalThis.fetch = respond;
  try {
    // 🔴 用传入的 sk，不要写死模块常量：写死时 `usageWith(r, "AK2", "SK2")` 会拿
    //    AK2 配第一账号的 SK，签名自然错，而测试看起来「过了」。
    return await plugin.auth.usage(async () => ({ type: "api", key: ak, metadata: { sk } }));
  } finally {
    globalThis.fetch = real;
  }
}

/** 默认应答：余额 + 签到。 */
const balanceResponder = (balance, claimTimeMs = Date.now()) => async (url) =>
  String(url).includes("tokens/balance")
    ? new Response(JSON.stringify({ result: balance }), { status: 200 })
    : new Response(JSON.stringify({ result: { create_time: claimTimeMs } }), { status: 200 });

// ---------------------------------------------------------------------------
// 凭据解析
// ---------------------------------------------------------------------------

test("parseCredential: 冒号分隔", () => {
  const r = parseCredential(`${AK}:${SK}`);
  assert.equal(r.ak, AK);
  assert.equal(r.sk, SK);
});

test("parseCredential: 中文冒号与等号也认", () => {
  assert.equal(parseCredential(`AK1234567890123456789：SKabcdefghijklmnopqrs`).ak, "AK1234567890123456789");
  assert.equal(parseCredential(`AK1234567890123456789=SKabcdefghijklmnopqrs`).sk, "SKabcdefghijklmnopqrs");
  assert.equal(parseCredential(`AK1234567890123456789  SKabcdefghijklmnopqrs`).sk, "SKabcdefghijklmnopqrs");
});

test("parseCredential: 只有 AK 时 sk 为空", () => {
  const r = parseCredential(AK);
  assert.equal(r.ak, AK);
  assert.equal(r.sk, "");
});

test("parseCredential: 空串", () => {
  assert.deepEqual(parseCredential(""), { ak: "", sk: "" });
  assert.deepEqual(parseCredential(undefined), { ak: "", sk: "" });
});

test("parseCredential: 剥离 Bearer 前缀", () => {
  assert.equal(parseCredential(`Bearer AK1234567890123456789:SKabcdefghijklmnopqrs`).ak, "AK1234567890123456789");
});

test("creds: 标准保存格式（key=AK, metadata.sk）", () => {
  const r = creds({ type: "api", key: "AK1234567890123456789", metadata: { sk: "SKabcdefghijklmnopqrs" } });
  assert.deepEqual(r, { ak: "AK1234567890123456789", sk: "SKabcdefghijklmnopqrs" });
});

test("creds: 兼容 key 里直接存的是 AK:SK 组合串", () => {
  const r = creds({ type: "api", key: "AK1234567890123456789:SKabcdefghijklmnopqrs" });
  assert.deepEqual(r, { ak: "AK1234567890123456789", sk: "SKabcdefghijklmnopqrs" });
});

test("creds: 缺 SK 抛错", () => {
  assert.throws(() => creds({ type: "api", key: "AK1234567890123456789" }), /凭据不完整/);
});

// ---------------------------------------------------------------------------
// 上游会话 ID（0.2.4）
// ---------------------------------------------------------------------------

test("upstreamSessionId: 同一 AK 恒定不变（跨调用）", () => {
  assert.equal(upstreamSessionId(AK), upstreamSessionId(AK));
  assert.equal(upstreamSessionId(AK), upstreamSessionId(`  ${AK}  `), "前后空白不应改变结果");
});

test("upstreamSessionId: 形如 ses_ + 16 位十六进制", () => {
  assert.match(upstreamSessionId(AK), /^ses_[0-9a-f]{16}$/);
});

test("upstreamSessionId: 不同账号 → 不同 ID", () => {
  assert.notEqual(upstreamSessionId(AK), upstreamSessionId("LTAI5tZZZZZZZZZZZZZZZ"));
});

test("upstreamSessionId: 由 AK 派生（可与独立复算对齐）", () => {
  const expect = "ses_" + createHash("sha256").update(AK).digest("hex").slice(0, 16);
  assert.equal(upstreamSessionId(AK), expect);
});

test("upstreamSessionId: 无 AK → 空串（调用方据此不发头）", () => {
  assert.equal(upstreamSessionId(""), "");
  assert.equal(upstreamSessionId(undefined), "");
  assert.deepEqual(sessionHeaders(""), {});
});

test("sessionHeaders: IDE 同款两个名字，值相同", () => {
  const h = sessionHeaders(AK);
  assert.equal(h["x-ot-session-id"], upstreamSessionId(AK));
  assert.equal(h["user-session-id"], upstreamSessionId(AK));
});

test("sessionHeaders: 参与签名（出现在 SignedHeaders 里）", () => {
  const h = sdkSignedHeaders("POST", `${SNAP_HOST}${CHAT_PATH}`, "{}", AK, SK, sessionHeaders(AK));
  assert.match(h.Authorization, /SignedHeaders=content-type;host;user-session-id;x-ot-session-id;x-sdk-date/);
  assert.equal(h["x-ot-session-id"], upstreamSessionId(AK));
});

// ---------------------------------------------------------------------------
// 通道判定
// ---------------------------------------------------------------------------

test("isBenefitChannel: 已知老套餐模型 → false", () => {
  for (const m of AGENT_MODELS) {
    assert.equal(isBenefitChannel(m), false, m);
  }
});

test("isBenefitChannel: 未知模型按黑名单语义 → benefit", () => {
  for (const m of ["deepseek-v4-pro-0813", "deepseek-v4.1-flash", "brand-new-model-2027"]) {
    assert.equal(isBenefitChannel(m), true, m);
  }
});

test("isBenefitChannel: 云端 channel 优先于黑名单", () => {
  channelCache.clear();
  channelTable().set("some-new-agent-model", "agent");
  assert.equal(isBenefitChannel("some-new-agent-model"), false);
  channelTable().set("openpangu-2.0-pro", "benefit");
  assert.equal(isBenefitChannel("openpangu-2.0-pro"), true);
  channelCache.clear();
});

test("isBenefitChannel: 显式传入 channel 参数优先于 cache", () => {
  channelCache.clear();
  channelTable().set("m1", "benefit");
  assert.equal(isBenefitChannel("m1", "agent"), false);
  assert.equal(isBenefitChannel("m1"), true);
  channelCache.clear();
});

test("isBenefitChannel: 大小写不敏感", () => {
  assert.equal(isBenefitChannel("glm-5.2"), false);
  assert.equal(isBenefitChannel("GLM-5.2"), false);
  assert.equal(isBenefitChannel("GlM-5.2"), false);
});

test("isBenefitChannel: 2026-10-21 上游补出的两个内置模型走 agent 通道（不带 benefit 头）", () => {
  // 直连实测：`glm-5.3` / `glm-5.2-sft-harmony` 不带 benefit 头 200，带反而 4004。
  // 漏进 AGENT_MODELS 的话它们会被判成 benefit、塞上福利头 → 上游回 benefit not found。
  for (const m of ["glm-5.3", "glm-5.2-sft-harmony"]) {
    assert.equal(isBenefitChannel(m), false, `${m} 是内置 agent 模型`);
    assert.ok(codeartsModels()[m], `${m} 应该出现在模型清单里`);
  }
});

test("isBenefitChannel: 空模型名 → false", () => {
  assert.equal(isBenefitChannel(""), false);
  assert.equal(isBenefitChannel(undefined), false);
});

test("MODEL_META 里标了 benefit 的模型，判定也确实是 benefit（一致性自检）", () => {
  for (const [id, meta] of Object.entries(MODEL_META)) {
    assert.equal(isBenefitChannel(id), meta.benefit, `${id} 的 benefit 标记与黑名单判定不一致`);
  }
});

// ---------------------------------------------------------------------------
// 福利通道下线（2026-10-20 上游改动）
// ---------------------------------------------------------------------------

test("benefitGone: 认得上游两种写法（非流式 4004 / 流式 InferHub.4004.200）", () => {
  assert.equal(benefitGone(JSON.stringify({ error_code: "4004", error_msg: "benefit not found", result: null })), true);
  assert.equal(benefitGone(`data:{"error_code":"InferHub.4004.200","error_msg":"benefit not found"}`), true);
  assert.equal(benefitGone('{"error_code":"InferHub.4004.200"}'), true);
});

test("benefitGone: 不误伤别的错误（4004 单独出现、model not registered、正常回答）", () => {
  assert.equal(benefitGone('{"error_code":"4004","error_msg":"something else"}'), false, "4004 本身太宽，不能当判据");
  assert.equal(benefitGone('{"error_code":"InferHub.002002009.404","error_msg":"The model is not registered"}'), false);
  assert.equal(benefitGone('{"usage":{"prompt_tokens":1},"choices":[]}'), false);
  assert.equal(benefitGone(""), false);
});

test("benefitBroken / markBenefitBroken: 按账号+模型记账，TTL 过后自动放行", () => {
  benefitDown.clear();
  const now = 1_800_000_000_000;
  assert.equal(benefitBroken(AK, "deepseek-v4.1-flash", now), false, "没记过 → 不熔断");
  markBenefitBroken(AK, "deepseek-v4.1-flash", now);
  assert.equal(benefitBroken(AK, "deepseek-v4.1-flash", now + 1000), true);
  assert.equal(benefitBroken(AK, "DeepSeek-V4.1-Flash", now + 1000), true, "模型名大小写不敏感");
  assert.equal(benefitBroken("LTAIother", "deepseek-v4.1-flash", now + 1000), false, "换个账号不算熔断");
  assert.equal(benefitBroken(AK, "glm-5.3-flash", now + 1000), false, "只熔断出事的那个模型");
  assert.equal(benefitBroken(AK, "deepseek-v4.1-flash", now + BENEFIT_DOWN_MS + 1), false, "TTL 过后再试一次福利通道");
  benefitDown.clear();
});

test("loader.fetch: 撞到 benefit not found 就去掉三头重发，并把这条模型熔断", async () => {
  benefitDown.clear();
  const plugin = await mod.default({}, {});
  const l = await plugin.auth.loader(async () => ({ type: "api", key: AK, metadata: { sk: SK } }));
  const target = hostUrl(l.baseURL);
  const body = JSON.stringify({ model: "deepseek-v4.1-flash", messages: [{ role: "user", content: "hi" }], stream: false });
  const calls = [];
  const real = globalThis.fetch;
  globalThis.fetch = async (u, i) => {
    calls.push({ url: u, headers: new Headers(i.headers), body: i.body });
    if (i.headers.get("maas_type") === "benefit") {
      return new Response(JSON.stringify({ error_code: "4004", error_msg: "benefit not found", result: null }), {
        status: 200, headers: { "content-type": "application/json" },
      });
    }
    return new Response(JSON.stringify({ id: "ok", choices: [{ message: { role: "assistant", content: "hi" } }], usage: {} }), {
      status: 200, headers: { "content-type": "application/json" },
    });
  };
  let res;
  try {
    res = await l.fetch(target, { method: "POST", body });
  } finally {
    globalThis.fetch = real;
  }
  assert.equal(calls.length, 2, "应恰好重发一次");
  assert.equal(calls[0].headers.get("maas_type"), "benefit", "第一次按福利通道走");
  assert.equal(calls[1].headers.get("maas_type"), null, "第二次去掉福利头");
  assert.doesNotMatch(calls[1].headers.get("Authorization"), /maas_type/, "签名也要跟着去掉这个头");
  assert.equal(calls[1].body, calls[0].body, "两次发出的改写后 body 一致（只有头变了）");
  assert.equal(res.status, 200, "普通通道成功后应把正常回答交给调用方");
  assert.equal(benefitBroken(AK, "deepseek-v4.1-flash"), true, "这条模型应被熔断");

  // 熔断期内再来一次：直接走普通通道，不再先撞一次
  calls.length = 0;
  globalThis.fetch = async (u, i) => {
    calls.push({ url: u, headers: new Headers(i.headers), body: i.body });
    return new Response(JSON.stringify({ id: "ok", choices: [], usage: {} }), {
      status: 200, headers: { "content-type": "application/json" },
    });
  };
  try {
    await l.fetch(target, { method: "POST", body });
  } finally {
    globalThis.fetch = real;
  }
  assert.equal(calls.length, 1, "熔断期内不该再试福利通道");
  assert.equal(calls[0].headers.get("maas_type"), null);
  benefitDown.clear();
});

test("loader.fetch: 普通通道也不认这条模型时，报「福利没了」而不是顺带把问题糊掉", async () => {
  benefitDown.clear();
  const plugin = await mod.default({}, {});
  const l = await plugin.auth.loader(async () => ({ type: "api", key: AK, metadata: { sk: SK } }));
  const target = hostUrl(l.baseURL);
  const body = JSON.stringify({ model: "deepseek-v4-pro-0813", messages: [{ role: "user", content: "hi" }], stream: false });
  const real = globalThis.fetch;
  globalThis.fetch = async (u, i) => {
    if (i.headers.get("maas_type") === "benefit") {
      return new Response(JSON.stringify({ error_code: "4004", error_msg: "benefit not found", result: null }), {
        status: 200, headers: { "content-type": "application/json" },
      });
    }
    return new Response(JSON.stringify({ error_code: "InferHub.002002009.404", error_msg: "The model is not registered" }), {
      status: 200, headers: { "content-type": "application/json" },
    });
  };
  let res;
  try {
    res = await l.fetch(target, { method: "POST", body });
  } finally {
    globalThis.fetch = real;
  }
  const parsed = JSON.parse(await res.text());
  assert.equal(parsed.error.message, "benefit not found", "上游摘掉的就是福利通道，报这条才可行动");
  assert.equal(benefitBroken(AK, "deepseek-v4-pro-0813"), true, "无论重发结果如何都熔断，避免每次都双倍延迟");
  benefitDown.clear();
});

test("loader.fetch: 流式首帧是福利下线错误时同样摘头重发（不能把错误事件当回答转出去）", async () => {
  benefitDown.clear();
  const plugin = await mod.default({}, {});
  const l = await plugin.auth.loader(async () => ({ type: "api", key: AK, metadata: { sk: SK } }));
  const target = hostUrl(l.baseURL);
  const body = JSON.stringify({ model: "deepseek-v4.1-flash", messages: [{ role: "user", content: "hi" }], stream: true });
  let calls = 0;
  const real = globalThis.fetch;
  globalThis.fetch = async (u, i) => {
    calls += 1;
    if (i.headers.get("maas_type") === "benefit") {
      return new Response(
        `data:${JSON.stringify({ error_code: "InferHub.4004.200", error_msg: "benefit not found" })}\n\n`,
        { status: 200, headers: { "content-type": "text/event-stream" } },
      );
    }
    return new Response(
      `data:${JSON.stringify({ choices: [{ delta: { content: "hi" } }] })}\n\ndata:[DONE]\n\n`,
      { status: 200, headers: { "content-type": "text/event-stream" } },
    );
  };
  let res;
  try {
    res = await l.fetch(target, { method: "POST", body });
  } finally {
    globalThis.fetch = real;
  }
  assert.equal(calls, 2, "流式也要重发一次");
  assert.equal(res.status, 200);
  const text = await res.text();
  assert.match(text, /"content":"hi"/, "应拿到普通通道的正常分片");
  assert.doesNotMatch(text, /benefit not found/);
  benefitDown.clear();
});


// ---------------------------------------------------------------------------
// 签名
// ---------------------------------------------------------------------------

test("rfc3986: 保留 -_.~ ，其余编码", () => {
  assert.equal(rfc3986("a-b_c.d~e"), "a-b_c.d~e");
  assert.equal(rfc3986("a b"), "a%20b");
  assert.equal(rfc3986("a!b"), "a%21b");
});

test("sdkSignedHeaders: 三个默认头都参与签名", () => {
  const h = sdkSignedHeaders("GET", "https://opengw.developer.huaweicloud.com/api/v1/user/tokens/balance", "", "AKTEST", "SKTEST");
  assert.match(h.Authorization, /^SDK-HMAC-SHA256 Access=AKTEST, SignedHeaders=content-type;host;x-sdk-date, Signature=[0-9a-f]{64}$/);
  assert.ok(h["x-sdk-date"].match(/^\d{8}T\d{6}Z$/));
  assert.equal(h["content-type"], "application/json");
  assert.equal(h.host, undefined, "host 不发送（由 fetch 自动加）");
});

test("sdkSignedHeaders: canonical_uri 自动补尾斜杠", () => {
  // 🔴 这条以前比的是 `a.SignedHeaders` 与 `b.SignedHeaders` —— 两边都**没有**
  //    这个属性（undefined === undefined），永远绿。要钉的是规范化 URI 本身。
  assert.equal(signingParts("GET", "https://h.cn/api/v1/x", "", "AK", "SK").canonicalUri, "/api/v1/x/");
  assert.equal(signingParts("GET", "https://h.cn/api/v1/x/", "", "AK", "SK").canonicalUri, "/api/v1/x/");
  assert.equal(signingParts("GET", "https://h.cn/", "", "AK", "SK").canonicalUri, "/", "根路径不再叠加");
  // 两条 URL 的签名因此必须**完全一致**（同一个 key、同一时刻除外：x-sdk-date 会变，
  // 所以只比 SignedHeaders 名单与规范化 URI）
  const a = sdkSignedHeaders("GET", "https://h.cn/api/v1/x", "", "AK", "SK");
  const b = sdkSignedHeaders("GET", "https://h.cn/api/v1/x/", "", "AK", "SK");
  assert.equal(a.Authorization.split("Signature=")[0], b.Authorization.split("Signature=")[0]);
});

test("sdkSignedHeaders: 查询串按 key 再按 value 排序（重复 key 也是全序）", () => {
  // 🔴 只按 key 排序不是全序：`?a=2&a=1` 与 `?a=1&a=2` 排序结果不同，
  //    而服务端会自己排一遍 —— 两边算出的规范化请求不一致 = 401 APIG.0301，
  //    表现却像「AK/SK 坏了」。值必须参与比较。
  assert.equal(
    signingParts("GET", "https://h.cn/p?a=2&a=1", "").canonicalQuery,
    "a=1&a=2",
    "同 key 的不同值必须排成稳定全序",
  );
  assert.equal(
    signingParts("GET", "https://h.cn/p?b=1&a=2&a=1", "").canonicalQuery,
    "a=1&a=2&b=1",
  );
  // 编码照旧：空格 → %20，不许 + ；保留 -_.~
  assert.equal(signingParts("GET", "https://h.cn/p?k=a%20b%26c", "").canonicalQuery, "k=a%20b%26c");
  // 同一组参数换个书写顺序，得到的待签串必须一致
  assert.equal(
    signingParts("GET", "https://h.cn/p?x=1&y=2", "").canonicalQuery,
    signingParts("GET", "https://h.cn/p?y=2&x=1", "").canonicalQuery,
  );
});

test("sdkSignedHeaders: 业务头参与签名（benefit 三头）", () => {
  const extra = { maas_type: "benefit", "model-id": "glm-5.3-flash", "model-name": "glm-5.3-flash" };
  const h = sdkSignedHeaders("POST", "https://snap.cn/api/v2/chat/completions", "{}", "AK", "SK", extra);
  assert.match(h.Authorization, /SignedHeaders=content-type;host;maas_type;model-id;model-name;x-sdk-date/);
  assert.equal(h.maas_type, "benefit");
  assert.equal(h["model-id"], "glm-5.3-flash");
});

test("sdkSignedHeaders: 签名可被独立复算（verify）", () => {
  const body = JSON.stringify({ model: "glm-5.3-flash", messages: [] });
  const h = sdkSignedHeaders("POST", "https://snap.cn/api/v2/chat/completions", body, "AKTEST", "SKTEST", {
    maas_type: "benefit", "model-id": "glm-5.3-flash", "model-name": "glm-5.3-flash",
  });
  const sig = h.Authorization.match(/Signature=([0-9a-f]{64})/)[1];
  const signedNames = ["content-type", "host", "maas_type", "model-id", "model-name", "x-sdk-date"];
  const vals = {
    "content-type": "application/json", host: "snap.cn",
    maas_type: "benefit", "model-id": "glm-5.3-flash", "model-name": "glm-5.3-flash",
    "x-sdk-date": h["x-sdk-date"],
  };
  const canonicalHeaders = signedNames.map((n) => `${n}:${vals[n]}\n`).join("");
  const payloadHash = createHash("sha256").update(body).digest("hex");
  const canonicalRequest = `POST\n/api/v2/chat/completions/\n\n${canonicalHeaders}\n${signedNames.join(";")}\n${payloadHash}`;
  const stringToSign = `SDK-HMAC-SHA256\n${h["x-sdk-date"]}\n${createHash("sha256").update(canonicalRequest).digest("hex")}`;
  const expect = createHmac("sha256", "SKTEST").update(stringToSign).digest("hex");
  assert.equal(sig, expect);
});

test("sdkSignedHeaders: 会话头也参与签名后签名仍可复算", () => {
  const body = "{}";
  const h = sdkSignedHeaders("POST", `${SNAP_HOST}${CHAT_PATH}`, body, AK, SK, sessionHeaders(AK));
  const sig = h.Authorization.match(/Signature=([0-9a-f]{64})/)[1];
  const signedNames = ["content-type", "host", "user-session-id", "x-ot-session-id", "x-sdk-date"];
  const vals = {
    "content-type": "application/json",
    host: new URL(SNAP_HOST).host,
    "user-session-id": upstreamSessionId(AK),
    "x-ot-session-id": upstreamSessionId(AK),
    "x-sdk-date": h["x-sdk-date"],
  };
  const canonicalHeaders = signedNames.map((n) => `${n}:${vals[n]}\n`).join("");
  const payloadHash = createHash("sha256").update(body).digest("hex");
  const canonicalRequest = `POST\n${CHAT_PATH}/\n\n${canonicalHeaders}\n${signedNames.join(";")}\n${payloadHash}`;
  const stringToSign = `SDK-HMAC-SHA256\n${h["x-sdk-date"]}\n${createHash("sha256").update(canonicalRequest).digest("hex")}`;
  const expect = createHmac("sha256", SK).update(stringToSign).digest("hex");
  assert.equal(sig, expect);
});

// ---------------------------------------------------------------------------
// 签到 outcome
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// 签到：状态机（checkinPlan）
// ---------------------------------------------------------------------------

const dailyCampaign = (over = {}) => ({
  campaignId: 1,
  title: "每日签到领1000积分",
  type: "USER_LOGIN",
  benefitAmount: 1000,
  benefitUnit: "CREDIT",
  claimable: true,
  status: "ELIGIBLE",
  pendingCount: 0,
  pendingTotalAmount: 0,
  ...over,
});

test("checkinPlan: ELIGIBLE → claim", () => {
  const p = checkinPlan(dailyCampaign());
  assert.equal(p.action, "claim");
  assert.equal(p.credit, 1000);
});

test("checkinPlan: CLAIMED 是「已领未确认」→ 只补 confirm，不能当成已签跳过", () => {
  const p = checkinPlan(dailyCampaign({ status: "CLAIMED", claimable: false }));
  assert.equal(p.action, "confirm", "漏掉这一步，活动会永远卡在 CLAIMED");
});

test("checkinPlan: CONFIRMED / CONSUMED → done，不碰写接口", () => {
  for (const status of ["CONFIRMED", "CONSUMED"]) {
    const p = checkinPlan(dailyCampaign({ status, claimable: false }));
    assert.equal(p.action, "none");
    assert.equal(p.outcome, "done");
    assert.equal(p.credit, 1000, "已签也报得出每日额度（上游给了 benefitAmount）");
  }
});

test("checkinPlan: status 为 null / 未知 → ineligible（活动不在期，不必重试）", () => {
  for (const status of [null, undefined, "", "WHATEVER"]) {
    const p = checkinPlan(dailyCampaign({ status }));
    assert.equal(p.outcome, "ineligible");
    assert.equal(p.action, "none");
  }
});

test("checkinPlan: 没有每日签到活动 → ineligible", () => {
  const p = checkinPlan(null);
  assert.equal(p.action, "none");
  assert.equal(p.outcome, "ineligible");
  assert.match(p.message, /没有每日签到/);
});

test("checkinPlan: ELIGIBLE 但服务端说 claimable=false → failed（自相矛盾，交给宿主重试）", () => {
  const p = checkinPlan(dailyCampaign({ claimable: false }));
  assert.equal(p.action, "none");
  assert.equal(p.outcome, "failed");
});

test("pickClaimableCampaigns: 每日签到排第一，其余 ELIGIBLE 活动按上游顺序跟上", () => {
  const daily = dailyCampaign();
  const skill = { campaignId: 7, type: "SKILL_CONTEST_LOGIN", status: "ELIGIBLE", claimable: true };
  const done = { campaignId: 8, type: "OTHER", status: "CONFIRMED", claimable: false };
  const noClaim = { campaignId: 9, type: "SKILL_CONTEST_LOGIN", status: "ELIGIBLE", claimable: false };
  const noId = { type: "SKILL_CONTEST_LOGIN", status: "ELIGIBLE", claimable: true };
  const invite = { campaignId: 3, type: "INVITE_USER", status: "ELIGIBLE", claimable: true };
  assert.deepEqual(
    pickClaimableCampaigns([skill, done, daily, noClaim, noId, invite]).map((i) => i.campaignId),
    [1, 7],
    "每日签到 + 赛事签到礼；已签 / 不可领 / 无活动号 / 邀请类全部排除",
  );
});

test("mergeCheckin: 失败优先于已领（否则宿主当天不再重试）", () => {
  const r = mergeCheckin({ outcome: "claimed", credit: 100, message: "已领取今日签到积分" }, [
    { outcome: "failed", credit: 1000, title: "X", message: "「X」签到失败" },
  ]);
  assert.equal(r.outcome, "failed");
  assert.equal(r.credit, 100, "没到账的额度不能算进余额");
  assert.match(r.message, /X/);
});

test("mergeCheckin: 没有额外活动时与旧版逐字一致", () => {
  const daily = { outcome: "done", credit: 100, message: "今日已签到（另补确认 1 个待确认活动）" };
  assert.deepEqual(mergeCheckin(daily), daily);
});

test("mergeCheckin: 单条活动 inactive 不压过已经领到的签到", () => {
  // 额外活动「账号未开通该权益」只描述它自己；把它抬成整轮 inactive，宿主会把当天
  // 签到一起当成终态里的「未领取」。结论仍按签到走，原因留在 message 里。
  const r = mergeCheckin({ outcome: "claimed", credit: 100, message: "已领取今日签到积分" }, [
    { outcome: "inactive", title: "Y", message: "「Y」账号未开通该权益或未实名认证" },
  ]);
  assert.equal(r.outcome, "claimed");
  assert.equal(r.credit, 100);
  assert.match(r.message, /Y/);
});

test("mergeCheckin: 额外活动没领到也要说清原因（ineligible 的文案不吞）", () => {
  const r = mergeCheckin({ outcome: "done", credit: 100, message: "今日已签到" }, [
    { outcome: "ineligible", title: "Z", message: "「Z」签到名额已被领完" },
  ]);
  assert.equal(r.outcome, "done");
  assert.match(r.message, /Z/);
  assert.match(r.message, /名额/);
});

test("checkinPlan: status 大小写不敏感", () => {
  assert.equal(checkinPlan(dailyCampaign({ status: "eligible" })).action, "claim");
  assert.equal(checkinPlan(dailyCampaign({ status: "claimed" })).action, "confirm");
});

test("checkinErrorOutcome: 只有枚举里的 outcome（宿主会归一非枚举值为 failed）", () => {
  const allowed = ["claimed", "done", "ineligible", "inactive", "captcha", "failed"];
  const cases = [
    checkinErrorOutcome({ errorCode: "40001", message: "尚未到达权益刷新时间" }),
    checkinErrorOutcome({ errorCode: "4006", message: "名额领完" }),
    checkinErrorOutcome({ errorCode: "40401", message: "运营事件不存在: 1" }),
    checkinErrorOutcome({ message: "账号未实名认证" }),
    checkinErrorOutcome({ message: "需要人机验证 captcha" }),
    checkinErrorOutcome({ errorCode: "APIG.0602", message: "Invalid token" }),
    checkinErrorOutcome({ errorCode: "APIG.0301", message: "verify ak sk signature fail" }),
    checkinErrorOutcome(new Error("网络超时")),
    checkinErrorOutcome(undefined),
  ];
  for (const c of cases) assert.ok(allowed.includes(c.outcome), c.outcome);
  // checkinErrorOutcome 只在写请求失败时被调用，永远不该返回 claimed
  // （claimed 只来自 checkinFlow 的成功路径）—— 这条把「映射跑偏」钉住。
  for (const c of cases) assert.notEqual(c.outcome, "claimed");
  assert.equal(checkinErrorOutcome({ errorCode: "4006", message: "名额领完" }).outcome, "ineligible");
  assert.equal(checkinErrorOutcome({ errorCode: "50000", message: "系统繁忙" }).outcome, "failed");
});

test("checkinErrorOutcome: 40001「尚未到达权益刷新时间」按已签处理（不是错误）", () => {
  const r = checkinErrorOutcome({ errorCode: "40001", message: "尚未到达权益刷新时间" });
  assert.equal(r.outcome, "done");
});

test("checkinErrorOutcome: 40001 是同一个码两种含义，按 claim/confirm 分开判", () => {
  // claim 回 40001 = 今天这轮已领；confirm 回 40001 = 没有待确认记录。
  // 两种都不用重试，但**不能**把 confirm 的失败一律说成 done ——
  // 混在一起会让状态卡在 CLAIMED 而宿主不再补。
  assert.match(checkinErrorOutcome({ errorCode: "40001" }, {}, "claim").message, /已签到/);
  assert.match(checkinErrorOutcome({ errorCode: "40001" }, {}, "confirm").message, /已确认/);
  // confirm 的其它错误必须报 failed，宿主下一轮才会补
  assert.equal(checkinErrorOutcome({ errorCode: "50000", message: "系统繁忙" }, {}, "confirm").outcome, "failed");
});

test("checkinErrorOutcome: 名额领完 / 活动不存在 → ineligible（不必重试）", () => {
  assert.equal(checkinErrorOutcome({ errorCode: "4006", message: "名额已抢完" }).outcome, "ineligible");
  assert.equal(checkinErrorOutcome({ errorCode: "40401", message: "运营事件不存在: 1" }).outcome, "ineligible");
});

test("checkinErrorOutcome: 凭据失效与签名失败要给出可操作的提示", () => {
  assert.match(checkinErrorOutcome({ errorCode: "APIG.0602", message: "Invalid token" }).message, /重新登录/);
  assert.match(checkinErrorOutcome({ message: "verify ak sk signature fail" }).message, /AK\/SK/);
});

test("modelRetired: 福利下线后两条通道都不通的模型被摘掉，恢复/能跑的留着", () => {
  for (const id of ["deepseek-v4-pro-0813", "deepseek-v4-flash-0731"]) {
    assert.equal(modelRetired(id), true, `${id} 应退役`);
    assert.equal(modelRetired(id.toUpperCase()), true, `${id} 大小写不敏感`);
  }
  // 2026-11/12 实测 glm-5.3-flash 已恢复为内置多模态模型，不再退役
  for (const id of ["glm-5.3-flash", "deepseek-v4.1-flash", "openpangu-2.0-flash", "GLM-5.2"]) {
    assert.equal(modelRetired(id), false, `${id} 还能跑，不该退役`);
    assert.ok(codeartsModels()[id], `${id} 应该在清单里`);
  }
});

test("provider.models: 云端清单里的退役模型同样被过滤掉", async () => {
  const plugin = await mod.default({}, {});
  const real = globalThis.fetch;
  globalThis.fetch = async () => new Response(JSON.stringify({ count: 2, builtinModels: [
    { model_id: "deepseek-v4-pro-0813", enable: true, display_enabled: true, channel_source: "codearts" },
    { model_id: "deepseek-v4.1-flash", enable: true, display_enabled: true, channel_source: "codearts" },
  ] }), { status: 200 });
  try {
    const r = await plugin.provider.models({ models: {} }, { auth: { type: "api", key: AK, metadata: { sk: SK } } });
    assert.equal(r["deepseek-v4-pro-0813"], undefined, "退役模型不该被发布（否则宿主轮询到就是不带 failover 的 400）");
    assert.ok(r["deepseek-v4.1-flash"]);
  } finally {
    globalThis.fetch = real;
    channelCache.clear();
  }
});

test("checkinPlan: 旧版把 opengw 福利通道当签到 —— 它下线后不该再影响到签到结论", () => {
  // 2026-10-20 实测：balance / claim / config 三个 opengw 接口同时回
  // `invalid channel, group not found`。积分签到走的是 snap 侧的 /v1/ops/*，
  // 与这本账无关，所以签到不再读它、也不该据它报 ineligible。
  const r = checkinPlan(dailyCampaign({ status: "CONFIRMED", claimable: false }));
  assert.equal(r.outcome, "done");
});

test("gatewayRetired: 只认「网关下线」这一句，临时错误照旧可重试", () => {
  assert.equal(gatewayRetired(new Error("CodeArts /api/v1/user/tokens/balance 业务错误 4000: invalid channel, group not found")), true);
  assert.equal(gatewayRetired(new Error("CodeArts /api/v1/benefit/claim HTTP 502: bad gateway")), false);
  assert.equal(gatewayRetired(new Error("CodeArts 请求失败: fetch failed")), false);
});

test("provider.models: 清单接口出错时如实上抛（宿主显示 listError），不再静默吞成静态清单", async () => {
  // 🔴 0.2.21 之前的实现读的是 opengw 的 `/api/v1/gateway/config`，那个接口
  //    2026-10-20 起永久回 4000，于是每次刷新都静默退回硬编码清单 —— 表现就是
  //    「点了重新获取模型，华为新上的模型永远不出现」。改成 snap 的
  //    `/v1/model/builtin` 之后，任何失败都必须让用户看见，否则同样的坑会重演。
  const plugin = await mod.default({}, {});
  const real = globalThis.fetch;
  try {
    // 业务错误
    globalThis.fetch = async () =>
      new Response(JSON.stringify({ error_code: "4000", error_msg: "invalid channel, group not found", result: null }), {
        status: 200, headers: { "content-type": "application/json" },
      });
    await assert.rejects(
      () => plugin.provider.models({ models: codeartsModels() }, { auth: { type: "api", key: AK, metadata: { sk: SK } } }),
      /模型清单获取失败/,
      "接口报错必须上抛，不能假装成「清单没变」",
    );

    // 网络错误
    globalThis.fetch = async () => { throw new Error("fetch failed"); };
    await assert.rejects(
      () => plugin.provider.models({ models: codeartsModels() }, { auth: { type: "api", key: AK, metadata: { sk: SK } } }),
      /模型清单获取失败/,
    );
  } finally { globalThis.fetch = real; }
});

test("provider.models: 缺 builtinModels 字段当「没拉到」，不能当成「清单是空的」", async () => {
  // 🔴 与 fetchCampaigns 的 BAD_ITEMS 同一个坑：`[]` 是「确实一个模型都没有」，
  //    字段缺失是「这次没拿到」。混为一谈时后者会把用户的模型选择器清空。
  const plugin = await mod.default({}, {});
  const real = globalThis.fetch;
  try {
    globalThis.fetch = async () => new Response(JSON.stringify({ count: 0 }), { status: 200 });
    await assert.rejects(
      () => plugin.provider.models({ models: codeartsModels() }, { auth: { type: "api", key: AK, metadata: { sk: SK } } }),
      /格式异常/,
    );
  } finally { globalThis.fetch = real; }
});

// ---------------------------------------------------------------------------
// 签到：完整流程（checkinFlow）—— 查活动 → claim → confirm
// ---------------------------------------------------------------------------

/** 按路径分派的假上游，并记录每次调用（含签名后的头与 body）。 */
const jsonResponse = (payload, status = 200) =>
  new Response(JSON.stringify(payload), { status, headers: { "content-type": "application/json" } });

function opsResponder(routes = {}) {
  const calls = [];
  const respond = async (url, init = {}) => {
    const u = new URL(String(url));
    const body = init.body ? JSON.parse(String(init.body)) : undefined;
    calls.push({ path: u.pathname, search: u.search, method: init.method ?? "GET", body, headers: init.headers ?? {} });
    const reply = (route, fallback) =>
      typeof route === "function" ? route(body) : jsonResponse(route ?? fallback);
    if (u.pathname.endsWith("/v1/ops/delivery")) {
      return reply(routes.delivery, { code: 0, message: "ok", data: { items: [] } });
    }
    if (u.pathname.endsWith("/v1/ops/claim")) {
      return reply(routes.claim, { code: 0, message: "ok", data: { id: 42, benefitAmount: 1000 } });
    }
    if (u.pathname.endsWith("/v1/ops/confirm")) {
      return reply(routes.confirm, { code: 0, message: "ok", data: {} });
    }
    if (u.pathname.includes("/snap-manager/v1/statistics/plugin")) {
      return reply(routes.stats, { metrics: [] });
    }
    return jsonResponse(
      { error_code: "APIG.0101", error_msg: "The API does not exist or has not been published in the environment" },
      404,
    );
  };
  respond.calls = calls;
  return respond;
}

/** 用给定的 fetch 实现跑一次 checkin()。 */
async function checkinWith(respond) {
  const plugin = await pluginWith();
  const real = globalThis.fetch;
  globalThis.fetch = respond;
  try {
    return await plugin.auth.checkin(async () => ({ type: "api", key: AK, metadata: { sk: SK } }));
  } finally {
    globalThis.fetch = real;
  }
}

const deliveryOf = (items) => ({ code: 0, message: "ok", data: { channel: "IDE", serverTime: 1, items } });

test("checkinFlow: ELIGIBLE → claim + confirm，body 带 channel 与 idempotentKey", async () => {
  const f = opsResponder({ delivery: deliveryOf([dailyCampaign()]) });
  const r = await checkinWith(f);
  assert.equal(r.outcome, "claimed");
  assert.equal(r.credit, 1000);
  const paths = f.calls.map((c) => `${c.method} ${c.path}`);
  assert.deepEqual(paths, ["GET /v1/ops/delivery", "POST /v1/ops/claim", "POST /v1/ops/confirm"]);
  const claim = f.calls[1];
  assert.equal(claim.body.campaignId, 1);
  assert.equal(claim.body.channel, "IDE", "channel 必须放在 body —— 缺了上游回「channel : 参数无效」");
  assert.match(claim.body.idempotentKey, /^claim_1_\d+$/);
  // confirm 不带 channel / idempotentKey（带了 channel 上游会 HTTP 400）
  assert.deepEqual(f.calls[2].body, { campaignId: 1 });
});

test("checkinFlow: 签到金额取自 claim 响应，不是照抄活动清单", async () => {
  // 🔴 夹具陷阱：若 delivery 与 claim 都写 1000，从哪边取都看不出来。
  //    这里让两边不同（上游偶尔会按档位/活动版本返回不同金额）。
  const f = opsResponder({
    delivery: deliveryOf([dailyCampaign({ benefitAmount: 1000 })]),
    claim: { code: 0, message: "ok", data: { id: 42, benefitAmount: 1500 } },
  });
  const r = await checkinWith(f);
  assert.equal(r.outcome, "claimed");
  assert.equal(r.credit, 1500, "以 claim 实际发放的金额为准");
});

test("checkinFlow: claim 响应不带金额时回退到活动清单的额度", async () => {
  const f = opsResponder({
    delivery: deliveryOf([dailyCampaign({ benefitAmount: 1000 })]),
    claim: { code: 0, message: "ok", data: {} },
  });
  const r = await checkinWith(f);
  assert.equal(r.credit, 1000);
});

test("checkinFlow: 线上真实形态（#42 已领 / #40 赛事签到礼 / #34 常规签到）→ 两条都领，额度只算今天真拿到的", async () => {
  const deliveryItems = [
    { campaignId: 42, title: "Skill创新赛报名礼", type: "USER_LOGIN", benefitAmount: 2000, claimable: false, status: "CONFIRMED" },
    { campaignId: 40, title: "Skill创新赛每日签到礼", type: "USER_LOGIN", benefitAmount: 1000, claimable: true, status: "ELIGIBLE" },
    { campaignId: 34, title: "每日签到领100积分", type: "USER_LOGIN", benefitAmount: 100, claimable: true, status: "ELIGIBLE" },
  ];
  const f = opsResponder({
    delivery: deliveryOf(deliveryItems),
    claim: (body) => jsonResponse({ code: 0, message: "ok", data: { benefitAmount: body.campaignId === 40 ? 1000 : 100 } }),
  });
  const r = await checkinWith(f);
  assert.equal(r.outcome, "claimed");
  assert.equal(r.credit, 1100, "常规 100 + 赛事签到礼 1000；#42 昨天就领过，不能算进今天");
  assert.match(r.message, /Skill创新赛每日签到礼/);
  const claims = f.calls.filter((c) => c.path.endsWith("/v1/ops/claim")).map((c) => c.body.campaignId);
  assert.deepEqual(claims, [34, 40], "每日签到在前，额外活动按上游顺序跟上；已 CONFIRMED 的 #42 不碰");
});

test("checkinFlow: 三条都领过时报「今日已签到 +100」，不是报名礼的 2000", async () => {
  // 回归：pickDailyCampaign 原来取「第一条 USER_LOGIN」= #42，它 CONFIRMED 之后
  // 整轮结论就是 done / 2000，而当天真正到账的是常规签到的 100。
  const f = opsResponder({
    delivery: deliveryOf([
      { campaignId: 42, title: "Skill创新赛报名礼", type: "USER_LOGIN", benefitAmount: 2000, claimable: false, status: "CONFIRMED" },
      { campaignId: 40, title: "Skill创新赛每日签到礼", type: "USER_LOGIN", benefitAmount: 1000, claimable: false, status: "CONFIRMED" },
      { campaignId: 34, title: "每日签到领100积分", type: "USER_LOGIN", benefitAmount: 100, claimable: false, status: "CONFIRMED" },
    ]),
  });
  const r = await checkinWith(f);
  assert.equal(r.outcome, "done");
  assert.equal(r.credit, 100);
  assert.equal(f.calls.filter((c) => c.method === "POST").length, 0, "全领过就不该有任何写请求");
});

test("checkinFlow: claim 成功但每日活动的 confirm 失败 → 仍然报 claimed（积分已到账）", async () => {
  // confirm 只是收尾：它失败不能把「已经领到积分」说成签到失败。
  // 变异：把 claim 分支里那次 confirm 的 try/catch 去掉 → 异常穿透到钩子外层
  // catch → 返回 failed，本条会红。
  const f = opsResponder({
    delivery: deliveryOf([dailyCampaign()]),
    claim: { code: 0, message: "ok", data: { id: 42, benefitAmount: 1000 } },
    confirm: { code: 50000, message: "系统繁忙" },
  });
  const r = await checkinWith(f);
  assert.equal(r.outcome, "claimed");
  assert.equal(r.credit, 1000);
});

test("checkinFlow: 第一步（活动清单）就失败也要映射成契约，而不是把异常抛给宿主", async () => {
  // delivery 业务码（HTTP 200 + code!=0）
  const business = opsResponder({ delivery: { code: 40401, message: "运营事件不存在: 1" } });
  assert.equal((await checkinWith(business)).outcome, "ineligible");

  // delivery 的 APIG 层错误（HTTP 500）
  const apig = opsResponder({
    delivery: () => jsonResponse({ error_code: "APIG.0502", error_msg: "service unavailable" }, 500),
  });
  const r = await checkinWith(apig);
  assert.equal(r.outcome, "failed");
  assert.ok(["claimed", "done", "ineligible", "inactive", "captcha", "failed"].includes(r.outcome));
});

test("checkinFlow: 多条可领活动都领，顺序按上游下发（不随机）", async () => {
  const f = opsResponder({
    delivery: deliveryOf([
      { campaignId: 1, type: "USER_LOGIN", benefitAmount: 1000, status: "ELIGIBLE", claimable: true },
      { campaignId: 99, type: "USER_LOGIN", benefitAmount: 9999, status: "ELIGIBLE", claimable: true },
    ]),
  });
  const r = await checkinWith(f);
  assert.equal(r.outcome, "claimed");
  assert.equal(r.credit, 2000, "两条各发 1000（以 claim 回执为准）");
  const claims = f.calls.filter((c) => c.path.endsWith("/v1/ops/claim"));
  assert.deepEqual(claims.map((c) => c.body.campaignId), [1, 99], "上游下发的顺序即领取顺序");
});

test("checkinFlow: 「活动福利」里的其它可领活动（Skill 创新赛每日签到礼）一并领，积分合计", async () => {
  // 2026-11 Skill 创新大赛：独立 campaignId、每天 1000 积分，和常规签到同一个接口。
  // 没有把它写进 type 白名单 —— 判据只有「服务端说 ELIGIBLE 且不是事件触发型」。
  const skill = {
    campaignId: 7,
    title: "Skill创新赛每日签到礼",
    type: "SKILL_CONTEST_LOGIN",
    benefitAmount: 1000,
    status: "ELIGIBLE",
    claimable: true,
  };
  const f = opsResponder({
    delivery: deliveryOf([dailyCampaign({ benefitAmount: 100 }), skill]),
    claim: (body) =>
      jsonResponse({ code: 0, message: "ok", data: { id: 42, benefitAmount: body.campaignId === 7 ? 1000 : 100 } }),
  });
  const r = await checkinWith(f);
  assert.equal(r.outcome, "claimed");
  assert.equal(r.credit, 1100, "常规签到 100 + 赛事签到礼 1000");
  assert.match(r.message, /Skill创新赛每日签到礼/, "文案要点出额外领的是哪条活动");
  assert.deepEqual(
    f.calls.filter((c) => c.method === "POST").map((c) => `${c.path.endsWith("/claim") ? "claim" : "confirm"}:${c.body.campaignId}`),
    ["claim:1", "confirm:1", "claim:7", "confirm:7"],
    "额外活动领到后同样要补 confirm",
  );
  const claimCalls = f.calls.filter((c) => c.path.endsWith("/v1/ops/claim"));
  assert.match(String(claimCalls[1].body.idempotentKey), /^claim_7_\d+$/, "额外活动用同一个幂等键格式");
});

test("checkinFlow: 额外活动领取失败要报 failed，让宿主 30 分钟后重试（每日签到的积分照报）", async () => {
  const skill = {
    campaignId: 7,
    title: "Skill创新赛每日签到礼",
    type: "SKILL_CONTEST_LOGIN",
    benefitAmount: 1000,
    status: "ELIGIBLE",
    claimable: true,
  };
  const f = opsResponder({
    delivery: deliveryOf([dailyCampaign({ benefitAmount: 100 }), skill]),
    claim: (body) =>
      body.campaignId === 7
        ? jsonResponse({ code: 40010, message: "领取失败，请稍后再试" })
        : jsonResponse({ code: 0, message: "ok", data: { id: 42, benefitAmount: 100 } }),
  });
  const r = await checkinWith(f);
  assert.equal(r.outcome, "failed", "报 claimed 的话，今天这次赛事礼就再也补不上了");
  assert.equal(r.credit, 100, "只报真正到账的那部分");
  assert.match(r.message, /Skill创新赛每日签到礼/);
  assert.match(r.message, /稍后/);
});

test("checkinFlow: INVITE_USER / STUDENT_CERTIFIED 即使 ELIGIBLE 也不自动领", async () => {
  const f = opsResponder({
    delivery: deliveryOf([
      dailyCampaign({ status: "CONFIRMED", claimable: false }),
      { campaignId: 3, title: "推荐码上有礼", type: "INVITE_USER", benefitAmount: 1000, status: "ELIGIBLE", claimable: true },
      { campaignId: 2, title: "学生认证领4000积分", type: "STUDENT_CERTIFIED", benefitAmount: 4000, status: "ELIGIBLE", claimable: true },
    ]),
  });
  const r = await checkinWith(f);
  assert.equal(r.outcome, "done");
  assert.ok(
    !f.calls.some((c) => c.method === "POST"),
    "自动刷邀请/学生认证违反活动条款，这两类只保留人工领取",
  );
});

test("checkinFlow: 额外活动今天已经领过（CONFIRMED）就一个写接口都不打", async () => {
  const skill = {
    campaignId: 7,
    title: "Skill创新赛每日签到礼",
    type: "SKILL_CONTEST_LOGIN",
    benefitAmount: 1000,
    status: "CONFIRMED",
    claimable: false,
  };
  const f = opsResponder({ delivery: deliveryOf([dailyCampaign(), skill]) });
  const r = await checkinWith(f);
  assert.equal(r.outcome, "claimed");
  assert.equal(r.credit, 1000, "额外活动已签，不重复计");
  assert.deepEqual(f.calls.map((c) => c.method), ["GET", "POST", "POST"], "只动每日签到");
});

test("checkinPlan: 额外活动 ELIGIBLE 但 claimable=false 不硬领（不发起写请求）", async () => {
  const f = opsResponder({
    delivery: deliveryOf([
      dailyCampaign({ status: "CONFIRMED", claimable: false }),
      { campaignId: 7, title: "Skill创新赛每日签到礼", type: "SKILL_CONTEST_LOGIN", benefitAmount: 1000, status: "ELIGIBLE", claimable: false },
    ]),
  });
  const r = await checkinWith(f);
  assert.equal(r.outcome, "done");
  assert.ok(!f.calls.some((c) => c.method === "POST"));
});

test("checkinFlow: 同一条 campaign 在清单里出现两行也只领一次（按 campaignId 去重）", async () => {
  // 上游把一条活动下发成两行（type/文案不同、id 相同）时，按对象身份去重会 claim 两次；
  // 幂等键带毫秒时间戳，两次调用未必落在同一毫秒，服务端拦不住 —— 必须自己按 id 去重。
  const f = opsResponder({
    delivery: deliveryOf([
      dailyCampaign({ status: "CONFIRMED", claimable: false }),
      { campaignId: 7, title: "Skill创新赛每日签到礼", type: "SKILL_CONTEST_LOGIN", benefitAmount: 1000, status: "ELIGIBLE", claimable: true },
      { campaignId: 7, title: "Skill创新赛每日签到礼（重复行）", type: "USER_LOGIN", benefitAmount: 1000, status: "ELIGIBLE", claimable: true },
    ]),
  });
  const r = await checkinWith(f);
  assert.equal(r.outcome, "claimed");
  assert.equal(r.credit, 2000, "每日签到已签的额度 + 只领到一次的那 1000");
  assert.deepEqual(
    f.calls.filter((c) => c.path.endsWith("/claim")).map((c) => c.body.campaignId),
    [7],
  );
});

test("checkinFlow: status 不是 ELIGIBLE 的活动即使 claimable=true 也不领（判据以状态为准）", async () => {
  // claimable 是服务端给的辅助位，真正决定「今天能不能领」的是 status；这条用例把
  // pickClaimableCampaigns 的 ELIGIBLE 判据钉死 —— 去掉那个 continue 就会红。
  const f = opsResponder({
    delivery: deliveryOf([
      dailyCampaign({ status: "CONFIRMED", claimable: false }),
      { campaignId: 7, title: "Skill创新赛每日签到礼", type: "SKILL_CONTEST_LOGIN", benefitAmount: 1000, status: "CONFIRMED", claimable: true },
    ]),
  });
  const r = await checkinWith(f);
  assert.equal(r.outcome, "done");
  assert.ok(!f.calls.some((c) => c.method === "POST"), "已签的活动不发写请求");
});

test("checkinFlow: 额外活动领到但 confirm 失败 → failed（报 claimed 会让它一直卡在 CLAIMED）", async () => {
  const skill = {
    campaignId: 7,
    title: "Skill创新赛每日签到礼",
    type: "SKILL_CONTEST_LOGIN",
    benefitAmount: 1000,
    status: "ELIGIBLE",
    claimable: true,
  };
  const f = opsResponder({
    delivery: deliveryOf([dailyCampaign({ benefitAmount: 100 }), skill]),
    claim: (body) =>
      jsonResponse({ code: 0, message: "ok", data: { id: 42, benefitAmount: body.campaignId === 7 ? 1000 : 100 } }),
    confirm: (body) =>
      body.campaignId === 7
        ? jsonResponse({ code: 50000, message: "系统繁忙" })
        : jsonResponse({ code: 0, message: "ok", data: {} }),
  });
  const r = await checkinWith(f);
  assert.equal(r.outcome, "failed", "宿主只对 failed 重试；下一轮这条活动是 CLAIMED，会走 confirmStrays 补确认");
  assert.equal(r.credit, 100, "confirm 没过，这条的额度不计入");
  assert.match(r.message, /已领取「Skill创新赛每日签到礼」1000 积分/);
  assert.match(r.message, /确认未完成/);
});

test("checkinFlow: 额外活动 claim 回 40001（别处刚领过）也补一次 confirm，把 CLAIMED 收尾", async () => {
  const skill = {
    campaignId: 7,
    title: "Skill创新赛每日签到礼",
    type: "SKILL_CONTEST_LOGIN",
    benefitAmount: 1000,
    status: "ELIGIBLE",
    claimable: true,
  };
  const f = opsResponder({
    delivery: deliveryOf([dailyCampaign({ status: "CONFIRMED", claimable: false }), skill]),
    claim: (body) =>
      body.campaignId === 7
        ? jsonResponse({ code: 40001, message: "尚未到达权益刷新时间" })
        : jsonResponse({ code: 0, message: "ok", data: { id: 42, benefitAmount: 100 } }),
  });
  const r = await checkinWith(f);
  assert.equal(r.outcome, "done");
  assert.deepEqual(
    f.calls.filter((c) => c.method === "POST").map((c) => `${c.path.endsWith("/claim") ? "claim" : "confirm"}:${c.body.campaignId}`),
    ["claim:7", "confirm:7"],
    "它可能正卡在 CLAIMED，targetIds 会让 confirmStrays 跳过它 —— 只能这里自己补",
  );
});

test("checkinFlow: 活动清单必须按 channel=IDE 查（网页端才是 WEB）", async () => {
  const f = opsResponder({ delivery: deliveryOf([dailyCampaign()]) });
  await checkinWith(f);
  assert.equal(f.calls[0].search, "?channel=IDE");
  assert.match(String(f.calls[0].headers.Authorization ?? ""), /^SDK-HMAC-SHA256 Access=/);
});

test("checkinFlow: claim 返回 data.id 为空也照样补 confirm（不能拿 id 猜「要不要确认」）", async () => {
  const f = opsResponder({
    delivery: deliveryOf([dailyCampaign()]),
    claim: { code: 0, message: "ok", data: { id: null, benefitAmount: 1000 } },
    // 没有待确认记录时上游回 40001 —— 属于正常，不许影响结论
    confirm: { code: 40001, message: "该活动没有可确认的权益记录" },
  });
  const r = await checkinWith(f);
  assert.equal(r.outcome, "claimed");
  assert.equal(r.credit, 1000);
  assert.deepEqual(f.calls.map((c) => c.method), ["GET", "POST", "POST"], "仍然要补一次 confirm");
});

test("checkinFlow: 补 confirm 报 40001 不当成「确认失败」（那个码是「没有待确认记录」）", async () => {
  const f = opsResponder({
    delivery: deliveryOf([dailyCampaign({ status: "CLAIMED", claimable: false })]),
    confirm: { code: 40001, message: "该活动没有可确认的权益记录" },
  });
  const r = await checkinWith(f);
  assert.equal(r.outcome, "done", "没有待确认记录 = 已经处理完，不是失败");
  assert.match(r.message, /已确认|已签到/);
});

test("checkinFlow: confirm 报其它错 → failed（状态会停在 CLAIMED，交给宿主下一轮补）", async () => {
  const f = opsResponder({
    delivery: deliveryOf([dailyCampaign({ status: "CLAIMED", claimable: false })]),
    confirm: { code: 50000, message: "系统繁忙" },
  });
  assert.equal((await checkinWith(f)).outcome, "failed");
});

test("checkinFlow: 活动号缺失/为 null 时不发畸形写请求", async () => {
  // type 认得出来但没有可用活动号 —— 发出去只会变成 {campaignId: null} 或字段被丢掉
  const f = opsResponder({ delivery: deliveryOf([{ type: "USER_LOGIN", status: "ELIGIBLE", claimable: true }]) });
  const r = await checkinWith(f);
  assert.equal(r.outcome, "ineligible");
  assert.deepEqual(f.calls.map((c) => c.method), ["GET"], "一个写请求都不该发");
});

test("checkinFlow: delivery 缺 items（后端降级/字段改名）判 failed 而不是 ineligible", async () => {
  // 🔴 ineligible 是宿主的**终局**：一旦给出，当天不再重试。
  //    把「这次没拿到」误判成「确实没有活动」，一次后端抖动就白丢一天积分。
  for (const data of [{}, { items: null }, { items: "nope" }, null]) {
    const f = opsResponder({ delivery: { code: 0, message: "ok", data } });
    const r = await checkinWith(f);
    assert.equal(r.outcome, "failed", `data=${JSON.stringify(data)} 必须可重试`);
    assert.deepEqual(f.calls.map((c) => c.method), ["GET"], "没拿到清单时不该发写请求");
  }
});

test("checkinFlow: items 是空数组才是真的「没有活动」→ ineligible", async () => {
  const r = await checkinWith(opsResponder({ delivery: deliveryOf([]) }));
  assert.equal(r.outcome, "ineligible");
});

test("checkinFlow: 整条链共用一条 deadline，401 重发也按剩余预算算", async () => {
  // 🔴 回归：以前每个请求各自拿一份 6s timeout，401 还要再发一次 = 单请求最坏 12s，
  //    签到串三步能到 36s，宿主 20s 就先放弃了 —— 用户看到「签到失败」，积分其实领到了。
  const seen = [];
  const slow = async (url, init = {}) => {
    const u = new URL(String(url));
    seen.push({ path: u.pathname, signal: init.signal });
    // 全部回 401 + APIG.0301：逼出「重发」这条最坏路径
    return jsonResponse({ error_code: "APIG.0301", error_msg: "verify ak sk signature fail" }, 401);
  };
  const started = Date.now();
  const plugin = await pluginWith();
  const real = globalThis.fetch;
  globalThis.fetch = slow;
  let r;
  try {
    r = await plugin.auth.checkin(async () => ({ type: "api", key: AK, metadata: { sk: SK } }));
  } finally {
    globalThis.fetch = real;
  }
  const elapsed = Date.now() - started;
  assert.equal(r.outcome, "failed");
  assert.ok(elapsed < 20_000, `整条链不能越过宿主的 20s，实际 ${elapsed}ms`);
  // 全部失败后不该再往下发写请求
  assert.equal(seen.filter((s) => s.path.endsWith("/claim")).length, 0);
});

test("checkinFlow: 补确认时跳过活动号非法的条目（null / 0 / 字符串垃圾）", async () => {
  const f = opsResponder({
    delivery: deliveryOf([
      dailyCampaign({ status: "CONFIRMED", claimable: false }),
      { campaignId: null, type: "NEW_USER_REGISTER", benefitAmount: 4000, status: "CLAIMED" },
      { campaignId: 0, type: "INVITE_USER", benefitAmount: 1000, status: "CLAIMED" },
    ]),
  });
  const r = await checkinWith(f);
  assert.equal(r.outcome, "done");
  assert.deepEqual(f.calls.map((c) => c.method), ["GET"], "非法活动号不该触发 confirm");
  assert.doesNotMatch(r.message, /4000/, "没确认成功就不能把它写进结果");
});

test("checkinFlow: 预算见底时不再补确认（补确认是可选项，不能拖垮签到结论）", async () => {
  // 行为断言：预算见底时**没有任何 confirm 真的发出去**。
  // 注意这道闸门与 snapEnvelope 里的 deadline 是双重保险 —— 单把 canSpendOneMore
  // 改成恒 true 并不会让请求发出去（deadline 会先抛 BUDGET），这属于等价变异，
  // 所以本条守的是行为、不是某一行实现。
  const f = opsResponder({
    delivery: deliveryOf([
      dailyCampaign({ status: "CONFIRMED", claimable: false }),
      { campaignId: 7, type: "NEW_USER_REGISTER", benefitAmount: 4000, status: "CLAIMED" },
      { campaignId: 8, type: "INVITE_USER", benefitAmount: 1000, status: "CLAIMED" },
    ]),
  });
  // 把「现在」拨到预算快耗尽的位置：只剩不到 SNAP_MIN_TIMEOUT_MS
  const realNow = Date.now;
  let t = 1_000_000;
  Date.now = () => t;
  const realFetch = globalThis.fetch;
  globalThis.fetch = async (u, i = {}) => {
    t += 16_999; // 第一个请求几乎吃掉整个 17s 预算
    return f(u, i);
  };
  const plugin = await pluginWith();
  let r;
  try {
    r = await plugin.auth.checkin(async () => ({ type: "api", key: AK, metadata: { sk: SK } }));
  } finally {
    Date.now = realNow;
    globalThis.fetch = realFetch;
  }
  assert.equal(r.outcome, "done");
  assert.equal(f.calls.filter((c) => c.path.endsWith("/confirm")).length, 0, "预算没了就一个 confirm 都不发");
  assert.doesNotMatch(r.message, /补确认/);
});

test("checkinFlow: CLAIMED → 只补 confirm（不发 claim，绝不重复领取）", async () => {
  const f = opsResponder({ delivery: deliveryOf([dailyCampaign({ status: "CLAIMED", claimable: false })]) });
  const r = await checkinWith(f);
  assert.equal(r.outcome, "done");
  assert.equal(r.credit, 1000);
  assert.deepEqual(f.calls.map((c) => c.path), ["/v1/ops/delivery", "/v1/ops/confirm"]);
});

test("checkinFlow: CONFIRMED → done，一个写请求都不发", async () => {
  const f = opsResponder({ delivery: deliveryOf([dailyCampaign({ status: "CONFIRMED", claimable: false })]) });
  const r = await checkinWith(f);
  assert.equal(r.outcome, "done");
  assert.deepEqual(f.calls.map((c) => c.method), ["GET"]);
});

test("checkinFlow: 清单里没有每日签到活动 → ineligible，不发写请求", async () => {
  const f = opsResponder({ delivery: deliveryOf([{ campaignId: 3, type: "INVITE_USER", status: null }]) });
  const r = await checkinWith(f);
  assert.equal(r.outcome, "ineligible");
  assert.deepEqual(f.calls.map((c) => c.method), ["GET"]);
});

test("checkinFlow: 顺带补确认其它卡在 CLAIMED 的活动（新用户注册 4000 积分）", async () => {
  const f = opsResponder({
    delivery: deliveryOf([
      dailyCampaign({ status: "CONFIRMED", claimable: false }),
      { campaignId: 4, type: "NEW_USER_REGISTER", benefitAmount: 4000, status: "CLAIMED", claimable: false },
    ]),
  });
  const r = await checkinWith(f);
  assert.equal(r.outcome, "done");
  assert.deepEqual(f.calls.map((c) => c.path), ["/v1/ops/delivery", "/v1/ops/confirm"]);
  assert.equal(f.calls[1].body.campaignId, 4);
  // 🔴 只报「几个活动」，不报积分数量：那些活动本来就是 CLAIMED（积分早已到账），
  //    写出 4000 会被读成「多赚了 4000」。
  assert.match(r.message, /另补确认 1 个/);
  assert.doesNotMatch(r.message, /4000/, "补确认的金额不能写进结果");
});

test("checkinFlow: 补确认失败不影响签到结论（积分在 claim 时就已到账）", async () => {
  const f = opsResponder({
    delivery: deliveryOf([
      dailyCampaign({ status: "ELIGIBLE" }),
      { campaignId: 4, type: "NEW_USER_REGISTER", benefitAmount: 4000, status: "CLAIMED" },
    ]),
    // 只让「新用户注册」那次确认失败
    confirm: (body) => (body.campaignId === 4 ? jsonResponse({ code: 50000, message: "boom" }) : jsonResponse({ code: 0, message: "ok", data: {} })),
  });
  const r = await checkinWith(f);
  assert.equal(r.outcome, "claimed");
  assert.equal(r.credit, 1000);
  assert.doesNotMatch(r.message, /另补确认/, "没确认成功就不能说补确认了");
});

test("checkinFlow: 每天的活动按 type 认，不按标题（标题会被上游改文案）", async () => {
  const f = opsResponder({ delivery: deliveryOf([dailyCampaign({ title: "签到", status: "ELIGIBLE" })]) });
  assert.equal((await checkinWith(f)).outcome, "claimed");
});

test("checkinFlow: campaignId 认得出字符串形式的活动（上游两种都出现过）", async () => {
  const f = opsResponder({ delivery: deliveryOf([dailyCampaign({ campaignId: "1", type: undefined })]) });
  assert.equal((await checkinWith(f)).outcome, "claimed");
});

test("checkinFlow: claim 业务码 40001 → done（今天这一轮已领过）", async () => {
  const f = opsResponder({
    delivery: deliveryOf([dailyCampaign()]),
    claim: { code: 40001, message: "尚未到达权益刷新时间" },
  });
  const r = await checkinWith(f);
  assert.equal(r.outcome, "done");
});

test("checkinFlow: claim 业务码 40401（活动已下线）→ ineligible，不再每 30 分钟重试", async () => {
  const f = opsResponder({
    delivery: deliveryOf([dailyCampaign()]),
    claim: { code: 40401, message: "运营事件不存在: 1" },
  });
  assert.equal((await checkinWith(f)).outcome, "ineligible");
});

test("checkinFlow: 网络错误 → failed（宿主 30 分钟后重试）", async () => {
  const r = await checkinWith(async () => { throw new Error("fetch failed"); });
  assert.equal(r.outcome, "failed");
});

test("checkinFlow: 未登录 / 无凭据 → inactive", async () => {
  const plugin = await pluginWith();
  assert.equal((await plugin.auth.checkin(async () => ({ type: "api", key: "" }))).outcome, "inactive");
});

test("checkinFlow: 结果只带 magpie 契约里的字段（outcome / credit / message）", async () => {
  const f = opsResponder({ delivery: deliveryOf([dailyCampaign()]) });
  const r = await checkinWith(f);
  assert.deepEqual(Object.keys(r).sort(), ["credit", "message", "outcome"]);
});

// ---------------------------------------------------------------------------
// snap 信封（前缀规则与业务码都藏在这里）
// ---------------------------------------------------------------------------

/** 用给定的 fetch 实现跑一段。 */
async function withFetch(respond, fn) {
  const real = globalThis.fetch;
  globalThis.fetch = respond;
  try {
    return await fn();
  } finally {
    globalThis.fetch = real;
  }
}

test("snapEnvelope: /v1/ops 的 code 非 0 抛业务码（HTTP 仍是 200）", async () => {
  await withFetch(
    async () => jsonResponse({ code: 40401, message: "运营事件不存在: 1" }),
    async () => {
      await assert.rejects(
        () => snapEnvelope("/v1/ops/claim", { method: "POST", ak: AK, sk: SK, body: { campaignId: 1 } }),
        (e) => e.errorCode === "40401",
      );
    },
  );
});

test("snapEnvelope: code 为字符串 \"0\" 也算成功（上游两种写法都有）", async () => {
  const r = await withFetch(async () => jsonResponse({ code: "0", message: "ok", data: { id: 7 } }), () =>
    snapEnvelope("/v1/ops/claim", { method: "POST", ak: AK, sk: SK, body: { campaignId: 1 } }));
  assert.deepEqual(r, { id: 7 });
});

test("snapEnvelope: statistics/plugin 是裸对象，没有 code 信封，整份返回", async () => {
  const r = await withFetch(async () => jsonResponse({ metrics: [{ name: "usageTotalPackageCredit" }] }), () =>
    snapEnvelope(STATS_PATH, { ak: AK, sk: SK }));
  assert.equal(Array.isArray(r.metrics), true, "裸对象不该被当作信封剥成空 data");
});

test("snapEnvelope: 前缀写错（APIG.0101）也带出 errorCode，别把「接口不存在」当成网络故障", async () => {
  await withFetch(
    async () =>
      jsonResponse({ error_code: "APIG.0101", error_msg: "The API does not exist or has not been published in the environment" }, 404),
    async () => {
      await assert.rejects(
        () => snapEnvelope(STATS_PATH, { ak: AK, sk: SK }),
        (e) => e.errorCode === "APIG.0101" && /APIG\.0101/.test(e.message),
      );
    },
  );
});

test("snapEnvelope: 401 APIG.0301 → 去掉 agent-type 再发一次就自愈", async () => {
  const seen = [];
  const r = await withFetch(
    async (url, init) => {
      seen.push(init.headers);
      if (seen.length === 1) {
        return jsonResponse({ error_code: "APIG.0301", error_msg: "verify ak sk signature fail" }, 401);
      }
      return jsonResponse({ metrics: [] });
    },
    () => snapEnvelope(STATS_PATH, { ak: AK, sk: SK }),
  );
  assert.deepEqual(r, { metrics: [] });
  assert.equal(seen.length, 2, "应当重发一次");
  assert.equal(seen[0]["agent-type"], "PromptCenter", "第一次带可选头");
  assert.equal(seen[1]["agent-type"], undefined, "第二次去掉可选头");
});

test("snapEnvelope: agent-type 参与签名（大写的 Agent-Type 不入签名会被 APIG 判 401）", () => {
  const h = sdkSignedHeaders("GET", `${SNAP_HOST}${STATS_PATH}`, "", AK, SK, AGENT_TYPE_HEADER);
  assert.match(h.Authorization, /SignedHeaders=[^,]*agent-type/);
});

test("snapEnvelope: query 参与签名（channel=IDE 写错就 401）", () => {
  const h = sdkSignedHeaders("GET", `${SNAP_HOST}/v1/ops/delivery?channel=IDE`, "", AK, SK, AGENT_TYPE_HEADER);
  assert.match(h.Authorization, /SignedHeaders=/);
  // canonicalQuery 进了签名：换个 channel 值签名必然不同
  const other = sdkSignedHeaders("GET", `${SNAP_HOST}/v1/ops/delivery?channel=WEB`, "", AK, SK, AGENT_TYPE_HEADER);
  assert.notEqual(h.Authorization, other.Authorization);
});

// ---------------------------------------------------------------------------
// 积分账（fetchCredits）
// ---------------------------------------------------------------------------

const statsPayload = (over = {}) => ({
  start_date: "2026-10-11",
  end_date: "2026-11-12",
  package: {
    spec_code: "codearts.agent.individual.trial",
    status: "normal",
    package_name_cn: "体验版",
    package_name_en: "Trial",
    is_token_package: false,
    is_credit_package: true,
  },
  show: { metrics: true, package: true },
  metrics: [
    { name: "usageTokenChatMessages", usage_token_num: 4170599, package_token_amount: 1 },
    {
      // 总数与下面三个分项**之和故意不等**（实测分叉：337.59 vs 350.05）。
      // 相等的话「读总数」与「累加分项」在数值上无法区分，测试就白写了。
      name: "usageTotalPackageCredit",
      package_credit_amount: 12500,
      package_credit_used: 337.22,
      package_credit_remain: 12162.78,
      package_credit_expiring_amount: 0,
    },
    { name: "usageBasicPackageCredit", package_credit_amount: 500, package_credit_used: 0, package_credit_remain: 500 },
    { name: "usageOnDemandPackageCredit", package_credit_amount: 0, package_credit_used: 0, package_credit_remain: 0 },
    { name: "usageBonusPackageCredit", package_credit_amount: 11500, package_credit_used: 300.05, package_credit_remain: 11199.95 },
  ],
  model_metrics: [],
  ...over,
});

test("fetchCredits: 只认总数，不累加分项", async () => {
  // 🔴 夹具里的总数**故意不等于**分项之和（实测就出现过：分项 337.59 vs 总数 350.05，
  //    上游统计滞后/裁剪时两者会分叉）。若夹具让两者相等，把实现改成累加分项也能全绿。
  const f = opsResponder({ stats: statsPayload() });
  const c = await withFetch(f, () => fetchCredits(AK, SK));
  assert.equal(c.remain, 12162.78, "分项之和是 500 + 11199.95 = 11699.95，读到 12162.78 才说明读的是总数");
  assert.equal(c.amount, 12500);
  assert.equal(c.used, 337.22);
  assert.equal(c.endDate, "2026-11-12");
  assert.equal(c.packageName, "体验版");
  assert.equal(c.isCreditPackage, true);
  // 分项只用于展示，amount=0 的不进列表
  assert.deepEqual(c.packages.map((p) => p.name), ["基础积分", "福利积分"]);
  assert.equal(f.calls[0].path, STATS_PATH, "必须带 snap-manager 前缀");
});

test("fetchCredits: 读的是总数指标本身，不是三个分项的累加", async () => {
  // 🔴 上面那个夹具里「总数 == 分项之和」在数值上完全一致，无法区分「读总数」与
  //    「累加分项」。这里故意让两者不等（上游统计滞后/分项被裁剪时就会出现），
  //    只有真去读 usageTotalPackageCredit 才拿得到 12162.78。
  const payload = statsPayload({
    metrics: [
      { name: "usageBasicPackageCredit", package_credit_amount: 100, package_credit_used: 0, package_credit_remain: 100 },
      { name: "usageBonusPackageCredit", package_credit_amount: 200, package_credit_used: 0, package_credit_remain: 200 },
      // 总数故意不放在第一位，顺序也不该影响结果
      { name: "usageTotalPackageCredit", package_credit_amount: 12500, package_credit_used: 337.22, package_credit_remain: 12162.78 },
    ],
  });
  const c = await withFetch(opsResponder({ stats: payload }), () => fetchCredits(AK, SK));
  assert.equal(c.remain, 12162.78);
  assert.equal(c.amount, 12500);
  assert.equal(c.used, 337.22);
});

test("fetchCredits: 数值就是积分，不做 token 折算（套 1 积分=10000 token 会算成 1.2 亿）", () => {
  // 上游没给任何单位换算字段，直接照抄 12162.78
  return withFetch(async () => jsonResponse(statsPayload()), async () => {
    const c = await fetchCredits(AK, SK);
    assert.ok(c.remain < 100000, "不该被放大成 token 口径");
  });
});

test("fetchCredits: 旧 Token 计费账户没有积分指标 → remain undefined，不判 0", async () => {
  const payload = statsPayload({
    package: { package_name_cn: "老套餐", is_credit_package: false, is_token_package: true },
    metrics: [{ name: "usageTokenChatMessages", usage_token_num: 100, package_token_amount: 1 }],
  });
  const c = await withFetch(opsResponder({ stats: payload }), () => fetchCredits(AK, SK));
  assert.equal(c.remain, undefined);
  assert.equal(c.isCreditPackage, false);
});

test("fetchCredits: 指标缺失/脏数据不抛（只是拿不到数）", async () => {
  const c = await withFetch(opsResponder({ stats: { metrics: [null, "x", { name: "usageTotalPackageCredit" }] } }), () =>
    fetchCredits(AK, SK));
  assert.equal(c.remain, undefined);
});

test("fetchCampaigns: 只放行对象元素（上游数组里偶尔有 null）", async () => {
  const items = await withFetch(
    opsResponder({ delivery: { code: 0, message: "ok", data: { items: [null, 7, dailyCampaign()] } } }),
    () => fetchCampaigns(AK, SK),
  );
  assert.equal(items.length, 1);
  assert.equal(items[0].campaignId, 1);
});

test("pickDailyCampaign: 按 type 认；type 缺失才退回 campaignId", () => {
  assert.equal(pickDailyCampaign([{ campaignId: 9, type: "USER_LOGIN" }]).campaignId, 9);
  assert.equal(pickDailyCampaign([{ campaignId: 1, type: "SOMETHING_ELSE" }]).campaignId, 1);
  assert.equal(pickDailyCampaign([{ campaignId: 3, type: "INVITE_USER" }]), null);
  assert.equal(pickDailyCampaign([]), null);
  assert.equal(pickDailyCampaign(undefined), null);
});

test("pickDailyCampaign: 活动号不可用的条目直接跳过（发了就是畸形请求）", () => {
  assert.equal(pickDailyCampaign([{ type: "USER_LOGIN", status: "ELIGIBLE" }]), null);
  assert.equal(pickDailyCampaign([{ campaignId: null, type: "USER_LOGIN" }]), null);
  assert.equal(pickDailyCampaign([{ campaignId: 0, type: "USER_LOGIN" }]), null);
  assert.equal(pickDailyCampaign([{ campaignId: "abc", type: "USER_LOGIN" }]), null);
  // 字符串数字是上游真实出现过的形态，要认
  assert.equal(pickDailyCampaign([{ campaignId: "1", type: "USER_LOGIN" }]).campaignId, "1");
});

test("pickDailyCampaign: 同为 USER_LOGIN 时挑「今天可领 + id 最小」，不是顺序第一条", () => {
  // 线上真实形态（2026-11-16 TQ8X 实测）：#42 报名礼 2000（一次性、已领）、
  // #40 Skill 创新赛每日签到礼 1000/天、#34 常规签到 100/天，三条同为 USER_LOGIN。
  const signup = { campaignId: 42, type: "USER_LOGIN", status: "CONFIRMED", benefitAmount: 2000 };
  const contest = { campaignId: 40, type: "USER_LOGIN", status: "ELIGIBLE", benefitAmount: 1000 };
  const base = { campaignId: 34, type: "USER_LOGIN", status: "ELIGIBLE", benefitAmount: 100 };
  assert.equal(pickDailyCampaign([signup, contest, base]).campaignId, 34, "两条都可领时选常规签到（id 最小）");
  // 全都领过：退回 id 最小的常规签到 —— 不能把报名礼的 2000 当成「今日签到」
  assert.equal(pickDailyCampaign([signup, { ...contest, status: "CONFIRMED" }, { ...base, status: "CONFIRMED" }]).campaignId, 34);
  // 只有报名礼可领（报名当天）：每日签到仍是 #34（今日已签），#42 走额外活动
  const onlySignup = [{ ...signup, status: "ELIGIBLE" }, { ...contest, status: "CONFIRMED" }, { ...base, status: "CONFIRMED" }];
  assert.equal(pickDailyCampaign(onlySignup).campaignId, 34);
  assert.deepEqual(
    pickClaimableCampaigns(onlySignup).map((i) => i.campaignId),
    [34, 42],
    "报名礼排进额外活动，照样会被领",
  );
});

test("pickDailyCampaign: 全是 USER_LOGIN 但都不是今天可领 → 仍取 id 最小的那条", () => {
  const items = [
    { campaignId: 42, type: "USER_LOGIN", status: "CONSUMED", benefitAmount: 2000 },
    { campaignId: 40, type: "USER_LOGIN", status: "CONFIRMED", benefitAmount: 1000 },
    { campaignId: 34, type: "USER_LOGIN", status: "CONFIRMED", benefitAmount: 100 },
  ];
  assert.equal(pickDailyCampaign(items).campaignId, 34);
});

test("usableCampaignId: 只认正整数（含字符串数字）", () => {
  assert.equal(usableCampaignId(1), 1);
  assert.equal(usableCampaignId("1"), 1);
  assert.equal(usableCampaignId(0), undefined);
  assert.equal(usableCampaignId(-3), undefined);
  assert.equal(usableCampaignId(null), undefined);
  assert.equal(usableCampaignId(undefined), undefined);
  assert.equal(usableCampaignId("abc"), undefined);
  assert.equal(usableCampaignId(NaN), undefined);
});

test("opsClaim / opsConfirm: 活动号非法时直接抛，绝不发出畸形写请求", async () => {
  const f = opsResponder();
  await withFetch(f, async () => {
    for (const bad of [undefined, null, 0, "abc"]) {
      // 这两个是同步抛（在 fetch 之前就挡下），用 throws 断言
      assert.throws(() => opsClaim(AK, SK, bad), /活动号/);
      assert.throws(() => opsConfirm(AK, SK, bad), /活动号/);
    }
  });
  assert.equal(f.calls.length, 0, "一次请求都不该发出去");
});

test("opsClaim: idempotentKey 是 body 字段（格式 claim_<campaignId>_<毫秒>），channel 也在 body", async () => {
  const f = opsResponder();
  await withFetch(f, () => opsClaim(AK, SK, 1, 1792515974422));
  assert.deepEqual(f.calls[0].body, { campaignId: 1, channel: "IDE", idempotentKey: "claim_1_1792515974422" });
});

test("opsConfirm: 只带 campaignId（带 channel 上游会 HTTP 400）", async () => {
  const f = opsResponder();
  await withFetch(f, () => opsConfirm(AK, SK, 1));
  assert.deepEqual(f.calls[0].body, { campaignId: 1 });
  assert.equal(f.calls[0].method, "POST");
});

// ---------------------------------------------------------------------------
// 天界（上游按中国时区 24:00 清零）
// ---------------------------------------------------------------------------

test("startOfTodayMs: 天界落在 UTC+8 的 0 点", () => {
  assert.equal((startOfTodayMs() + CN_OFFSET_MS) % 86400000, 0);
});

test("startOfTodayMs: 东八区 00:30 属于新的一天", () => {
  // 2026-10-19 00:30 +08:00 === 2026-10-18T16:30Z
  const now = Date.UTC(2026, 9, 18, 16, 30, 0);
  assert.equal(startOfTodayMs(now), Date.UTC(2026, 9, 18, 16, 0, 0));
});

test("startOfTodayMs: 东八区 23:59 仍属当天", () => {
  // 2026-10-18 23:59 +08:00 === 2026-10-18T15:59Z
  const now = Date.UTC(2026, 9, 18, 15, 59, 0);
  assert.equal(startOfTodayMs(now), Date.UTC(2026, 9, 17, 16, 0, 0));
});

test("startOfTodayMs: 结果与机器本地时区无关（只由入参决定）", () => {
  const now = Date.UTC(2026, 9, 18, 3, 0, 0);
  assert.equal(startOfTodayMs(now), startOfTodayMs(new Date(now).getTime()));
  assert.equal(startOfTodayMs(now), Date.UTC(2026, 9, 17, 16, 0, 0));
});

// ---------------------------------------------------------------------------
// 数值工具
// ---------------------------------------------------------------------------

test("num: 0 是合法值，null/空串/非数不算", () => {
  assert.equal(num(0), 0);
  assert.equal(num("0"), 0);
  assert.equal(num("123"), 123);
  assert.equal(num(null), undefined);
  assert.equal(num(undefined), undefined);
  assert.equal(num(""), undefined);
  assert.equal(num("abc"), undefined);
  assert.equal(num(NaN), undefined);
});

test("round1: 一位小数", () => {
  assert.equal(round1(3.14159), 3.1);
  assert.equal(round1(21.8499), 21.8);
  assert.equal(round1(0), 0);
});

// ---------------------------------------------------------------------------
// 模型清单
// ---------------------------------------------------------------------------

test("codeartsModels: 含全部内置模型且形状正确（已退役的不在其中）", () => {
  const m = codeartsModels();
  const live = Object.keys(MODEL_META).filter((id) => !modelRetired(id));
  assert.equal(Object.keys(m).length, live.length);
  for (const id of RETIRED_MODELS) {
    assert.equal(m[id], undefined, `${id} 两条通道都不通，不该再出现在清单里`);
  }
  for (const [id, v] of Object.entries(m)) {
    assert.equal(v.id, id);
    assert.equal(typeof v.name, "string");
    assert.equal(typeof v.limit.context, "number");
    assert.equal(typeof v.limit.output, "number");
    assert.equal(v.reasoning, reasoningLevelsOf(id).length > 0);
  }
});

test("codeartsModels: context 使用实测值或 0；output 用实测参数上限（不是猜的）", () => {
  for (const [id, v] of Object.entries(codeartsModels())) {
    assert.equal(v.limit.context, MODEL_META[id].context, `${id} 的 context 应与 MODEL_META 一致`);
    assert.equal(v.limit.output, MAX_OUTPUT_TOKENS, `${id} 的 output 应为实测上限`);
    assert.ok(v.limit.output > 0);
  }
});

// --- 图片能力声明（0.2.13 起）---------------------------------------------
// 三态：没写 = 「没说」；`image:false` = 「明确说不收」；`image:true` = 「会看图」。
// magpie 只对**明确声明**不收图的模型硬过滤带图请求，所以「没说」和
// 「明确说不收」的行为完全不同 —— 这几个测试就是钉死这条区别。
//
// 下面三个 helper 是**照抄宿主 `internal/plugin/host.js`** 的读法，用来验证
// 「配置钩子」与「provider.models 钩子」这两条路给宿主的结论完全一致。
// 0.2.13 之所以翻车，就是云端那条路少写了 `image: false` 这个键。

/** 宿主 MODALITIES：每个键都在，值必须是布尔。 */
const HOST_MODALITIES = ["text", "image", "audio", "video", "pdf"];
const hostModalities = (list) =>
  Object.fromEntries(HOST_MODALITIES.map((k) => [k, (list ?? ["text"]).includes(k)]));

/** 宿主的 kinds()：只留值为 true 的键，一个都没有就 undefined。 */
const hostKinds = (c) => {
  if (!c || typeof c !== "object") return undefined;
  const out = Object.keys(c).filter((k) => c[k] === true);
  return out.length ? out : undefined;
};

/** 宿主从一条模型定义里最终读出的能力。 */
const hostView = (m) => ({
  image: !!m.capabilities?.input?.image,
  imageSaid: typeof m.capabilities?.input?.image === "boolean",
  inputs: hostKinds(m.capabilities?.input),
  outputs: hostKinds(m.capabilities?.output),
});

/** 宿主对**配置钩子**模型做的事：用 modalities 重建 capabilities。 */
const viaConfigHook = (entry) => ({
  capabilities: {
    temperature: true,
    toolcall: true,
    input: { text: true },
    output: { text: true },
    ...(entry.modalities?.input ? { input: hostModalities(entry.modalities.input) } : {}),
    ...(entry.modalities?.output ? { output: hostModalities(entry.modalities.output) } : {}),
  },
});

test("imageCapable: 仅实测 5 个多模态模型及云端 supports_images=true（非 -vl）收图，其余明确不收", () => {
  assert.equal(VISION_MODELS.size, 5);
  for (const id of ["deepseek-v4.1-flash-1017", "glm-5.3-flash", "deepseek-v4.1-flash", "kimi-k3.1-pro", "kimi-k3"]) {
    assert.equal(imageCapable(id), true, `${id} 实测支持图片`);
    assert.equal(imageCapable(id.toUpperCase()), true, `${id} 大小写不敏感`);
  }
  for (const id of ["GLM-5.2", "glm-5.3", "openpangu-2.1-pro", "speed", "brand-new-model"]) {
    assert.equal(imageCapable(id), false, `${id} 不收图`);
  }
  assert.equal(imageCapable("kimi-k2.6-vl", true), false, "-vl 专用视觉模型排除");
  assert.equal(imageCapable("brand-new-multimodal", true), true, "云端明确 supports_images=true 的非 vl 模型放行");
  assert.equal(imageCapable(undefined), false);
  assert.equal(imageCapable(""), false);
});

test("modalitiesField: 未知就不写键；只认布尔值", () => {
  assert.deepEqual(modalitiesField(undefined), {}, "未知 = 一个键都不写（保持 0.2.12 行为）");
  assert.deepEqual(modalitiesField(null), {});
  assert.deepEqual(modalitiesField("true"), {}, "字符串不算说了");
  assert.deepEqual(modalitiesField(false), { modalities: { input: ["text"], output: ["text"] } });
  assert.deepEqual(modalitiesField(true), { modalities: { input: ["text", "image"], output: ["text"] } });
});

test("capabilitiesField: image 必须是真布尔 —— 省掉 false 那个键就等于没声明", () => {
  assert.deepEqual(capabilitiesField(undefined), {}, "未知 = 一个键都不写");
  assert.deepEqual(capabilitiesField("true"), {}, "字符串不算说了");
  // 🔴 这里必须断言 typeof === "boolean"：宿主的 imageSaid 判的是
  //    `typeof m.capabilities?.input?.image === "boolean"`，
  //    写成 `{ text: true }`（省掉 image）= undefined → imageSaid 仍是 false，
  //    带图请求照旧发给纯文本模型。0.2.13 就是这么错的。
  for (const image of [true, false]) {
    const got = capabilitiesField(image);
    assert.equal(typeof got.capabilities.input.image, "boolean", `image=${image} 时 image 键必须在且是布尔`);
    assert.equal(got.capabilities.input.image, image);
    assert.equal(got.capabilities.input.text, true, "text 不能被挤掉");
    assert.deepEqual(got.capabilities.output, hostModalities(["text"]));
  }
});

test("两条路给宿主的结论必须一致（配置钩子 vs provider.models 钩子）", () => {
  for (const image of [true, false]) {
    const fromConfig = hostView(viaConfigHook(modalitiesField(image)));
    const fromHook = hostView(capabilitiesField(image));
    assert.deepEqual(fromHook, fromConfig, `image=${image} 时两条路的 image/imageSaid/inputs/outputs 必须一致`);
    assert.equal(fromHook.imageSaid, true, "声明了就必须是「说过了」，不能退回「没说」");
    assert.equal(fromHook.image, image);
    assert.deepEqual(fromHook.inputs, image ? ["text", "image"] : ["text"]);
    assert.deepEqual(fromHook.outputs, ["text"]);
  }
  // 没声明：两条路都保持「没说」，行为退回 0.2.12
  assert.equal(hostView(viaConfigHook(modalitiesField(undefined))).imageSaid, false);
  assert.equal(hostView(capabilitiesField(undefined)).imageSaid, false);
});

test("配置钩子路径: 每个模型在宿主眼里都明确声明了收不收图（imageSaid=true）", () => {
  for (const [id, v] of Object.entries(codeartsModels())) {
    const seen = hostView(viaConfigHook(v));
    assert.equal(seen.imageSaid, true, `${id} 必须明确声明收不收图，不能是「没说」`);
    assert.equal(seen.image, imageCapable(id), `${id} 应与 imageCapable 一致`);
  }
});

test("codeartsModels（配置钩子路径）: 每个模型都带 modalities，多模态含 image、纯文本只有 text", () => {
  for (const [id, v] of Object.entries(codeartsModels())) {
    assert.deepEqual(v.modalities.output, ["text"], `${id} 的输出只有文本`);
    assert.deepEqual(v.modalities.input, imageCapable(id) ? ["text", "image"] : ["text"]);
  }
});

test("outputLimit: 云端超过参数上限的值被收敛，正常值原样保留", () => {
  assert.equal(outputLimit(393216), MAX_OUTPUT_TOKENS, "393216 → 65536");
  assert.equal(outputLimit(384000), MAX_OUTPUT_TOKENS);
  assert.equal(outputLimit(131072), MAX_OUTPUT_TOKENS);
  assert.equal(outputLimit(4096), 4096, "上限以内的真实值不能动");
  assert.equal(outputLimit(65536), 65536, "恰好等于上限");
  assert.equal(outputLimit(0), undefined, "0 = 没给");
  assert.equal(outputLimit(undefined), undefined);
  assert.equal(outputLimit("abc"), undefined);
});

// ---------------------------------------------------------------------------
// 插件整体装配
// ---------------------------------------------------------------------------

test("插件导出形态：default 是返回 plugin 的工厂", async () => {
  const factory = mod.default;
  assert.equal(typeof factory, "function");
  const plugin = await factory({ client: {} }, {});
  assert.equal(typeof plugin.config, "function");
  assert.equal(plugin.auth.provider, "codearts");
  assert.equal(plugin.provider.id, "codearts");
  assert.equal(plugin.auth.methods.length, 1);
  assert.equal(plugin.auth.methods[0].type, "api");
});

test("config: 注册 codearts provider", async () => {
  const plugin = await mod.default({}, {});
  const cfg = {};
  await plugin.config(cfg);
  assert.ok(cfg.provider.codearts);
  // api 是 **base**：宿主会用它兜底拼 `base + "/chat/completions"`，
  // 写完整端点会拼出 `…/api/v2/chat/completions/chat/completions`
  assert.equal(cfg.provider.codearts.api, `${SNAP_HOST}/api/v2`);
  assert.ok(!cfg.provider.codearts.api.endsWith("/chat/completions"));
});

test("config: 用户已有 part 配置时，默认目录与字段仍要补齐（不能整块跳过）", async () => {
  // 🔴 回归：以前是 `cfg.provider.codearts ??= {…全部默认…}`。用户只要手改过这个
  //    块里的任何一个字段（例如只加了个 name），整套默认值——包括 models——就
  //    全部被跳过；而 provider.models 只在**登录后**才会跑，于是登录前这个
  //    provider 一个模型都没有。
  const plugin = await mod.default({}, {});
  const mine = { id: "mine", name: "我自己的模型", limit: { context: 8000, output: 1000 } };
  const cfg = { provider: { codearts: { name: "我的码道", models: { mine } } } };
  await plugin.config(cfg);
  const p = cfg.provider.codearts;
  assert.equal(p.name, "我的码道", "用户写的字段不能被覆盖");
  assert.equal(p.npm, "@ai-sdk/openai-compatible", "缺的字段要补上");
  assert.equal(p.api, `${SNAP_HOST}/api/v2`);
  assert.ok(Object.keys(p.models).length > 1, `默认目录必须补进来，实际: ${Object.keys(p.models).join(",")}`);
  assert.deepEqual(p.models.mine, mine, "用户自己的条目原样保留");
  assert.ok(p.models["GLM-5.2"], "默认目录里的模型也要在");
});

test("config: 用户自定义的同名模型优先于默认目录", async () => {
  const plugin = await mod.default({}, {});
  const cfg = { provider: { codearts: { models: { "GLM-5.2": { id: "GLM-5.2", name: "改过的名字" } } } } };
  await plugin.config(cfg);
  assert.equal(cfg.provider.codearts.models["GLM-5.2"].name, "改过的名字");
});

test("config: 重复调用是幂等的（宿主可能调用多次）", async () => {
  const plugin = await mod.default({}, {});
  const cfg = {};
  await plugin.config(cfg);
  const first = JSON.stringify(cfg);
  await plugin.config(cfg);
  assert.equal(JSON.stringify(cfg), first);
});

// ---------------------------------------------------------------------------
// 🔴 关键回归：authorize 必须只靠 inputs 拿到 AK/SK
// ---------------------------------------------------------------------------

test("authorize: 探针打积分账 —— 老凭据不再因为 token 池下线而被判失败", async () => {
  // 🔴 回归：以前探针是 opengw 的 /user/tokens/balance，该通道 2026-10-20 起固定回
  //    「4000 invalid channel, group not found」，任何 AK/SK 都会被判验证失败。
  const plugin = await mod.default({}, {});
  const hits = [];
  await withFetch(
    async (url) => {
      hits.push(String(url));
      return jsonResponse({ metrics: [{ name: "usageTotalPackageCredit", package_credit_amount: 12500, package_credit_remain: 12100 }] });
    },
    async () => {
      const r = await plugin.auth.methods[0].authorize({ credential: `${AK}:${SK}` });
      assert.equal(r.type, "success", `真实凭据必须能登录，实际: ${r.error}`);
    },
  );
  assert.match(hits[0], /snap-manager\/v1\/statistics\/plugin/, "探针应打积分账");
  assert.ok(hits.every((u) => !/opengw/.test(u)), "不该再打已下线的 opengw");
});

test("authorize: 签名错（401）直接报验证失败，不换探针瞎试", async () => {
  const plugin = await mod.default({}, {});
  const seen = [];
  const r = await withFetch(
    async (url) => {
      seen.push(String(url));
      return jsonResponse({ error_code: "APIG.0301", error_msg: "verify ak sk signature fail" }, 401);
    },
    () => plugin.auth.methods[0].authorize({ credential: `${AK}:${SK}` }),
  );
  assert.equal(r.type, "failed");
  assert.match(r.error, /验证失败/);
  // snapEnvelope 撞到 401 APIG.0301 会**去掉可选头重发一次**，所以这里可能是 2 次；
  // 关键是**同一个接口**，不能因为 401 就换到 opengw 去试。
  assert.ok(seen.every((u) => u.includes("snap-manager/v1/statistics/plugin")), `不该换接口: ${seen.join(" ")}`);
});

test("authorize: 只靠 inputs.credential 就能拿到 AK/SK（宿主不传 key）", async () => {
  // 🔴 这条以前没装 stub：断言只要求「验证失败」，于是真去打了一次
  //    snap-access.cn-north-4.myhuaweicloud.com —— 有网时绿、没网时绿（最长挂到
  //    12 秒超时），而「凭据流程有没有走通」根本没被验证。现在用注入的 fetcher
  //    明确回一个业务成功，断言它走到了**用这份 AK/SK 发请求**这一步。
  const seen = [];
  const plugin = await mod.default({}, { fetch: async (url, init) => {
    seen.push({ url: String(url), auth: new Headers(init.headers).get("Authorization") });
    return jsonResponse({ metrics: [] });
  } });
  const r = await plugin.auth.methods[0].authorize({ credential: `${AK}:${SK}` });
  assert.equal(r.type, "success", `应验证通过，实际: ${r.error}`);
  assert.match(seen[0].url, /snap-manager\/v1\/statistics\/plugin/);
  assert.match(seen[0].auth, new RegExp(`Access=${AK}`), "必须用 inputs 里那份 AK 去签名");
});

test("authorize: 网络真的不通时报「验证失败」，而不是崩", async () => {
  const plugin = await mod.default({}, { fetch: async () => { throw new Error("fetch failed"); } });
  const r = await plugin.auth.methods[0].authorize({ credential: `${AK}:${SK}` });
  assert.equal(r.type, "failed");
  assert.match(r.error, /验证失败/);
});

test("authorize: inputs 为空 → 明确报 AK 为空", async () => {
  const plugin = await mod.default({}, {});
  const r = await plugin.auth.methods[0].authorize({});
  assert.equal(r.type, "failed");
  assert.match(r.error, /Access Key Id 不能为空/);
});

test("authorize: 只有 AK 没 SK → 提示格式", async () => {
  const plugin = await mod.default({}, {});
  const r = await plugin.auth.methods[0].authorize({ credential: AK });
  assert.equal(r.type, "failed");
  assert.match(r.error, /Secret Access Key 不能为空/);
  assert.match(r.error, /冒号/);
});

test("authorize: 成功时返回的 metadata 把宿主会合并进来的 credential 盖成空串", async () => {
  // 宿主 save(): md = { ...inputs, ...result.metadata } —— inputs 里就带着
  // prompt 收集的原始 "AK:SK" 组合串，不盖就会原样落到 plugin-auth.json。
  const plugin = await mod.default({}, {});
  const real = globalThis.fetch;
  // 探针打的是积分账（snap），不是已下线的 opengw 余额接口
  globalThis.fetch = async () => new Response(JSON.stringify({ metrics: [] }), { status: 200 });
  let r;
  try {
    r = await plugin.auth.methods[0].authorize({ credential: `${AK}:${SK}` });
  } finally {
    globalThis.fetch = real;
  }
  assert.equal(r.type, "success");
  assert.equal(r.key, AK);
  assert.equal(r.metadata.sk, SK);
  assert.equal(r.metadata.credential, "", "必须覆盖 prompt 里的组合串");
  const merged = { credential: `${AK}:${SK}`, ...r.metadata };
  assert.equal(merged.credential, "", "合并后不能残留 AK:SK");
});

test("method.prompts: 使用单个 credential 项（AK 必须走 prompts）", async () => {
  const plugin = await mod.default({}, {});
  const prompts = plugin.auth.methods[0].prompts;
  assert.equal(prompts.length, 1);
  assert.equal(prompts[0].key, "credential");
  assert.equal(prompts[0].type, "password");
});

test("prompts[0].validate: 校验组合串格式", async () => {
  const plugin = await mod.default({}, {});
  const v = plugin.auth.methods[0].prompts[0].validate;
  assert.equal(v(`${AK}:${SK}`), undefined);
  assert.match(v(AK), /冒号/);
  assert.match(v("short:sk"), /太短/);
});

test("loader: 无凭据返回空对象", async () => {
  const plugin = await mod.default({}, {});
  assert.deepEqual(await plugin.auth.loader(async () => undefined), {});
});

test("loader: 有凭据时给出 baseURL 与 fetch", async () => {
  const plugin = await mod.default({}, {});
  const l = await plugin.auth.loader(async () => ({ type: "api", key: AK, metadata: { sk: SK } }));
  // baseURL 必须含 /api/v2：宿主按 baseURL + "/chat/completions" 拼
  assert.equal(l.baseURL, `${SNAP_HOST}/api/v2`);
  assert.equal(typeof l.fetch, "function");
});

test("loader: 宿主拼出来的 URL 正好是对话端点（URL 拼接回归）", async () => {
  const plugin = await mod.default({}, {});
  const l = await plugin.auth.loader(async () => ({ type: "api", key: AK, metadata: { sk: SK } }));
  assert.equal(hostUrl(l.baseURL), `${SNAP_HOST}${CHAT_PATH}`);
  // 端到端：宿主给的 URL → 发出去仍是对端点，且带 maas 三头
  const s = await callLoader(plugin, { init: { method: "POST", body: JSON.stringify({ model: "deepseek-v4.1-flash" }) } });
  assert.equal(s.url, `${SNAP_HOST}${CHAT_PATH}`);
  assert.equal(s.init.headers.get("maas_type"), "benefit");
});

/**
 * 模拟宿主 internal/provider/plugins.go 的 pluginFetch URL 拼接。
 *
 * 宿主并不用 provider.api 拼 URL：它给插件 provider 的对话地址是固定的
 * `plugin://<id>/v1`（Chat 协议），于是
 *   rest  = "/v1/chat/completions"
 *   url   = baseURL + TrimPrefix(rest, "/v1")  ← 因为 rest 以 "/v1/" 开头
 *         = baseURL + "/chat/completions"
 *
 * 插件把 provider.api 设成 `${SNAP_HOST}${CHAT_PATH}`，而 baseURL 给了
 * `${SNAP_HOST}/api/v2` —— 两者拼起来正好是对话端点。
 */
function hostUrl(baseURL) {
  const base = String(baseURL).replace(/\/+$/, "");
  const rest = "/v1/chat/completions";
  return rest.startsWith("/v1/") ? base + rest.slice(3) : base + rest;
}

/**
 * 跑一次 loader 的 fetch，返回实际发出去的 {url, init}。
 * 只接手 SNAP_HOST 的地址，所以对话测试必须用宿主会给的 URL。
 */
async function callLoader(plugin, { key = AK, sk = SK, url, init = {}, respond } = {}) {
  const l = await plugin.auth.loader(async () => ({ type: "api", key, metadata: { sk: SK } }));
  const target = url ?? hostUrl(l.baseURL);
  let seen;
  const real = globalThis.fetch;
  globalThis.fetch = respond ?? (async (u, i) => { seen = { url: u, init: i }; return new Response("{}", { status: 200 }); });
  try {
    const res = await l.fetch(target, init);
    seen = { ...(seen ?? {}), res };
  } finally {
    globalThis.fetch = real;
  }
  return seen;
}

test("loader.fetch: 宿主若只给 …/chat/completions（漏了 /api/v2），补回来再签名", async () => {
  const plugin = await mod.default({}, {});
  // 兜底路径：万一宿主换了拼法，请求也不能静默 404（APIG.0101）
  for (const wrong of [`${SNAP_HOST}/chat/completions`, `${SNAP_HOST}/v1/chat/completions`]) {
    const s = await callLoader(plugin, {
      url: wrong,
      init: { method: "POST", body: JSON.stringify({ model: "deepseek-v4.1-flash" }) },
    });
    assert.equal(s.url, `${SNAP_HOST}${CHAT_PATH}`, `${wrong} 应被补成真实端点`);
    assert.equal(s.init.headers.get("maas_type"), "benefit", "补正后仍然认得出是对话请求");
    assert.equal(s.init.headers.get("x-ot-session-id"), upstreamSessionId(AK));
  }
});

test("loader.fetch: 非对话路径不补 /api/v2（/v1/model/builtin 不属于 /api/v2）", async () => {
  const plugin = await mod.default({}, {});
  const u = `${SNAP_HOST}/v1/model/builtin`;
  const s = await callLoader(plugin, { url: u, init: { method: "GET" } });
  assert.equal(s.url, u);
});

test("normalizeChatBody: 超过 65536 的输出字段被收敛", () => {
  const big = JSON.stringify({ model: "m", max_tokens: 393216, messages: [], stream: false });
  assert.equal(JSON.parse(normalizeChatBody(big)).max_tokens, MAX_OUTPUT_TOKENS);
  const ok = JSON.stringify({ model: "m", max_tokens: 4096, stream: false });
  assert.equal(normalizeChatBody(ok), null, "上限以内不该改写");
  assert.equal(normalizeChatBody(JSON.stringify({ model: "m", stream: false })), null, "没这个字段不该改写");
  assert.equal(normalizeChatBody("not json"), null, "不是 JSON 就交给上游");
  assert.equal(normalizeChatBody(""), null);
  assert.equal(normalizeChatBody("[1,2]"), null, "数组不是对话体");
  // 三个名字都认
  const three = JSON.stringify({ max_completion_tokens: 999999, max_output_tokens: 70000, stream: false });
  const got = JSON.parse(normalizeChatBody(three));
  assert.equal(got.max_completion_tokens, MAX_OUTPUT_TOKENS);
  assert.equal(got.max_output_tokens, MAX_OUTPUT_TOKENS);
});

test("normalizeChatBody: 缺省 stream 补成 false（上游缺省按 SSE 应答，错误会被吞成 200 空回答）", () => {
  // 实测：body 不带 stream 字段 → 上游 content-type text/event-stream，
  // 错误事件是 {"error_code","error_msg"}，magpie 嗅探器只认 {"error"}，
  // 于是 unknown model 变成 HTTP 200 + content:null + 0 tokens。
  const got = JSON.parse(normalizeChatBody(JSON.stringify({ model: "m", messages: [] })));
  assert.equal(got.stream, false);
  assert.equal(got.model, "m", "其它字段不能丢");
});

test("normalizeChatBody: 已显式写出的 stream 一律不动（true/false 都不改）", () => {
  for (const v of [true, false]) {
    const body = JSON.stringify({ model: "m", stream: v });
    assert.equal(normalizeChatBody(body), null, `stream:${v} 不该被改写`);
  }
});

test("loader.fetch: 裸模型 max_tokens=393216 在签名前被降到 65536（签名与实际 body 一致）", async () => {
  const plugin = await mod.default({}, {});
  const s = await callLoader(plugin, {
    init: { method: "POST", body: JSON.stringify({ model: "deepseek-v4.1-flash", max_tokens: 393216, stream: true }) },
  });
  const sent = JSON.parse(s.init.body);
  assert.equal(sent.max_tokens, MAX_OUTPUT_TOKENS, "发出去的就该是 65536");
  assert.equal(sent.model, "deepseek-v4.1-flash", "其它字段不能丢");
  assert.equal(sent.stream, true, "调用方写了 stream:true 就必须保留");
  // 签名覆盖的是**改写后**的 body：用同样的 body 重算必须一致
  const expected = sdkSignedHeaders("POST", s.url, s.init.body, AK, SK, {
    ...sessionHeaders(AK), maas_type: "benefit", "model-id": "deepseek-v4.1-flash", "model-name": "deepseek-v4.1-flash",
  });
  assert.equal(s.init.headers.get("Authorization"), expected.Authorization, "签名必须对应实际发出的 body");
});

test("loader.fetch: 对话请求强制以 stream:true 上行并正确签名（调用方要 JSON 时由插件折叠）", async () => {
  const plugin = await mod.default({}, {});
  const s = await callLoader(plugin, {
    init: { method: "POST", body: JSON.stringify({ model: "deepseek-v4.1-flash", messages: [{ role: "user", content: "hi" }] }) },
  });
  const sent = JSON.parse(s.init.body);
  assert.equal(sent.stream, true, "上游强制流式以正确计费");
  assert.deepEqual(sent.thinking, { type: "enabled" }, "默认补 thinking:enabled");
  const expected = sdkSignedHeaders("POST", s.url, s.init.body, AK, SK, {
    ...sessionHeaders(AK), maas_type: "benefit", "model-id": "deepseek-v4.1-flash", "model-name": "deepseek-v4.1-flash",
  });
  assert.equal(s.init.headers.get("Authorization"), expected.Authorization, "签名必须对应改写后的 body");
});

test("loader.fetch: 已经合规的 body 原样转发（连字节都不该变）", async () => {
  const plugin = await mod.default({}, {});
  const body = JSON.stringify({ model: "deepseek-v4.1-flash", max_tokens: 4096, stream: false });
  const s = await callLoader(plugin, { init: { method: "POST", body } });
  assert.equal(s.init.body, body, "上限以内且 stream 已写明 → 一个字节都不改");
});

test("loader.fetch: content-length 等长度头不能原样转发（body 已被改写）", async () => {
  // 🔴 回归：normalizeChatBody 会补 stream / 裁 max_tokens，此时调用方自带的
  //    content-length 与实际字节已经对不上。留着它，undici 会按旧长度读或直接
  //    fetch failed，表现是「请求挂死到超时」。
  const plugin = await mod.default({}, {});
  const body = JSON.stringify({ model: "deepseek-v4.1-flash", max_tokens: 393216, messages: [{ role: "user", content: "hi" }] });
  const s = await callLoader(plugin, {
    init: { method: "POST", headers: { "content-length": "3", "transfer-encoding": "chunked" }, body },
  });
  assert.notEqual(s.init.body, body, "前提：这个 body 确实被改写过");
  assert.equal(s.init.headers.get("content-length"), null, "必须删掉，让 fetch 按实际 body 重算");
  assert.equal(s.init.headers.get("transfer-encoding"), null);
});

test("loader.fetch: 替换调用方的 user-agent 为官方内核 UA（避免触发上游 403 TM.00000001）", async () => {
  const plugin = await mod.default({}, {});
  const body = JSON.stringify({ model: "deepseek-v4.1-flash-1017", max_tokens: 16, stream: false, messages: [{ role: "user", content: "hi" }] });
  const s1 = await callLoader(plugin, {
    init: { method: "POST", headers: { "User-Agent": "magpie/1.0", accept: "text/event-stream" }, body },
  });
  assert.equal(s1.init.headers.get("user-agent"), CHAT_USER_AGENT, "必须使用官方内核 UA，绝不透传 magpie/1.0");
  assert.equal(s1.init.headers.get("accept"), "text/event-stream", "其它正常头仍保留");

  const req = new Request(`${SNAP_HOST}${CHAT_PATH}`, {
    method: "POST",
    headers: { "User-Agent": "claude-cli/1.0", "content-type": "application/json" },
    body,
  });
  const s2 = await callLoader(plugin, { input: req });
  assert.equal(s2.init.headers.get("user-agent"), CHAT_USER_AGENT, "Request 对象自带的 User-Agent 也必须被替换");
});

test("loader.fetch: 福利通道正常流式时窥探到的首帧必须原样交回", async () => {
  // 🔴 回归：sniffBenefitGone 会先读一段再决定走哪条路。若它把读到的 text 丢掉，
  //    单个 chunk 的正常 SSE 会变成「成功但空回答」。
  benefitDown.clear();
  const plugin = await mod.default({}, {});
  const l = await plugin.auth.loader(async () => ({ type: "api", key: AK, metadata: { sk: SK } }));
  const sse = 'data:{"id":"1","choices":[{"delta":{"content":"hello"}}]}\n\ndata:[DONE]\n\n';
  const real = globalThis.fetch;
  globalThis.fetch = async () =>
    new Response(sse, { status: 200, headers: { "content-type": "text/event-stream" } });
  let out;
  try {
    const res = await l.fetch(hostUrl(l.baseURL), {
      method: "POST",
      headers: { accept: "text/event-stream" },
      body: JSON.stringify({ model: "deepseek-v4.1-flash", messages: [{ role: "user", content: "hi" }], stream: true }),
    });
    assert.equal(res.status, 200);
    out = await res.text();
  } finally {
    globalThis.fetch = real;
  }
  assert.equal(out, sse, "窥探过的首帧必须一个字节不差地转发出去");
  benefitDown.clear();
});

test("loader.fetch: 云端把某个模型标成 agent 时，它不再带福利三头（按账号的 channel 缓存）", async () => {
  // 🔴 回归：channelTable 是按 ak 存的。loader 里若把 ak 漏掉，云端判定就失效，
  //    本该走老套餐通道的模型会被塞上福利三头 → 上游回 unsupported model。
  benefitDown.clear();
  const plugin = await mod.default({}, {});
  const fetchResponder = async (url) => {
    if (String(url).includes(BUILTIN_MODELS_PATH)) {
      return jsonResponse({
        count: 1,
        builtinModels: [{ model_id: "deepseek-v4.1-flash", model_name: "DeepSeek", channel_source: "codearts" }],
      });
    }
    return new Response("{}", { status: 200 });
  };
  const real = globalThis.fetch;
  globalThis.fetch = fetchResponder;
  try {
    // 先让 provider.models 把云端 channel 写进本账号的缓存
    await plugin.provider.models({ models: {} }, { auth: { type: "api", key: AK, metadata: { sk: SK } } });
    const l = await plugin.auth.loader(async () => ({ type: "api", key: AK, metadata: { sk: SK } }));
    let seen;
    globalThis.fetch = async (u, i) => {
      seen = { headers: new Headers(i.headers) };
      return new Response(JSON.stringify({ id: "ok", choices: [] }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    };
    await l.fetch(hostUrl(l.baseURL), {
      method: "POST",
      body: JSON.stringify({ model: "deepseek-v4.1-flash", messages: [{ role: "user", content: "hi" }], stream: false }),
    });
    assert.equal(seen.headers.get("maas_type"), null, "云端说走 agent 通道，就不能带福利头");
    assert.doesNotMatch(seen.headers.get("Authorization"), /maas_type/);
  } finally {
    globalThis.fetch = real;
    channelCache.clear?.();
  }
});

test("loader.fetch: benefit 模型带三头，agent 模型不带", async () => {
  const plugin = await mod.default({}, {});
  const a = await callLoader(plugin, { init: { method: "POST", body: JSON.stringify({ model: "deepseek-v4.1-flash" }) } });
  const b = await callLoader(plugin, { init: { method: "POST", body: JSON.stringify({ model: "GLM-5.2" }) } });
  assert.match(a.init.headers.get("Authorization"), /maas_type/, "benefit 模型应带 maas_type");
  assert.equal(a.init.headers.get("maas_type"), "benefit");
  assert.doesNotMatch(b.init.headers.get("Authorization"), /maas_type/, "agent 模型不该带 maas_type");
  assert.equal(b.init.headers.get("maas_type"), null);
});

test("loader.fetch: 不把 magpie 只给插件看的交接头转给上游", async () => {
  const plugin = await mod.default({}, {});
  const s = await callLoader(plugin, {
    init: {
      method: "POST",
      body: JSON.stringify({ model: "deepseek-v4.1-flash" }),
      headers: {
        "x-magpie-work-dir": "/Users/someone/private/repo",
        "x-magpie-work-git": "https://github.com/someone/private",
        accept: "application/json",
      },
    },
  });
  assert.equal(s.init.headers.get("x-magpie-work-dir"), null, "工作目录不能泄露给上游厂商");
  assert.equal(s.init.headers.get("x-magpie-work-git"), null, "仓库地址不能泄露给上游厂商");
  assert.equal(s.init.headers.get("accept"), "application/json", "其它头照旧保留");
});

test("loader.fetch: 同主机但换了后缀的域名不会被当成自己（防签名外泄）", async () => {
  const plugin = await mod.default({}, {});
  const l = await plugin.auth.loader(async () => ({ type: "api", key: AK, metadata: { sk: SK } }));
  const evil = `${SNAP_HOST}.evil.example/api/v2/chat/completions`;
  let seen;
  const real = globalThis.fetch;
  globalThis.fetch = async (u, i) => { seen = { url: u, init: i }; return new Response("{}", { status: 200 }); };
  try {
    await l.fetch(evil, { method: "POST", body: JSON.stringify({ model: "deepseek-v4.1-flash" }) });
  } finally {
    globalThis.fetch = real;
  }
  assert.equal(seen.url, evil);
  assert.equal(seen.init.headers, undefined, "签名绝不能发给形似域名");
});

test("loader.fetch: 每次请求都带同一个会话 ID（并发上限的钥匙）", async () => {
  const plugin = await mod.default({}, {});
  const seen = [];
  for (const model of ["deepseek-v4.1-flash", "deepseek-v4.1-flash", "GLM-5.2"]) {
    seen.push(await callLoader(plugin, { init: { method: "POST", body: JSON.stringify({ model }) } }));
  }
  const sid = upstreamSessionId(AK);
  for (const s of seen) {
    assert.equal(s.init.headers.get("x-ot-session-id"), sid);
    assert.equal(s.init.headers.get("user-session-id"), sid);
    assert.ok(s.init.headers.get("Authorization").includes("x-ot-session-id"), "会话头必须参与签名");
  }
});

test("loader.fetch: 两个账号拿到不同会话 ID", async () => {
  const plugin = await mod.default({}, {});
  const a = await callLoader(plugin, { init: { method: "POST", body: JSON.stringify({ model: "deepseek-v4.1-flash" }) } });
  const b = await callLoader(plugin, { key: "LTAI5tZZZZZZZZZZZZZZZ", init: { method: "POST", body: JSON.stringify({ model: "deepseek-v4.1-flash" }) } });
  assert.notEqual(a.init.headers.get("x-ot-session-id"), b.init.headers.get("x-ot-session-id"));
});

test("loader.fetch: 空 body 不伪造 '{}'（payload hash 要与实际发出的 body 一致）", async () => {
  const plugin = await mod.default({}, {});
  const s = await callLoader(plugin, { init: { method: "POST" } });
  assert.equal(s.init.body, undefined);
  assert.match(s.init.headers.get("Authorization"), /Signature=[0-9a-f]{64}$/);
});

test("loader.fetch: 非对话路径按实际 URL 与方法签名（GET 不带 maas 三头）", async () => {
  const plugin = await mod.default({}, {});
  const s = await callLoader(plugin, { url: `${SNAP_HOST}/v1/model/builtin`, init: { method: "GET" } });
  assert.equal(s.url, `${SNAP_HOST}/v1/model/builtin`);
  assert.equal(s.init.method, "GET");
  assert.equal(s.init.headers.get("maas_type"), null);
  assert.equal(s.init.headers.get("x-ot-session-id"), upstreamSessionId(AK));
});

test("loader.fetch: 非本 provider 的地址原样转发，不签名也不改写", async () => {
  const plugin = await mod.default({}, {});
  const l = await plugin.auth.loader(async () => ({ type: "api", key: AK, metadata: { sk: SK } }));
  let seen;
  const real = globalThis.fetch;
  globalThis.fetch = async (u, i) => { seen = { url: u, init: i }; return new Response("{}", { status: 200 }); };
  const other = "https://example.com/elsewhere";
  try {
    await l.fetch(other, { method: "POST", body: "x" });
  } finally {
    globalThis.fetch = real;
  }
  assert.equal(seen.url, other, "不能把别的地址改写成对话端点");
  assert.equal(seen.init.headers, undefined, "不能把我们的签名套到别的地址上");
  assert.equal(seen.init.body, "x");
});

test("loader.fetch: 保留调用方的其它头（accept: text/event-stream 决定流式）", async () => {
  const plugin = await mod.default({}, {});
  const s = await callLoader(plugin, {
    init: {
      method: "POST",
      body: JSON.stringify({ model: "deepseek-v4.1-flash", stream: true }),
      headers: { accept: "text/event-stream" },
    },
  });
  assert.equal(s.init.headers.get("accept"), "text/event-stream", "流式靠这个头，丢了会被当非流式");
  assert.equal(s.init.headers.get("content-type"), "application/json");
  assert.equal(s.init.headers.get("x-ot-session-id"), upstreamSessionId(AK));
});

test("loader.fetch: Request 对象作 input 时也能签对（方法与 URL 取自它）", async () => {
  const plugin = await mod.default({}, {});
  const l = await plugin.auth.loader(async () => ({ type: "api", key: AK, metadata: { sk: SK } }));
  let seen;
  const real = globalThis.fetch;
  globalThis.fetch = async (u, i) => { seen = { url: u, init: i }; return new Response("{}", { status: 200 }); };
  try {
    await l.fetch(new Request(`${SNAP_HOST}${CHAT_PATH}`, { method: "POST", body: JSON.stringify({ model: "deepseek-v4.1-flash" }) }));
  } finally {
    globalThis.fetch = real;
  }
  assert.equal(seen.url, `${SNAP_HOST}${CHAT_PATH}`);
  assert.equal(seen.init.headers.get("x-ot-session-id"), upstreamSessionId(AK));
  assert.equal(seen.init.headers.get("maas_type"), "benefit");
});

test("loader.fetch: GET + 空 body 时不带 body（否则 undici 会拒绝 GET 带 body）", async () => {
  const plugin = await mod.default({}, {});
  const s = await callLoader(plugin, { url: `${SNAP_HOST}${CHAT_PATH}`, init: { method: "GET" } });
  assert.equal(s.init.body, undefined);
});

test("loader.fetch: 乱 body 不会抛错（模型名解析失败保持空）", async () => {
  const plugin = await mod.default({}, {});
  const l = await plugin.auth.loader(async () => ({ type: "api", key: AK, metadata: { sk: SK } }));
  let seen;
  const realFetch = globalThis.fetch;
  globalThis.fetch = async (url, init) => { seen = init; return new Response("{}", { status: 200 }); };
  try {
    await l.fetch(`${SNAP_HOST}${CHAT_PATH}`, { method: "POST", body: "not json at all" });
  } finally {
    globalThis.fetch = realFetch;
  }
  // 解析失败 → model 为空 → isBenefitChannel("") 为 false → 不带 maas 三头
  assert.equal(seen.headers.get("maas_type"), null);
  assert.equal(seen.headers.get("x-ot-session-id"), upstreamSessionId(AK));
});

// ---------------------------------------------------------------------------
// 响应侧：上游把错误藏在 HTTP 200 里（第四轮实测发现）
// ---------------------------------------------------------------------------

test("upstreamError: 认出 error_code / error_msg 形态", () => {
  assert.deepEqual(upstreamError('{"error_code":"4005","error_msg":"unsupported model","result":null}'),
    { code: "4005", message: "unsupported model" });
  assert.equal(upstreamError('{"id":"x","choices":[{"index":0,"message":{"content":"hi"}}]}'), null);
  assert.equal(upstreamError('{"error_code":"0000","error_msg":"","result":{}}'), null, "0000 是成功码");
  assert.equal(upstreamError("not json"), null);
  assert.deepEqual(upstreamError('{"error_msg":"only a message"}'), { code: "", message: "only a message" });
});

test("normalizeChatResponse: JSON 200 + error_code → 400 OpenAI 错误形态", async () => {
  const res = new Response('{"error_code":"4005","error_msg":"unsupported model","result":null}', {
    status: 200, headers: { "content-type": "application/json" },
  });
  const out = await normalizeChatResponse(res);
  assert.equal(out.status, 400);
  const body = JSON.parse(await out.text());
  assert.equal(body.error.message, "unsupported model");
  assert.equal(body.error.code, "4005");
});

test("normalizeChatResponse: 正常 JSON 200 原样返回", async () => {
  const ok = '{"id":"x","choices":[{"index":0,"message":{"content":"hi"}}]}';
  const out = await normalizeChatResponse(new Response(ok, { status: 200, headers: { "content-type": "application/json" } }));
  assert.equal(out.status, 200);
  assert.equal(await out.text(), ok);
});

test("normalizeChatResponse: 流式首事件就是错误 → 整条改成 400", async () => {
  const res = new Response('data:{"error_code":"4005","error_msg":"unsupported model","result":null}\ndata:\n\n', {
    status: 200, headers: { "content-type": "text/event-stream" },
  });
  const out = await normalizeChatResponse(res);
  assert.equal(out.status, 400);
  assert.equal(JSON.parse(await out.text()).error.message, "unsupported model");
});

test("normalizeChatResponse: 流式中途的错误事件改写成 {\"error\":…}，其余分片原样", async () => {
  const mid = 'data:{"id":"a","choices":[{"delta":{"content":"hi"}}]}\n\ndata:{"error_code":"4005","error_msg":"boom","result":null}\n\ndata:[DONE]\n\n';
  const out = await normalizeChatResponse(new Response(mid, { status: 200, headers: { "content-type": "text/event-stream" } }));
  assert.equal(out.status, 200);
  const text = await out.text();
  assert.match(text, /"error":\{"message":"boom"/);
  assert.ok(!text.includes("error_code"), "上游形态不能留在流里（客户端认不出）");
  assert.ok(text.startsWith('data:{"id":"a"'), "前面的正常分片要原样保留");
  assert.ok(text.endsWith("data:[DONE]\n\n"));
});

test("normalizeChatResponse: 正常流式一个字节都不改（含跨 chunk 断行与中文）", async () => {
  const enc = new TextEncoder();
  const parts = ['data:{"id":"a","choices":[{"delta":{"content":"你好', '世界"}}]}\n\ndata:[DONE]\n\n'];
  const res = new Response(new ReadableStream({
    start(c) { for (const p of parts) c.enqueue(enc.encode(p)); c.close(); },
  }), { status: 200, headers: { "content-type": "text/event-stream" } });
  assert.equal(await (await normalizeChatResponse(res)).text(), parts.join(""));
});

test("normalizeChatResponse: 上游迟迟不发首个事件时，超时后按时交出头且数据不丢", async () => {
  // 窥探必须有硬时限：上游长思考时可能几秒不发一个字节，而 reader.read()
  // 会在没有数据时一直挂着 —— 只判 Date.now() 是拦不住的。
  const enc = new TextEncoder();
  const t0 = Date.now();
  const res = new Response(new ReadableStream({
    start(c) {
      setTimeout(() => c.enqueue(enc.encode('data:{"id":"a","choices":[{"delta":{"content":"late"}}]}\n\ndata:[DONE]\n\n')), PEEK_MS + 400);
      setTimeout(() => c.close(), PEEK_MS + 800);
    },
  }), { status: 200, headers: { "content-type": "text/event-stream" } });
  const out = await normalizeChatResponse(res);
  const headMs = Date.now() - t0;
  assert.ok(headMs < PEEK_MS + 1000, `应在上限附近交出响应头，实际 ${headMs}ms`);
  const text = await out.text();
  assert.ok(text.includes("late"), "超时放弃窥探后，之后的正常分片必须照常转发");
  assert.ok(text.includes("[DONE]"));
});

test("normalizeChatResponse: 非 200、非对话内容类型一律原样", async () => {
  const bad = new Response("x", { status: 500, headers: { "content-type": "application/json" } });
  const out = await normalizeChatResponse(bad);
  assert.equal(out.status, 500);
  assert.equal(await out.text(), "x");
});

test("loader.fetch: 对话端点返回 200+error_code 时，交给宿主的是 400", async () => {
  const plugin = await mod.default({}, {});
  const s = await callLoader(plugin, {
    init: { method: "POST", body: JSON.stringify({ model: "nope", messages: [{ role: "user", content: "hi" }] }) },
    respond: async () =>
      new Response('{"error_code":"4005","error_msg":"unsupported model","result":null}', {
        status: 200, headers: { "content-type": "application/json" },
      }),
  });
  assert.equal(typeof s.res, "object");
  assert.equal(s.res.status, 400);
  assert.equal(JSON.parse(await s.res.text()).error.message, "unsupported model");
});

test("loader.fetch: 非对话路径不做响应改写", async () => {
  const plugin = await mod.default({}, {});
  const s = await callLoader(plugin, {
    url: `${SNAP_HOST}/v1/model/builtin`, init: { method: "GET" },
    respond: async () => new Response('{"error_code":"4005","error_msg":"x"}', {
      status: 200, headers: { "content-type": "application/json" },
    }),
  });
  assert.equal(s.res.status, 200, "别的路径不是我们的业务，别动");
});

// ---------------------------------------------------------------------------
// usage（0.2.4：amount = 已用、unit = tokens）
// ---------------------------------------------------------------------------

test("usage: 未登录时返回 error", async () => {
  const plugin = await mod.default({}, {});
  const u = await plugin.auth.usage(async () => undefined);
  assert.match(u.error, /未登录/);
  assert.deepEqual(u.windows, []);
});

test("usage: 凭据不完整时返回 error 而不是抛 ReferenceError", async () => {
  // 回归：catch 里用 ak/sk 做脱敏，若它们在 try 内声明，creds() 抛错后
  // catch 会再抛 ReferenceError（宿主拿到异常而非 error 字段）。
  const plugin = await mod.default({}, {});
  const u = await plugin.auth.usage(async () => ({ type: "api", key: AK })); // 只有 AK，没有 SK
  assert.equal(typeof u.error, "string");
  assert.match(u.error, /额度查询失败/);
  assert.deepEqual(u.windows, []);
});

test("usage: 凭据不完整时错误里也不会带出 AK", async () => {
  const plugin = await mod.default({}, {});
  const u = await plugin.auth.usage(async () => ({ type: "api", key: AK }));
  assert.ok(!u.error.includes(AK));
});

test("usage: used 是百分比，amount 是**已用**、limit 是总量", async () => {
  const u = await usageWith(balanceResponder({ total_quota: 10000000, total_balance: 9700000, used_amount: 300000 }));
  const w = u.windows[0];
  assert.equal(w.used, 3, "300000/10000000 = 3%");
  assert.ok(w.used >= 0 && w.used <= 100);
  assert.equal(w.limit, 10000000);
  assert.equal(w.amount, 300000, "amount 是已用，不是剩余");
  assert.equal(w.unit, "tokens", "这是每日免费 Token，不是积分");
  assert.equal(w.display, "300000 / 10000000");
});

test("usage: amount / limit 与 used 百分比自洽（宿主按 amount/limit 渲染）", () => {
  // 这条把「数字与百分比互相矛盾」的回归钉死：amount/limit 必须等于 used。
  return usageWith(balanceResponder({ total_quota: 10000000, total_balance: 7819948, used_amount: 2180052 })).then((u) => {
    const w = u.windows[0];
    assert.equal(w.amount, 2180052);
    assert.equal(w.limit, 10000000);
    assert.equal(round1((w.amount / w.limit) * 100), w.used);
    assert.equal(w.used, 21.8);
  });
});

test("usage: balance 文本只有「数量 + 单位」（宿主会自动追加 left）", async () => {
  const u = await usageWith(balanceResponder({ total_quota: 10000000, total_balance: 7819948, used_amount: 2180052 }));
  assert.equal(u.balance, "7819948 tokens");
  assert.doesNotMatch(u.balance, /剩余|left/);
});

test("usage: 字段缺失时回退 daily_token_limit / daily_tokens_used", async () => {
  const u = await usageWith(balanceResponder({ daily_token_limit: 10000000, daily_tokens_used: 2500000, total_balance: 7500000 }));
  const w = u.windows[0];
  assert.equal(w.limit, 10000000);
  assert.equal(w.amount, 2500000);
  assert.equal(w.used, 25);
});

test("usage: 没有 used 字段时由 quota - balance 反推", async () => {
  const u = await usageWith(balanceResponder({ total_quota: 10000000, total_balance: 9000000 }));
  const w = u.windows[0];
  assert.equal(w.amount, 1000000);
  assert.equal(w.used, 10);
});

test("usage: 没有 balance 字段时由 quota - used 反推", async () => {
  const u = await usageWith(balanceResponder({ total_quota: 10000000, used_amount: 1000000 }));
  assert.match(u.balance, /9000000/);
});

test("usage: 余额字段为 0 是合法值（不会被 || 吞成 undefined）", async () => {
  const u = await usageWith(balanceResponder({ total_quota: 10000000, total_balance: 0, used_amount: 10000000 }));
  const w = u.windows[0];
  assert.equal(w.used, 100);
  assert.equal(w.amount, 10000000);
});

test("usage: 拿不到 quota 时不填 limit/amount，也不产生 NaN", async () => {
  const u = await usageWith(balanceResponder({ total_balance: 5000 }));
  const w = u.windows[0];
  assert.equal(w.limit, undefined);
  assert.equal(w.amount, undefined);
  assert.equal(w.used, 0);
  assert.ok(Number.isFinite(w.used));
  assert.match(w.display, /5000/);
});

test("usage: 完全空响应也不抛错", async () => {
  const u = await usageWith(balanceResponder({}));
  assert.equal(u.windows.length, 1);
  assert.ok(Number.isFinite(u.windows[0].used));
});

// 🔴 2026-10-19：插件不再自己画签到状态行。
//    原来那行读 claim.create_time，而该字段是权益记录的创建时间，从不随签到
//    推进（两个真实账号上它与 update_time 相同、落在首次登录时刻；8 种请求
//    变体都没有让它动过），于是卡片上永远写着「今日未签」—— 用户开了自动签到
//    也还是这句。签到结果由宿主从 plugin-checkin.json 显示，插件不该再画一份。
test("usage: 不再画自己的「今日签到」状态行（宿主负责）", async () => {
  for (const claimTime of [Date.now(), 0, Date.now() - 86400_000]) {
    const u = await usageWith(balanceResponder({ total_quota: 10000000, total_balance: 9000000, used_amount: 1000000 }, claimTime));
    assert.equal(u.windows.length, 1, "只剩额度窗口");
    assert.equal(u.windows[0].name, "每日免费 Token");
    for (const w of u.windows) {
      assert.doesNotMatch(String(w.display ?? ""), /未签|已签/, "任何窗口都不该再出现签到判断");
    }
  }
});

// 断言的是「真实行为」：usage 钩子现在只打余额接口这一个请求。
test("usage: 不再为签到状态多打一次 claim 端点", async () => {
  const urls = [];
  const respond = async (url) => {
    urls.push(String(url));
    return new Response(JSON.stringify({ result: { total_quota: 10000000, total_balance: 9000000, used_amount: 1000000 } }), { status: 200 });
  };
  await usageWith(respond);
  assert.equal(urls.filter((u) => u.includes("benefit/claim")).length, 0);
  assert.equal(urls.filter((u) => u.includes("tokens/balance")).length, 1);
});

test("usage: 额度窗口在任何路径下 used 都不为 NaN（宿主会直接渲染）", async () => {
  const bodies = [
    { total_quota: 10000000, total_balance: 9700000, used_amount: 300000 },
    { total_quota: 0, total_balance: 0 },
    { total_balance: 1 },
    {},
    { total_quota: "abc", used_amount: "def" },
    { total_quota: 100, total_balance: 200 },
  ];
  for (const b of bodies) {
    const u = await usageWith(balanceResponder(b));
    for (const w of u.windows) {
      assert.ok(Number.isFinite(w.used), `used 必须是有限数: ${JSON.stringify(b)} → ${w.used}`);
    }
    assert.ok(u.windows[0].limit === undefined || Number.isFinite(u.windows[0].limit));
    assert.ok(u.windows[0].amount === undefined || Number.isFinite(u.windows[0].amount));
  }
});

test("usage: 余额接口失败 → 返回 error 而不是抛错", async () => {
  const u = await usageWith(async (url) => {
    if (String(url).includes("tokens/balance")) return new Response("boom", { status: 500 });
    return new Response(JSON.stringify({ result: {} }), { status: 200 });
  });
  assert.match(u.error, /额度/);
  assert.deepEqual(u.windows, []);
});

test("usage: 余额查询不带会话头（opengw 不是对话会话，且登录依赖它）", async () => {
  const seen = [];
  await usageWith(async (url, init) => {
    seen.push({ url: String(url), headers: init.headers });
    if (String(url).includes(STATS_PATH)) return jsonResponse(statsPayload());
    return new Response(JSON.stringify({ result: { total_quota: 10, total_balance: 5, used_amount: 5 } }), { status: 200 });
  });
  assert.equal(seen.length, 2, "积分账 + token 池各一次");
  for (const { headers } of seen) {
    assert.equal(headers["x-ot-session-id"], undefined, "额度类接口不该带会话头");
  }
  // 积分账走 snap 引擎：必须带 snap-manager 前缀与 agent-type 可选头
  const stats = seen.find((s) => s.url.includes(STATS_PATH));
  assert.equal(stats.headers["agent-type"], AGENT_TYPE_HEADER["agent-type"], "snap 侧接口带 agent-type");
  assert.match(stats.headers.Authorization, /agent-type/);
  // token 池走 opengw：不额外加头
  const pool = seen.find((s) => s.url.includes("tokens/balance"));
  assert.equal(pool.headers["agent-type"], undefined);
  assert.match(pool.headers.Authorization, /SignedHeaders=content-type;host;x-sdk-date, Signature=/);
});

// ---------------------------------------------------------------------------
// usage：积分账（snap 侧）—— 用户控制台上的 12000+ 就是它
// ---------------------------------------------------------------------------

/** 积分账 + token 池。任一传 undefined 表示该接口不可用。 */
const accountsResponder = (credits, balance) => async (url) => {
  if (String(url).includes(STATS_PATH)) {
    return credits === undefined
      ? jsonResponse({ error_code: "APIG.0502", error_msg: "service unavailable" }, 500)
      : jsonResponse(credits);
  }
  if (balance === undefined) return jsonResponse({ error_code: "4000", error_msg: "invalid channel, group not found" });
  return jsonResponse({ result: balance });
};

test("usage: 积分账是主窗口且带分桶明细（aside），token 池下线后仍能正常展示", async () => {
  const u = await usageWith(accountsResponder(statsPayload(), undefined));
  assert.deepEqual(u.windows.map((w) => w.name), ["基础积分", "福利积分", "积分"]);
  assert.equal(u.windows[0].aside, true, "分桶明细必须标 aside，不能因小桶用完停掉整个账号");
  assert.equal(u.windows[1].aside, true);
  const w = u.windows.find((x) => x.name === "积分");
  assert.equal(w.unit, "积分");
  assert.equal(w.limit, 12500);
  assert.equal(w.amount, 337.2, "amount 是已用");
  assert.equal(w.used, 2.7, "337.22/12500 = 2.7%");
  assert.equal(w.display, "剩余 12162.8 / 12500 · 体验版 到期 2026-11-12");
  assert.equal(w.resetsAt, new Date(Date.parse("2026-11-12T00:00:00+08:00")).toISOString());
  assert.equal(w.aside, undefined, "总积分窗口绝不能标 aside");
  assert.equal(u.signIn, "renewed");
  assert.equal(u.plan, "体验版");
  assert.match(u.balance, /12162\.8 积分/);
});

test("usage: 两本账都在时各画各的窗口，互不折算", async () => {
  const u = await usageWith(accountsResponder(statsPayload(), { total_quota: 10000000, total_balance: 7819948, used_amount: 2180052 }));
  assert.deepEqual(u.windows.map((w) => w.name), ["基础积分", "福利积分", "积分", "每日免费 Token"]);
  const total = u.windows.find((w) => w.name === "积分");
  const pool = u.windows.find((w) => w.name === "每日免费 Token");
  assert.equal(total.unit, "积分");
  assert.equal(pool.unit, "tokens");
  assert.equal(pool.used, 21.8);
});

test("usage: 积分窗口 amount / limit 与 used 百分比自洽（宿主按 amount/limit 渲染）", async () => {
  const u = await usageWith(accountsResponder(statsPayload(), undefined));
  const w = u.windows.find((x) => x.name === "积分");
  assert.equal(w.amount, 337.2);
  assert.equal(w.limit, 12500);
  assert.equal(w.used, 2.7);
  assert.equal(round1((w.amount / w.limit) * 100), w.used);
});

test("usage: 第二个账号（不同套餐/额度/到期日）也各画各的", async () => {
  const second = statsPayload({
    end_date: "2026-11-17",
    package: { package_name_cn: "体验版", is_credit_package: true, is_token_package: false },
    metrics: [
      { name: "usageTotalPackageCredit", package_credit_amount: 7500, package_credit_used: 24.3, package_credit_remain: 7475.7 },
    ],
  });
  // 用第二个账号的凭据跑，签名必须是拿这组 AK/SK 算的
  const u = await usageWith(accountsResponder(second, undefined), "LTAI5tSECONDACCOUNT000", "SKsecond000000000000000000000000000000000");
  assert.equal(u.balance, "7475.7 积分");
  assert.equal(u.windows[0].limit, 7500);
  assert.match(u.windows[0].display, /2026-11-17/);
  assert.equal(u.windows[0].aside, undefined);
});

test("usage: 积分用不完会作废 —— 套餐到期日写进 display 与 resetsAt，总积分不标 aside", async () => {
  const u = await usageWith(accountsResponder(statsPayload(), undefined));
  const w = u.windows.find((x) => x.name === "积分");
  assert.match(w.display, /体验版/);
  assert.match(w.display, /2026-11-12/);
  assert.ok(w.resetsAt);
  assert.ok(!("aside" in w), "总积分窗口不该出现 aside");
});

test("usage: 没有总额度字段时不产生 NaN（只报剩余）", async () => {
  const payload = statsPayload({
    metrics: [{ name: "usageTotalPackageCredit", package_credit_remain: 42, package_credit_amount: 0, package_credit_used: 0 }],
  });
  const u = await usageWith(accountsResponder(payload, undefined));
  const w = u.windows[0];
  assert.equal(w.used, 0);
  assert.ok(Number.isFinite(w.used));
  assert.equal(w.limit, undefined);
  assert.match(w.display, /42/);
});

test("usage: 非积分账户（旧 Token 计费）给出可读原因，而不是「失败」", async () => {
  const payload = statsPayload({
    package: { package_name_cn: "老套餐", is_credit_package: false, is_token_package: true },
    metrics: [],
  });
  const u = await usageWith(accountsResponder(payload, undefined));
  assert.match(u.error, /Token 计费账户/);
  assert.deepEqual(u.windows, []);
});

test("usage: 积分接口挂了但 token 池还在 → 照常出窗口，不整体报错", async () => {
  const u = await usageWith(accountsResponder(undefined, { total_quota: 10000000, total_balance: 9000000, used_amount: 1000000 }));
  assert.equal(u.windows.length, 1);
  assert.equal(u.windows[0].name, "每日免费 Token");
  assert.equal(u.error, undefined);
});

test("usage: 两本账都取不到 → error（不画空窗口）", async () => {
  const u = await usageWith(accountsResponder(undefined, undefined));
  assert.match(u.error, /积分账|额度/);
  assert.deepEqual(u.windows, []);
});

test("usage: 积分窗口的 used 在任何脏数据下都不为 NaN", async () => {
  const bodies = [
    statsPayload(),
    { metrics: [{ name: "usageTotalPackageCredit", package_credit_amount: "abc", package_credit_used: "def" }] },
    { metrics: [{ name: "usageTotalPackageCredit", package_credit_amount: 100, package_credit_used: 200 }] },
    { metrics: null },
    {},
  ];
  for (const b of bodies) {
    const u = await usageWith(accountsResponder(b, undefined));
    for (const w of u.windows) {
      assert.ok(Number.isFinite(w.used), `used 必须是有限数: ${JSON.stringify(b)} → ${w.used}`);
      assert.ok(w.amount === undefined || Number.isFinite(w.amount));
      assert.ok(w.limit === undefined || Number.isFinite(w.limit));
    }
  }
});

test("usage: 积分出现负已用 / 剩余超总额时夹住，不画负百分比、不倒欠", async () => {
  // 上游退积分或统计回滚时会给负数/越界值；宿主会照单渲染成 "-0.1%" 与 "13000 / 12500"
  const negative = await usageWith(
    accountsResponder(
      statsPayload({
        metrics: [{ name: "usageTotalPackageCredit", package_credit_amount: 12500, package_credit_used: -10, package_credit_remain: 12510 }],
      }),
      undefined,
    ),
  );
  assert.equal(negative.windows[0].used, 0);
  assert.equal(negative.windows[0].amount, 0);
  // display / balance 用的是 remain，也必须夹住 —— 否则画成「12510 / 12500」
  assert.match(negative.windows[0].display, /^剩余 12500 \/ 12500/);
  assert.doesNotMatch(negative.balance, /12510/);

  // 已用 > 总额（统计滞后）→ 夹到 100%，amount 不超过 limit
  const over = await usageWith(
    accountsResponder(
      statsPayload({
        metrics: [{ name: "usageTotalPackageCredit", package_credit_amount: 12500, package_credit_used: 99999, package_credit_remain: 0 }],
      }),
      undefined,
    ),
  );
  assert.equal(over.windows[0].used, 100);
  assert.equal(over.windows[0].amount, 12500);
});

test("usage: 积分与 token 池并行取（串行会吃掉宿主 20 秒预算的两倍）", async () => {
  const started = [];
  let release;
  const gate = new Promise((r) => { release = r; });
  const respond = async (url) => {
    started.push(String(url));
    await gate; // 谁先到都得等闸门，串行实现会在这里卡死（第二个请求永远发不出）
    if (String(url).includes(STATS_PATH)) return jsonResponse(statsPayload());
    return jsonResponse({ result: { total_quota: 10, total_balance: 5, used_amount: 5 } });
  };
  const pending = usageWith(respond);
  await new Promise((r) => setTimeout(r, 30));
  assert.equal(started.length, 2, `两个账接口必须同时在飞，实际只发了 ${started.length} 个`);
  release();
  const u = await pending;
  assert.deepEqual(u.windows.map((w) => w.name), ["基础积分", "福利积分", "积分", "每日免费 Token"]);
});

test("redact: 上游错误体里回显的 AK/SK 会被擦掉", async () => {
  const AK2 = "LTAI5tFAKEKEY000000000";
  const SK2 = "FAKESECRET0000000000000000000000000000";
  assert.equal(
    redact(`the access key ${AK2} is malformed`, AK2, SK2),
    "the access key *** is malformed",
  );
  assert.equal(redact(`bad ${SK2} here`, AK2, SK2), "bad *** here");
  // 太短的串不擦，免得把正常文本切碎
  assert.equal(redact("abc is fine", "abc", ""), "abc is fine");
  assert.equal(redact("", AK2, SK2), "");
});

test("authorize: 上游回显 Access Key 时，失败信息里不能带凭据", async () => {
  const plugin = await mod.default({}, {});
  const real = globalThis.fetch;
  const AK2 = "LTAI5tFAKEKEY000000000";
  const SK2 = "FAKESECRET0000000000000000000000000000";
  globalThis.fetch = async () => new Response(
    JSON.stringify({ error_msg: `Bad request: the access key ${AK2} is malformed`, error_code: "APIG.0602" }),
    { status: 400 },
  );
  try {
    const r = await plugin.auth.methods[0].authorize({ credential: `${AK2}:${SK2}` });
    assert.equal(r.type, "failed");
    const dump = JSON.stringify(r);
    assert.ok(!dump.includes(AK2), "失败信息里不能有 AK");
    assert.ok(!dump.includes(SK2), "失败信息里不能有 SK");
    assert.match(r.error, /malformed/, "错误原因要保留，便于排查");
  } finally {
    globalThis.fetch = real;
  }
});

// ---------------------------------------------------------------------------
// checkin
// ---------------------------------------------------------------------------

test("checkin: 未登录 → inactive", async () => {
  const plugin = await mod.default({}, {});
  assert.equal((await plugin.auth.checkin(async () => undefined)).outcome, "inactive");
});

test("checkin: 钩子打的是 snap 的活动接口，不再碰 opengw 的 benefit/claim", async () => {
  const plugin = await mod.default({}, {});
  const real = globalThis.fetch;
  const f = opsResponder({ delivery: deliveryOf([dailyCampaign({ status: "CONFIRMED", claimable: false })]) });
  globalThis.fetch = f;
  try {
    const got = await plugin.auth.checkin(async () => ({ type: "api", key: AK, metadata: { sk: SK } }));
    assert.equal(got.outcome, "done");
    assert.equal(f.calls.filter((c) => c.path.includes("benefit/claim")).length, 0, "福利通道不是签到");
    assert.deepEqual(f.calls.map((c) => c.path), ["/v1/ops/delivery"]);
  } finally {
    globalThis.fetch = real;
  }
});

test("checkin: 活动不在期 → ineligible（不是 failed，宿主不必反复重试）", async () => {
  const plugin = await mod.default({}, {});
  const real = globalThis.fetch;
  globalThis.fetch = opsResponder({ delivery: deliveryOf([dailyCampaign({ status: null, claimable: false })]) });
  try {
    const got = await plugin.auth.checkin(async () => ({ type: "api", key: AK, metadata: { sk: SK } }));
    assert.equal(got.outcome, "ineligible");
  } finally {
    globalThis.fetch = real;
  }
});

test("checkin: 网络失败 → failed（宿主 30 分钟后重试）", async () => {
  const plugin = await mod.default({}, {});
  const real = globalThis.fetch;
  globalThis.fetch = async () => { throw new Error("network blip"); };
  try {
    const got = await plugin.auth.checkin(async () => ({ type: "api", key: AK, metadata: { sk: SK } }));
    assert.equal(got.outcome, "failed");
  } finally {
    globalThis.fetch = real;
  }
});

// ---------------------------------------------------------------------------
// provider.models
// ---------------------------------------------------------------------------

test("provider.models: 无凭据时回退静态列表", async () => {
  const plugin = await mod.default({}, {});
  const base = { "GLM-5.2": { id: "GLM-5.2", name: "GLM-5.2" } };
  assert.deepEqual(await plugin.provider.models({ models: base }, { auth: undefined }), base);
});

/** 造一份 `/v1/model/builtin` 应答（字段照抄 2026-10-21 实测）。 */
const builtin = (rows, extra = {}) => new Response(JSON.stringify({ count: rows.length, builtinModels: rows, ...extra }), { status: 200 });
const bm = (model_id, o = {}) => ({ model_id, model_name: o.name ?? model_id, model_category: "文本生成", enable: true, display_enabled: true, channel_source: "codearts", supports_images: false, ...o });

test("provider.models: 读的是 snap 的 /v1/model/builtin，不是已下线的 opengw /gateway/config", async () => {
  // 🔴 这是本次改动的核心：opengw 的清单接口 2026-10-20 起永久回 4000，
  //    「重新获取模型」从此永远拿不到新模型。必须钉死打的是 snap 那条。
  const plugin = await mod.default({}, {});
  const real = globalThis.fetch;
  let seenUrl;
  globalThis.fetch = async (u) => { seenUrl = String(u); return builtin([bm("GLM-5.2")]); };
  try {
    await plugin.provider.models({ models: {} }, { auth: { type: "api", key: AK, metadata: { sk: SK } } });
  } finally { globalThis.fetch = real; channelCache.clear(); }
  assert.equal(seenUrl, `${SNAP_HOST}${BUILTIN_MODELS_PATH}`);
  assert.doesNotMatch(seenUrl, /gateway\/config|opengw/);
});

test("provider.models: 云端清单里的退役模型同样被过滤掉", async () => {
  const plugin = await mod.default({}, {});
  const real = globalThis.fetch;
  globalThis.fetch = async () => builtin([
    bm("deepseek-v4-pro-0813"),
    bm("deepseek-v4.1-flash"),
  ]);
  try {
    const r = await plugin.provider.models({ models: {} }, { auth: { type: "api", key: AK, metadata: { sk: SK } } });
    assert.equal(r["deepseek-v4-pro-0813"], undefined, "退役模型不该被发布（否则宿主轮询到就是不带 failover 的 400）");
    assert.ok(r["deepseek-v4.1-flash"]);
  } finally {
    globalThis.fetch = real;
    channelCache.clear();
  }
});

test("provider.models: 华为新上的模型刷新就能出现（这就是「重新获取模型」的意义）", async () => {
  const plugin = await mod.default({}, {});
  const real = globalThis.fetch;
  globalThis.fetch = async () => builtin([
    bm("brand-new-2027", { name: "Brand New 2027" }),
    bm("glm-5.3"),
  ]);
  try {
    const r = await plugin.provider.models({ models: {} }, { auth: { type: "api", key: AK, metadata: { sk: SK } } });
    assert.ok(r["brand-new-2027"], "上游新模型必须出现在返回里");
    assert.equal(r["brand-new-2027"].name, "Brand New 2027", "名字取上游的 model_name");
  } finally { globalThis.fetch = real; channelCache.clear(); }
});

test("provider.models: enable=false / display_enabled=false 的模型不发布", async () => {
  // 实测：两个 VL 模型 display_enabled=false —— IDE 的下拉里根本不显示它们。
  // 发布一个 IDE 都不给的模型 = 诱惑用户选中一个上游不认的 id。
  const plugin = await mod.default({}, {});
  const real = globalThis.fetch;
  globalThis.fetch = async () => builtin([
    bm("GLM-5.2"),
    bm("Qwen3-VL-235B", { display_enabled: false, supports_images: true }),
    bm("kimi-k2.6-vl", { display_enabled: false, supports_images: true }),
    bm("disabled-model", { enable: false }),
  ]);
  try {
    const r = await plugin.provider.models({ models: {} }, { auth: { type: "api", key: AK, metadata: { sk: SK } } });
    assert.ok(r["GLM-5.2"]);
    for (const id of ["Qwen3-VL-235B", "kimi-k2.6-vl", "disabled-model"]) {
      assert.equal(r[id], undefined, `${id} 上游说不显示/停用，就不该出现在清单里`);
    }
  } finally { globalThis.fetch = real; channelCache.clear(); }
});

test("provider.models: -vl 专用视觉模型被过滤；非 -vl 的 supports_images=true 正确标 image:true", async () => {
  const plugin = await mod.default({}, {});
  const real = globalThis.fetch;
  globalThis.fetch = async () => builtin([
    bm("some-vl", { supports_images: true }),
    bm("glm-5.3-flash", { supports_images: true }),
    bm("glm-5.3", { supports_images: false }),
  ]);
  try {
    const r = await plugin.provider.models({ models: {} }, { auth: { type: "api", key: AK, metadata: { sk: SK } } });
    assert.equal(r["some-vl"], undefined, "-vl 模型应被过滤");
    assert.equal(hostView(r["glm-5.3-flash"]).image, true);
    assert.equal(hostView(r["glm-5.3-flash"]).imageSaid, true);
    assert.equal(hostView(r["glm-5.3"]).image, false);
    assert.equal(hostView(r["glm-5.3"]).imageSaid, true);
  } finally { globalThis.fetch = real; channelCache.clear(); }
});

test("provider.models: channel_source=codearts 写进本账号的 channel 表（走 agent 通道）", async () => {
  const plugin = await mod.default({}, {});
  const real = globalThis.fetch;
  globalThis.fetch = async () => builtin([
    bm("glm-5.3", { channel_source: "codearts" }),
    bm("legacy-benefit-model", { channel_source: "benefit" }),
    bm("mystery-channel", { channel_source: "" }),
  ]);
  try {
    await plugin.provider.models({ models: {} }, { auth: { type: "api", key: AK, metadata: { sk: SK } } });
    const mine = channelCache.get(AK);
    assert.equal(mine.get("glm-5.3"), "agent", "channel_source=codearts → 不带福利三头");
    assert.equal(mine.get("legacy-benefit-model"), "benefit");
    assert.equal(mine.has("mystery-channel"), false, "空 channel_source 不记判定，留给黑名单兜底");
  } finally { globalThis.fetch = real; channelCache.clear(); }
});

test("provider.models: 云端清单是**权威**——被上游下架的静态模型必须从选择器里消失", async () => {
  // 🔴 与 0.2.21 之前的「叠加」语义相反，这是有意的：留着下架模型 = 让宿主继续
  //    轮询一个 404，而 magpie 对不带额度关键词的错误不 failover（整组直接失败）。
  //    RETIRED_MODELS 就是手工补这个洞的产物 —— 现在让云端自己说了算。
  const plugin = await mod.default({}, {});
  const real = globalThis.fetch;
  globalThis.fetch = async () => builtin([bm("glm-5.3")]);
  try {
    const base = codeartsModels();
    const r = await plugin.provider.models({ models: base }, { auth: { type: "api", key: AK, metadata: { sk: SK } } });
    assert.ok(r["glm-5.3"]);
    assert.equal(r["GLM-5.2"], undefined, "上游清单里没有它，就该消失");
    assert.equal(r["openpangu-2.0-pro"], undefined);
  } finally { globalThis.fetch = real; channelCache.clear(); }
});

test("provider.models: 用户自己加进配置的模型不会被云端清单抹掉", async () => {
  const plugin = await mod.default({}, {});
  const real = globalThis.fetch;
  globalThis.fetch = async () => builtin([bm("glm-5.3")]);
  try {
    const base = { ...codeartsModels(), "my-own-alias": { id: "my-own-alias", name: "我的别名" } };
    const r = await plugin.provider.models({ models: base }, { auth: { type: "api", key: AK, metadata: { sk: SK } } });
    assert.deepEqual(r["my-own-alias"], base["my-own-alias"], "不归本插件管的条目原样保留");
    assert.ok(r["glm-5.3"]);
  } finally { globalThis.fetch = real; channelCache.clear(); }
});

test("provider.models: 补回 capabilities.input.image（钩子路径不走 modalities）", async () => {
  const plugin = await mod.default({}, {});
  const real = globalThis.fetch;
  globalThis.fetch = async () => builtin([
    bm("glm-5.3"),
    bm("GLM-5.2"),
    bm("brand-new-model"),
  ]);
  try {
    const r = await plugin.provider.models({ models: {} }, { auth: { type: "api", key: AK, metadata: { sk: SK } } });
    // 🔴 宿主对 provider.models 的返回值是**原样采用**的，不走 modalities 转换 ——
    // 这里写 modalities 会被静默丢掉，imageSaid 永远是 false
    for (const id of ["glm-5.3", "GLM-5.2", "brand-new-model"]) {
      const seen = hostView(r[id]);
      assert.equal(seen.imageSaid, true, `${id} 必须明确声明，不能是「没说」`);
      assert.equal(seen.image, false, `${id} 实测不收图（带图 → 406 not multimodal）`);
      assert.deepEqual(seen.inputs, ["text"], `${id} 只声明文本输入`);
      assert.deepEqual(seen.outputs, ["text"]);
      assert.equal(r[id].modalities, undefined, "这条路上 modalities 是死字段");
    }
  } finally {
    globalThis.fetch = real;
    channelCache.clear();
  }
});

test("provider.models: 内置清单没有 context_window/max_tokens 时沿用静态兜底，不猜", async () => {
  // 实测：`/v1/model/builtin` 一个上限字段都不返回。不沿用兜底的话，limit 会变成
  // undefined 或 0 —— 前者让宿主按默认走，后者会被当成「不设限」。
  // 用带**非零** context 的兜底来钉：0 在两边都成立，测不出区别。
  const plugin = await mod.default({}, {});
  const real = globalThis.fetch;
  globalThis.fetch = async () => builtin([bm("glm-5.3"), bm("mystery")]);
  try {
    const base = codeartsModels();
    base["glm-5.3"] = { ...base["glm-5.3"], limit: { context: 128000, output: 8192 } };
    const r = await plugin.provider.models({ models: base }, { auth: { type: "api", key: AK, metadata: { sk: SK } } });
    assert.equal(r["glm-5.3"].limit.context, 128000, "云端没说 → 沿用配置里已有的值");
    assert.equal(r["glm-5.3"].limit.output, 8192);
    assert.equal(r["mystery"].limit.context, 0, "兜底里没有的模型也不能凭空造一个正数");
    assert.equal(r["mystery"].limit.output, MAX_OUTPUT_TOKENS, "output 兜底收敛到网关硬上限 65536");
  } finally { globalThis.fetch = real; channelCache.clear(); }
});

test("provider.models: 云端给了 max_tokens 也要收敛到参数上限", async () => {
  const plugin = await mod.default({}, {});
  const real = globalThis.fetch;
  globalThis.fetch = async () => builtin([bm("glm-5.3", { max_tokens: 393216, context_window: 1000000 })]);
  try {
    const r = await plugin.provider.models({ models: {} }, { auth: { type: "api", key: AK, metadata: { sk: SK } } });
    assert.equal(r["glm-5.3"].limit.output, MAX_OUTPUT_TOKENS, "393216 是模型能力，不是参数允许的上限");
    assert.equal(r["glm-5.3"].limit.context, 1000000);
  } finally { globalThis.fetch = real; channelCache.clear(); }
});

test("provider.models: 换账号时清掉上一个账号的 channel 判定", async () => {
  const plugin = await mod.default({}, {});
  const real = globalThis.fetch;
  // 上一个账号留下的判定
  channelTable(AK).set("stale-model", "agent");
  globalThis.fetch = async () => builtin([bm("another-model", { channel_source: "benefit" })]);
  try {
    await plugin.provider.models({ models: {} }, { auth: { type: "api", key: AK, metadata: { sk: SK } } });
    const mine = channelCache.get(AK);
    assert.equal(mine.has("stale-model"), false, "本账号的旧判定必须被清掉");
    assert.equal(mine.get("another-model"), "benefit");
  } finally {
    globalThis.fetch = real;
    channelCache.clear();
  }
});

test("provider.models: 拉取失败不清缓存，并把原因抛给宿主（宿主显示 listError）", async () => {
  const plugin = await mod.default({}, {});
  const real = globalThis.fetch;
  channelTable(AK).set("keep-me", "agent");
  globalThis.fetch = async () => new Response(JSON.stringify({ error_code: "TM.00002001", error_msg: "boom" }), { status: 200 });
  try {
    await assert.rejects(
      () => plugin.provider.models({ models: {} }, { auth: { type: "api", key: AK, metadata: { sk: SK } } }),
      /模型清单获取失败/,
    );
    assert.equal(channelTable(AK).get("keep-me"), "agent", "拉不到清单时旧判定必须保留");
  } finally {
    globalThis.fetch = real;
    channelCache.clear();
  }
});

test("provider.models: 清单里有 null 元素不会打断整份列表", async () => {
  const plugin = await mod.default({}, {});
  const real = globalThis.fetch;
  globalThis.fetch = async () => new Response(JSON.stringify({
    count: 3, builtinModels: [null, 42, bm("good-model")],
  }), { status: 200 });
  try {
    const r = await plugin.provider.models({ models: {} }, { auth: { type: "api", key: AK, metadata: { sk: SK } } });
    assert.ok(r["good-model"], "正常元素要留下来");
  } finally {
    globalThis.fetch = real;
    channelCache.clear();
  }
});

test("channelCache: 两个账号的通道判定互不影响", async () => {
  const plugin = await mod.default({}, {});
  const real = globalThis.fetch;
  const OTHER = "LTAI5tOTHERACCOUNT";
  try {
    globalThis.fetch = async () => builtin([bm("m-agent", { channel_source: "codearts" })]);
    await plugin.provider.models({ models: {} }, { auth: { type: "api", key: AK, metadata: { sk: SK } } });

    globalThis.fetch = async () => builtin([bm("m-benefit", { channel_source: "benefit" })]);
    await plugin.provider.models({ models: {} }, { auth: { type: "api", key: OTHER, metadata: { sk: SK } } });

    assert.equal(channelTable(AK).get("m-agent"), "agent", "账号 A 的判定不能被账号 B 抹掉");
    assert.equal(channelTable(OTHER).get("m-benefit"), "benefit");
    assert.equal(channelTable(AK).has("m-benefit"), false);
    assert.equal(isBenefitChannel("m-agent", "", AK), false);
    assert.equal(isBenefitChannel("m-agent", "", OTHER), true, "B 账号没有这条判定 → 按黑名单回退");
  } finally {
    globalThis.fetch = real;
    channelCache.clear();
  }
});

test("provider.models: 云端没有 limit 时 context 为 0、output 收敛到网关硬上限 65536", async () => {
  const plugin = await mod.default({}, {});
  const real = globalThis.fetch;
  globalThis.fetch = async () => builtin([bm("mystery"), bm("mystery-shown")]);
  try {
    const r = await plugin.provider.models({ models: {} }, { auth: { type: "api", key: AK, metadata: { sk: SK } } });
    assert.equal(r.mystery.limit.context, 0, "0 = 不设限，是唯一诚实的默认值");
    assert.equal(r.mystery.limit.output, MAX_OUTPUT_TOKENS);
  } finally {
    globalThis.fetch = real;
  }
});

// 🔴 magpie 给插件的 auth.usage / auth.checkin 钩子只有 20 秒
// （internal/provider/plugin_usage.go 的 context.WithTimeout），从钩子被调起
// 那一刻开始走。插件单次请求的预算必须留出余量，否则上游一慢就是
// 「宿主先放弃、插件后报超时」—— 卡片显示「暂时无法获取最新额度」、
// 签到记成 failed。0.2.12 之前 envelope 默认 30 秒，比宿主的期限还长。
test("envelope 的默认超时必须在 magpie 的 20 秒钩子期限内留足余量", () => {
  const src = readFileSync(new URL("../index.mjs", import.meta.url), "utf8");
  const m = src.match(/async function envelope\(path[^)]*timeout = ([\d_]+)/);
  assert.ok(m, "找不到 envelope 的默认超时");
  const t = Number(m[1].replace(/_/g, ""));
  assert.ok(t < 20_000, `envelope 默认超时 ${t}ms 必须小于 20000ms`);
  assert.ok(20_000 - t >= 4_000, `要给宿主留足余量，实际只剩 ${20_000 - t}ms`);
});

test("签到链上没有任何一处另设更长的超时，且共用同一条 deadline", () => {
  const src = readFileSync(new URL("../index.mjs", import.meta.url), "utf8");
  // 扫描范围必须覆盖真正发请求的那些函数，而不只是钩子这一小段：
  // opsClaim / opsConfirm / checkinFlow 里塞个 30s 以前是扫不到的。
  const from = src.indexOf("function opsClaim(");
  const to = src.indexOf("async function fetchBuiltinModels(");
  assert.ok(from > 0 && to > from, "扫描范围没找到，检查函数名是否改了");
  const chain = src.slice(from, to);
  assert.ok(!/timeout\s*:/.test(chain), "签到链上不该给单个请求另设超时（会越过宿主 20s）");
  // 三步必须都拿到同一个 deadline（以及同一个 fetcher：测试注入的那个）
  assert.match(chain, /const opts = \{ deadline, fetcher \}/, "checkinFlow 应把 deadline 收成一个 opts");
  const passOpts = (chain.match(/, opts\)/g) ?? []).length;
  assert.ok(passOpts >= 3, `delivery/claim/confirm 都应带上 opts，实际 ${passOpts} 处`);
});

test("snapEnvelope: 有 deadline 时重发按剩余时间算，见底就不再发", async () => {
  // 直接钉行为：两次都 401，第一次几乎吃光预算 → 不该再发第二次
  let calls = 0;
  const real = globalThis.fetch;
  globalThis.fetch = async () => {
    calls += 1;
    if (calls === 1) {
      // 模拟第一次请求耗时逼近预算
      const until = Date.now() + 5_900;
      while (Date.now() < until) { /* 忙等：只在测试里，5.9s */ }
    }
    return jsonResponse({ error_code: "APIG.0301", error_msg: "verify ak sk signature fail" }, 401);
  };
  try {
    await assert.rejects(
      () => snapEnvelope(STATS_PATH, { ak: AK, sk: SK, deadline: Date.now() + 6_000 }),
      (e) => e.errorCode === "APIG.0301",
    );
  } finally {
    globalThis.fetch = real;
  }
  assert.equal(calls, 1, "预算见底时不该再发重发请求");
});

// ---------------------------------------------------------------------------
// 0.2.23：与社区插件（magpie-community/plugins/codearts）对比后吸纳的几处
// ---------------------------------------------------------------------------

test("normalizeChatBody: 去掉 model 上的 codearts/ 前缀（上游只认裸 id）", () => {
  // 实测：`codearts/glm-5.3` 原样发上去回
  //   404 {"error_code":"InferHub.002002009.404","error_msg":"The model is not registered"}
  const got = JSON.parse(normalizeChatBody(JSON.stringify({ model: "codearts/glm-5.3", messages: [], stream: false })));
  assert.equal(got.model, "glm-5.3");
  // 别的 provider 的前缀不替人改（这段代码只负责自己这一层）
  assert.equal(normalizeChatBody(JSON.stringify({ model: "openrouter/x", stream: false })), null);
  // 裸 id / 非字符串 / 没有 model 一律不动
  assert.equal(normalizeChatBody(JSON.stringify({ model: "glm-5.3", stream: false })), null);
  assert.equal(normalizeChatBody(JSON.stringify({ model: 42, stream: false })), null);
  assert.equal(normalizeChatBody(JSON.stringify({ stream: false })), null);
  // 剥完必须**真的**算改写过（changed=true）：否则调用方沿用旧 body 去签名，
  // 发出去的内容与签名对不上。
  assert.notEqual(normalizeChatBody(JSON.stringify({ model: "codearts/GLM-5.2" })), null);
  assert.equal(bareModelId("codearts/"), "");
  assert.equal(bareModelId(" codearts/x"), " codearts/x", "只认开头，不做模糊匹配");
});

test("loader.fetch: 带 codearts/ 前缀的模型名剥离后再发，通道也按剥离后的 id 判", async () => {
  // 🔴 一个 bug 两处症状：除了上游 404，通道判定也错 —— channel 表按裸 id 建，
  //    带前缀查不到就掉进黑名单兜底，把 agent 通道的模型误判成 benefit（多带三头 → 4004）。
  benefitDown.clear();
  channelCache.clear();
  channelTable(AK).set("glm-5.3", "agent");
  const plugin = await mod.default({}, {});
  let seen;
  const s = await callLoader(plugin, {
    init: { method: "POST", body: JSON.stringify({ model: "codearts/glm-5.3", messages: [], stream: false }) },
    respond: async (u, i) => { seen = i; return jsonResponse({ id: "ok", choices: [] }); },
  });
  try {
    assert.equal(JSON.parse(seen.body).model, "glm-5.3");
    assert.equal(seen.headers.get("maas_type"), null, "剥离后查得到 agent 通道，不能再带福利三头");
    assert.equal(s.res.status, 200);
  } finally {
    channelCache.clear();
  }
});

test("errorResponse: 额度/限流/并发满仓交给宿主 429（它据此换账号），其余仍是 400", async () => {
  // 宿主只按状态码 failover：一律 400 时「这台满了、另一台空着」也不会换。
  for (const code of ["InferHub.4291.200", "81111", "81119", "429", "InferHub.429.200", SESSION_LIMIT_CODE]) {
    assert.equal(errorStatus(code), 429, `${code} 应是 429`);
  }
  for (const code of ["InferHub.002002009.404", "4004", "4005", "40001", "", undefined]) {
    assert.equal(errorStatus(code), 400, `${code} 应是 400`);
  }
  // 容易误判的：4291 之外带 429 字样的普通码（`14029`）不该命中
  assert.equal(errorStatus("14029"), 400);
  const ok = errorResponse({ code: "InferHub.002002009.404", message: "The model is not registered" });
  assert.equal(ok.status, 400);
  assert.equal(JSON.parse(await ok.text()).error.type, "codearts_error");
  const busy = errorResponse({ code: SESSION_LIMIT_CODE, message: "x" });
  assert.equal(busy.status, 429);
  assert.equal(JSON.parse(await busy.text()).error.type, "rate_limit_exceeded");
});

test("errorResponse: 并发满仓的文案必须避开宿主的「额度用尽」判定词", async () => {
  // 宿主对错误文案跑 `usedUpWords` 正则（含 额度|用量|套餐|上限|限流|频率|余额），
  // 命中就把账号标成额度用尽、休息 15 分钟。上游原文「并发会话数已达上限」正好踩中
  // `上限`，而它与额度无关 —— 账号是好的，只是这一会话并发满了。
  const res = errorResponse({ code: SESSION_LIMIT_CODE, message: "并发会话数已达上限" });
  const b = JSON.parse(await res.text());
  assert.doesNotMatch(b.error.message, /上限|额度|用量|套餐|限流|频率|余额/);
  assert.match(b.error.message, new RegExp(SESSION_LIMIT_CODE.replace(/\./g, "\\.")), "错误码要留在文案里，便于对账");
  assert.equal(b.error.code, SESSION_LIMIT_CODE);
});

test("loader.fetch: 上游把限流藏在 HTTP 200 里时，交出去的也是 429", async () => {
  channelCache.clear();
  const plugin = await mod.default({}, {});
  const s = await callLoader(plugin, {
    init: { method: "POST", body: JSON.stringify({ model: "glm-5.3", messages: [], stream: false }) },
    respond: async () => jsonResponse({ error_code: "InferHub.4291.200", error_msg: "rate limit exceeded" }),
  });
  assert.equal(s.res.status, 429, "藏起来的限流同样要变成 429，否则宿主不会换账号");
  assert.equal(JSON.parse(await s.res.text()).error.code, "InferHub.4291.200");
});

test("usage: 即将过期的积分写进 display，但不进 used（它已含在 remain 里）", async () => {
  const payload = statsPayload({
    metrics: [
      { name: "usageTotalPackageCredit", package_credit_amount: 12500, package_credit_used: 337.2, package_credit_remain: 12162.8, package_credit_expiring_amount: 5000 },
    ],
  });
  const u = await usageWith(accountsResponder(payload, undefined));
  const w = u.windows[0];
  assert.match(w.display, /5000 即将过期/);
  assert.equal(w.amount, 337.2, "已用不变：再把它算进 used 就是同一笔积分算两次");
  assert.equal(w.limit, 12500);
  // 0 / 缺失时不写（绝大多数账号是 0，写了只会占地方）
  const zero = await usageWith(accountsResponder(statsPayload(), undefined));
  assert.doesNotMatch(zero.windows[0].display, /即将过期/);
});

test("usage: 有积分窗口时，每日 token 池标 aside（池子见底不该停账号）", async () => {
  const u = await usageWith(
    accountsResponder(statsPayload(), { total_quota: 10000000, total_balance: 9000000, used_amount: 1000000 }),
  );
  const pool = u.windows.find((w) => w.name === "每日免费 Token");
  assert.ok(pool, "token 池应照常画出来");
  assert.equal(pool.aside, true, "它是另一本账：积分还在就不该因为池子见底停账号");
  assert.ok(!("aside" in u.windows.find((w) => w.name === "积分")), "积分是唯一把关的窗口，绝不能标 aside");
});

test("usage: 只有 token 池时它就是唯一额度，不能标 aside", async () => {
  // 反过来漏掉这一层，Token 计费账号就完全没人把关，只能等上游报错。
  const u = await usageWith(accountsResponder(undefined, { total_quota: 10000000, total_balance: 9000000, used_amount: 1000000 }));
  assert.equal(u.windows.length, 1);
  assert.ok(!("aside" in u.windows[0]), "唯一窗口标成只展示 = 账号永不判用尽");
});

test("checkinFlow: claim 失败后复查 —— 其实已经领上（CLAIMED）就补确认并报 done", async () => {
  // 场景：claim 这次真的写进去了，但回执丢了（502）。直接报 failed 会让宿主
  // 30 分钟后再来，期间活动卡在 CLAIMED，积分到账了但状态不是终态。
  let deliveries = 0;
  const f = opsResponder({
    delivery: () =>
      jsonResponse(
        ++deliveries === 1
          ? deliveryOf([dailyCampaign()])
          : deliveryOf([dailyCampaign({ status: "CLAIMED", claimable: false })]),
      ),
    claim: () => jsonResponse({ error_code: "APIG.0502", error_msg: "bad gateway" }, 502),
  });
  const r = await checkinWith(f);
  assert.equal(r.outcome, "done", "上游状态说领到了，就不能报 failed");
  assert.equal(r.credit, 1000);
  assert.deepEqual(
    f.calls.map((c) => `${c.method} ${c.path}`),
    ["GET /v1/ops/delivery", "POST /v1/ops/claim", "GET /v1/ops/delivery", "POST /v1/ops/confirm"],
    "复查后要把它从 CLAIMED 推进到终态",
  );
});

test("checkinFlow: claim 失败后复查仍是 ELIGIBLE → 照旧报 failed（不能把真失败说成已签）", async () => {
  const f = opsResponder({
    delivery: deliveryOf([dailyCampaign()]),
    claim: () => jsonResponse({ error_code: "APIG.0502", error_msg: "bad gateway" }, 502),
  });
  const r = await checkinWith(f);
  assert.equal(r.outcome, "failed");
  assert.deepEqual(
    f.calls.map((c) => `${c.method} ${c.path}`),
    ["GET /v1/ops/delivery", "POST /v1/ops/claim", "GET /v1/ops/delivery"],
    "复查一次就够，不能无限重试；也不该发 confirm",
  );
});

test("checkinFlow: 40001（今天已领）直接给结论，不再多打一次活动清单", async () => {
  // 复查是给「判不出结论」的错误用的。40001 已经能判死（今天领过了），
  // 再查一次只是白白多一个请求、多占一点 17 秒预算。
  const f = opsResponder({
    delivery: deliveryOf([dailyCampaign()]),
    claim: { code: 40001, message: "尚未到达权益刷新时间" },
  });
  const r = await checkinWith(f);
  assert.equal(r.outcome, "done");
  assert.equal(f.calls.filter((c) => c.path.endsWith("/v1/ops/delivery")).length, 1, "只查一次");
});

test("checkinFlow: claim 失败后复查显示已在别处签过（CONFIRMED）→ done", async () => {
  let deliveries = 0;
  const f = opsResponder({
    delivery: () =>
      jsonResponse(
        ++deliveries === 1
          ? deliveryOf([dailyCampaign()])
          : deliveryOf([dailyCampaign({ status: "CONFIRMED", claimable: false })]),
      ),
    claim: { code: 50000, message: "internal error" },
  });
  const r = await checkinWith(f);
  assert.equal(r.outcome, "done");
  assert.doesNotMatch(f.calls.map((c) => c.path).join(","), /confirm/, "已终态不需要再确认");
});

test("creditRate: 取第一档 ratio_display（「0.79x」→ 0.79），拿不到就是 0", () => {
  assert.equal(creditRate({ credit: [{ ratio_display: "0.7x" }] }), 0.7);
  assert.equal(creditRate({ credit: [{ ratio_display: "0.18x" }, { ratio_display: "0.09x" }] }), 0.18, "只取第一档：写最贵的那档才不低估成本");
  assert.equal(creditRate({ credit: [] }), 0);
  assert.equal(creditRate({}), 0);
  assert.equal(creditRate({ credit: [{ ratio: "0.05" }] }), 0, "ratio 是另一个量，不能当系数");
  assert.equal(creditRate(null), 0);
});

test("provider.models: 发布消耗系数 rate，福利通道的标 free 且不写 rate", async () => {
  channelCache.clear();
  benefitDown.clear();
  const plugin = await mod.default({}, {});
  const real = globalThis.fetch;
  globalThis.fetch = async () =>
    builtin([
      bm("glm-5.3", { credit: [{ ratio_display: "0.79x" }] }),
      bm("benefit-x", { channel_source: "benefit", credit: [{ ratio_display: "0.5x" }] }),
    ]);
  let out;
  try {
    out = await plugin.provider.models({ models: {} }, { auth: { type: "api", key: AK, metadata: { sk: SK } } });
  } finally { globalThis.fetch = real; }
  assert.equal(out["glm-5.3"].rate, 0.79);
  assert.equal(out["glm-5.3"].free, undefined);
  assert.equal(out["benefit-x"].free, true);
  assert.equal(out["benefit-x"].rate, undefined, "免费模型再报系数只会让人以为「免费」是假的");
});

test("provider.models: 福利通道已熔断的模型不能标免费（它其实在扣积分）", async () => {
  channelCache.clear();
  benefitDown.clear();
  markBenefitBroken(AK, "benefit-x");
  const plugin = await mod.default({}, {});
  const real = globalThis.fetch;
  globalThis.fetch = async () => builtin([bm("benefit-x", { channel_source: "benefit" })]);
  let out;
  try {
    out = await plugin.provider.models({ models: {} }, { auth: { type: "api", key: AK, metadata: { sk: SK } } });
  } finally { globalThis.fetch = real; benefitDown.clear(); }
  assert.equal(out["benefit-x"].free, undefined);
  assert.equal(isBenefitChannel("benefit-x", "", AK), true, "通道判定本身仍是 benefit，只是不再宣称免费");
});

test("provider.models: 没有 credit 时不写 rate（默认值交给宿主）", async () => {
  channelCache.clear();
  const plugin = await mod.default({}, {});
  const real = globalThis.fetch;
  globalThis.fetch = async () => builtin([bm("GLM-5.2")]);
  let out;
  try {
    out = await plugin.provider.models({ models: {} }, { auth: { type: "api", key: AK, metadata: { sk: SK } } });
  } finally { globalThis.fetch = real; }
  assert.ok(!("rate" in out["GLM-5.2"]));
  assert.ok(!("free" in out["GLM-5.2"]));
});

// ---------------------------------------------------------------------------
// 0.2.24：注入 fetcher（不再靠全局 stub）+ 一处真实的网络泄漏
// ---------------------------------------------------------------------------

test("options.fetch: 注入的 fetcher 会被 usage 用到，且不动 globalThis.fetch", async () => {
  // 宿主调用插件工厂时把 runner 的 fetch 挂在第二参上（与全局同一个实现）。
  // 测试用它注入：某个用例中途抛错也不会把 stub 漏给后面的用例。
  const calls = [];
  const plugin = await mod.default({}, {
    fetch: async (url) => {
      calls.push(String(url));
      return jsonResponse(statsPayload());
    },
  });
  const real = globalThis.fetch;
  let touched = false;
  globalThis.fetch = async () => { touched = true; throw new Error("不该走到全局 fetch"); };
  try {
    const u = await plugin.auth.usage(async () => ({ type: "api", key: AK, metadata: { sk: SK } }));
    assert.match(u.balance, /积分/);
  } finally {
    globalThis.fetch = real;
  }
  assert.equal(touched, false, "注入生效时绝不能碰全局 fetch");
  assert.ok(calls.some((u) => u.includes("/snap-manager/v1/statistics/plugin")));
});

test("options.fetch: 签到链同样走注入的 fetcher（三步都别落到全局）", async () => {
  const seen = [];
  const plugin = await mod.default({}, {
    fetch: async (url, init) => {
      const u = new URL(String(url));
      seen.push(u.pathname);
      if (u.pathname.endsWith("/v1/ops/delivery")) {
        return jsonResponse({ code: 0, message: "ok", data: { channel: "IDE", items: [dailyCampaign()] } });
      }
      return jsonResponse({ code: 0, message: "ok", data: { benefitAmount: 1000 } });
    },
  });
  const real = globalThis.fetch;
  globalThis.fetch = async () => { throw new Error("不该走到全局 fetch"); };
  let r;
  try {
    r = await plugin.auth.checkin(async () => ({ type: "api", key: AK, metadata: { sk: SK } }));
  } finally {
    globalThis.fetch = real;
  }
  assert.equal(r.outcome, "claimed");
  assert.deepEqual(seen, ["/v1/ops/delivery", "/v1/ops/claim", "/v1/ops/confirm"]);
});

test("options.fetch: provider.models 也走注入的 fetcher", async () => {
  let hit = "";
  const plugin = await mod.default({}, {
    fetch: async (url) => { hit = String(url); return builtin([bm("GLM-5.2", { credit: [{ ratio_display: "0.7x" }] })]); },
  });
  const real = globalThis.fetch;
  globalThis.fetch = async () => { throw new Error("不该走到全局 fetch"); };
  let out;
  try {
    out = await plugin.provider.models({ models: {} }, { auth: { type: "api", key: AK, metadata: { sk: SK } } });
  } finally { globalThis.fetch = real; }
  assert.equal(hit, `${SNAP_HOST}${BUILTIN_MODELS_PATH}`);
  assert.equal(out["GLM-5.2"].rate, 0.7);
});

test("注入 fetcher 的模型下，改全局的那批老用例仍是安全的", async () => {
  // 结构性护栏（运行时版）：afterEach 会在每个用例后核对全局 fetch 有没有被复原。
  // 这个用例什么也不做，只是让上面那条护栏有据可依地出现在报告里。
  assert.equal(typeof globalThis.fetch, "function");
});

// ---------------------------------------------------------------------------
// 0.2.29 账号显示名（STS / IAM 自动查询，Magpie 显示账号名而非 API Key）
// ---------------------------------------------------------------------------

test("parsePrincipalUrn / maskPhone / maskEmail / pickAccountLabel", () => {
  assert.equal(parsePrincipalUrn("iam::27680d67da6b47eb82d00a1a118be145:user:dev-alice"), "dev-alice");
  assert.equal(parsePrincipalUrn("iam::27680d67da6b47eb82d00a1a118be145:root"), "");
  assert.equal(parsePrincipalUrn(""), "");

  assert.equal(maskPhone("0086-13800138000"), "138****8000");
  assert.equal(maskPhone("+86 139-1234-5678"), "139****5678");
  assert.equal(maskPhone("123"), "");

  assert.equal(maskEmail("alice@example.com"), "a***@example.com");
  assert.equal(maskEmail("not-an-email"), "");

  assert.equal(isOpaqueAccountName("hid_abcdef123456"), true);
  assert.equal(isOpaqueAccountName("hw_008613800138000"), true);
  assert.equal(isOpaqueAccountName("alice_dev"), false);

  // 可读用户名直接优先显示
  assert.equal(pickAccountLabel({ name: "alice_dev", phone: "13800138000" }), "alice_dev");
  // 系统生成的 hid_ 名称在有手机号时优先显示掩码手机号
  assert.equal(pickAccountLabel({ name: "hid_abc123", phone: "0086-13800138000" }), "138****8000");
  // 无手机号时退回掩码邮箱
  assert.equal(pickAccountLabel({ name: "hid_abc123", email: "alice@example.com" }), "a***@example.com");
  // hw_0086 手机号格式用户名直接掩码
  assert.equal(pickAccountLabel({ urnName: "hw_008613800138000" }), "138****8000");
  // 没有任何手机/邮箱时保留原账号名（仍比 API Key 易辨认）
  assert.equal(pickAccountLabel({ name: "hid_abc123" }), "hid_abc123");
});

test("authorize: STS 返回可读用户名时直接作为 accountId 与 metadata.email（不再显示 API Key）", async () => {
  identityCache.clear();
  const seen = [];
  const plugin = await mod.default({}, {
    fetch: async (url) => {
      const u = String(url);
      seen.push(u);
      if (u.includes("/snap-manager/v1/statistics/plugin")) return jsonResponse({ metrics: [] });
      if (u === `${STS_HOST}${STS_CALLER_IDENTITY_PATH}`) {
        return jsonResponse({
          account_id: "acct-1234",
          principal_id: "user-5678",
          principal_urn: "iam::acct-1234:user:alice_codearts",
        });
      }
      throw new Error("unexpected url " + u);
    },
  });
  const r = await plugin.auth.methods[0].authorize({ credential: `${AK}:${SK}` });
  assert.equal(r.type, "success");
  assert.equal(r.key, AK);
  assert.equal(r.accountId, "user-5678", "accountId 固定使用稳定的 IAM uid");
  assert.equal(r.uid, "user-5678");
  assert.equal(r.metadata.email, "alice_codearts");
  assert.equal(r.metadata.user, "alice_codearts");
  assert.equal(r.metadata.credential, "", "必须继续擦掉原始 AK:SK 组合串");
  assert.equal(seen.length, 2, "已有可读 urnName 时无需再打 IAM");
});

test("authorize: STS 返回 hid_ 系统名时补打 IAM OS-USER 取可读手机号掩码", async () => {
  identityCache.clear();
  const plugin = await mod.default({}, {
    fetch: async (url) => {
      const u = String(url);
      if (u.includes("/snap-manager/v1/statistics/plugin")) return jsonResponse({ metrics: [] });
      if (u === `${STS_HOST}${STS_CALLER_IDENTITY_PATH}`) {
        return jsonResponse({
          account_id: "acct-9999",
          principal_id: "user-9999",
          principal_urn: "iam::acct-9999:user:hid_abcdef0123456789",
        });
      }
      if (u === `${IAM_HOST}/v3.0/OS-USER/users/user-9999`) {
        return jsonResponse({
          user: { id: "user-9999", name: "hid_abcdef0123456789", phone: "0086-13800138000", email: "a@example.com" },
        });
      }
      throw new Error("unexpected url " + u);
    },
  });
  const r = await plugin.auth.methods[0].authorize({ credential: `${AK}:${SK}` });
  assert.equal(r.type, "success");
  assert.equal(r.accountId, "user-9999");
  assert.equal(r.uid, "user-9999");
  assert.equal(r.metadata.email, "138****8000");
});

test("authorize: STS 不可用时回退 IAM OS-CREDENTIAL + OS-USER", async () => {
  identityCache.clear();
  const plugin = await mod.default({}, {
    fetch: async (url) => {
      const u = String(url);
      if (u.includes("/snap-manager/v1/statistics/plugin")) return jsonResponse({ metrics: [] });
      if (u.startsWith(STS_HOST)) return jsonResponse({ error: "forbidden" }, 403);
      if (u === `${IAM_HOST}/v3.0/OS-CREDENTIAL/credentials/${AK}`) {
        return jsonResponse({ credential: { access: AK, user_id: "u-iam-1", description: "main key" } });
      }
      if (u === `${IAM_HOST}/v3.0/OS-USER/users/u-iam-1`) {
        return jsonResponse({ user: { id: "u-iam-1", name: "hw_team_member" } });
      }
      throw new Error("unexpected url " + u);
    },
  });
  const r = await plugin.auth.methods[0].authorize({ credential: `${AK}:${SK}` });
  assert.equal(r.type, "success");
  assert.equal(r.accountId, "u-iam-1");
  assert.equal(r.uid, "u-iam-1");
  assert.equal(r.metadata.email, "hw_team_member");
});

test("authorize: STS 与 IAM 全部失败时绝不阻塞登录", async () => {
  identityCache.clear();
  const plugin = await mod.default({}, {
    fetch: async (url) => {
      const u = String(url);
      if (u.includes("/snap-manager/v1/statistics/plugin")) return jsonResponse({ metrics: [] });
      return jsonResponse({ error: "denied" }, 403);
    },
  });
  const r = await plugin.auth.methods[0].authorize({ credential: `${AK}:${SK}` });
  assert.equal(r.type, "success");
  assert.equal(r.key, AK);
  assert.equal(r.metadata.sk, SK);
  assert.equal(r.metadata.credential, "");
});

test("usage: 返回账号名 user（优先用已存字段，老账号未存时并行补查并缓存）", async () => {
  identityCache.clear();
  let stsHits = 0;
  const plugin = await mod.default({}, {
    fetch: async (url) => {
      const u = String(url);
      if (u.includes("/snap-manager/v1/statistics/plugin")) {
        return jsonResponse({ metrics: [{ name: "usageTotalPackageCredit", package_credit_amount: 1000, package_credit_remain: 800 }] });
      }
      if (u === `${STS_HOST}${STS_CALLER_IDENTITY_PATH}`) {
        stsHits++;
        return jsonResponse({ account_id: "acct-1", principal_id: "u-1", principal_urn: "iam::acct-1:user:old_account" });
      }
      return jsonResponse({ error_code: "4000", error_msg: "invalid channel, group not found" });
    },
  });
  // 已保存 user 时不发 STS 请求
  const saved = await plugin.auth.usage(async () => ({
    type: "api",
    key: AK,
    accountId: "saved_name",
    metadata: { sk: SK, email: "saved_name", user: "saved_name" },
  }));
  assert.equal(saved.user, "saved_name");
  assert.equal(stsHits, 0);

  // 老账号未存 user 时自动补查一次并命中缓存
  const u1 = await plugin.auth.usage(async () => ({ type: "api", key: AK, metadata: { sk: SK } }));
  const u2 = await plugin.auth.usage(async () => ({ type: "api", key: AK, metadata: { sk: SK } }));
  assert.equal(u1.user, "old_account");
  assert.equal(u2.user, "old_account");
  assert.equal(stsHits, 1, "6 小时缓存期内应只查一次 STS");
});

test("usage: 老账号缺 accountId/metadata.email 时通过 client.auth.set 自动无损回写（已有则不重复写）", async () => {
  identityCache.clear();
  const writes = [];
  const plugin = await mod.default(
    {
      client: {
        auth: {
          set: async (req) => {
            writes.push(req);
            return { data: true };
          },
        },
      },
    },
    {
      fetch: async (url) => {
        const u = String(url);
        if (u.includes("/snap-manager/v1/statistics/plugin")) {
          return jsonResponse({ metrics: [{ name: "usageTotalPackageCredit", package_credit_amount: 1000, package_credit_remain: 800 }] });
        }
        if (u === `${STS_HOST}${STS_CALLER_IDENTITY_PATH}`) {
          return jsonResponse({ account_id: "acct-7", principal_id: "u-7", principal_urn: "iam::acct-7:user:alice_backfill" });
        }
        return jsonResponse({ error_code: "4000", error_msg: "invalid channel, group not found" });
      },
    },
  );

  // 老账号：无 accountId / metadata.email -> 自动回写稳定 uid 作为 accountId、显示名进 metadata.email，完整保留原 key 与 metadata.sk
  const u1 = await plugin.auth.usage(async () => ({ type: "api", key: AK, metadata: { sk: SK, credential: "" } }));
  assert.equal(u1.user, "alice_backfill");
  assert.equal(writes.length, 1);
  assert.equal(writes[0].path.id, "codearts");
  assert.equal(writes[0].body.type, "api");
  assert.equal(writes[0].body.key, AK);
  assert.equal(writes[0].body.accountId, "u-7");
  assert.equal(writes[0].body.uid, "u-7");
  assert.equal(writes[0].body.metadata.sk, SK);
  assert.equal(writes[0].body.metadata.credential, "");
  assert.equal(writes[0].body.metadata.email, "alice_backfill");
  assert.equal(writes[0].body.metadata.user, "alice_backfill");

  // 已回写后的账号再次刷新 -> 不再调用 client.auth.set
  const u2 = await plugin.auth.usage(async () => writes[0].body);
  assert.equal(u2.user, "alice_backfill");
  assert.equal(writes.length, 1, "已存在 accountId 和 metadata.email 时不应重复写入");

  // 已有自定义 accountId 的老账号绝不覆写 accountId
  const u3 = await plugin.auth.usage(async () => ({ type: "api", key: AK, accountId: "keep_existing_id", metadata: { sk: SK } }));
  assert.equal(u3.user, "keep_existing_id");
  assert.equal(writes.length, 2);
  assert.equal(writes[1].body.accountId, "keep_existing_id", "绝不覆写已有 accountId");
});

// ---------------------------------------------------------------------------
// 0.3.0：整合社区版核心对话与路由增强（P0 + P1）
// ---------------------------------------------------------------------------

test("prepareChatBody: GLM + tools 自动注入 tool_stream:true，非 GLM 或无 tools 不注入", () => {
  const glm = prepareChatBody({
    model: "glm-5.3-flash",
    messages: [{ role: "user", content: "write file" }],
    tools: [{ type: "function", function: { name: "write_file" } }],
  });
  assert.equal(glm.body.tool_stream, true);
  assert.equal(glm.toolStream, true);
  assert.equal(glm.body.stream, true);
  assert.equal(glm.fold, true);

  const ds = prepareChatBody({
    model: "deepseek-v4.1-flash-1017",
    messages: [{ role: "user", content: "hi" }],
    tools: [{ type: "function", function: { name: "write_file" } }],
  });
  assert.equal(ds.body.tool_stream, undefined);
  assert.equal(ds.toolStream, false);

  const glmNoTools = prepareChatBody({
    model: "glm-5.3",
    messages: [{ role: "user", content: "hi" }],
    stream: true,
  });
  assert.equal(glmNoTools.body.tool_stream, undefined);
  assert.equal(glmNoTools.fold, false);
});

test("prepareChatBody: thinking / reasoning_effort / stop 规则完整对齐", () => {
  // 默认注入 thinking: enabled
  const d = prepareChatBody({ model: "glm-5.3", messages: [{ role: "user", content: "hi" }], stop: ["END"] });
  assert.deepEqual(d.body.thinking, { type: "enabled" });
  assert.equal(d.injected, true);
  assert.equal("stop" in d.body, false, "国内站拒收 stop，必须剥离");

  // reasoning_effort: none/off/disabled -> thinking: disabled
  for (const level of ["none", "off", "disabled"]) {
    const r = prepareChatBody({ model: "glm-5.3", messages: [{ role: "user", content: "hi" }], reasoning_effort: level });
    assert.deepEqual(r.body.thinking, { type: "disabled" });
    assert.equal(r.body.reasoning_effort, undefined);
    assert.equal(r.injected, false);
  }

  // 支持的档位保留，且不注入 thinking: enabled
  const high = prepareChatBody({ model: "glm-5.3-flash", messages: [{ role: "user", content: "hi" }], reasoning_effort: "HIGH" });
  assert.equal(high.body.reasoning_effort, "high");
  assert.equal(high.body.thinking, undefined);

  // glm-5.3-flash 不支持 medium/xhigh -> 静默丢弃避免 400
  const bad = prepareChatBody({ model: "glm-5.3-flash", messages: [{ role: "user", content: "hi" }], reasoning_effort: "medium" });
  assert.equal(bad.body.reasoning_effort, undefined);
  assert.equal(bad.body.thinking, undefined);

  // options.thinking: false 不注入默认 thinking
  const off = prepareChatBody({ model: "glm-5.3", messages: [{ role: "user", content: "hi" }] }, { thinking: false });
  assert.equal(off.body.thinking, undefined);
  assert.equal(off.injected, false);
});

test("shortenToolNames / restoreToolNames / restoreToolNamesInStream: 超 64 字符 MCP 工具名截断并无损还原", async () => {
  const longName = "mcp__plugin_android-emulator_android-emulator__android_discover_project";
  assert.ok(longName.length > TOOL_NAME_LIMIT);
  const body = {
    model: "glm-5.3",
    tools: [{ type: "function", function: { name: longName } }],
    tool_choice: { type: "function", function: { name: longName } },
    messages: [
      { role: "assistant", tool_calls: [{ id: "c1", type: "function", function: { name: longName, arguments: "{}" } }] },
      { role: "tool", name: longName, tool_call_id: "c1", content: "ok" },
    ],
  };
  const map = shortenToolNames(body);
  assert.ok(map);
  const cut = body.tools[0].function.name;
  assert.equal(cut.length, TOOL_NAME_LIMIT);
  assert.equal(body.tool_choice.function.name, cut);
  assert.equal(body.messages[0].tool_calls[0].function.name, cut);
  assert.equal(body.messages[1].name, cut);
  assert.equal(map.get(cut), longName);

  // 非流式还原
  const comp = restoreToolNames(
    { choices: [{ message: { tool_calls: [{ id: "c2", type: "function", function: { name: cut, arguments: "{}" } }] } }] },
    map,
  );
  assert.equal(comp.choices[0].message.tool_calls[0].function.name, longName);

  // 流式跨分片还原
  const p1 = cut.slice(0, 30);
  const p2 = cut.slice(30);
  const sse =
    `data: ${JSON.stringify({ choices: [{ index: 0, delta: { tool_calls: [{ index: 0, function: { name: p1 } }] } }] })}\n` +
    `data: ${JSON.stringify({ choices: [{ index: 0, delta: { tool_calls: [{ index: 0, function: { name: p2 } }] } }] })}\n` +
    `data: [DONE]\n\n`;
  const src = new ReadableStream({
    start(c) {
      c.enqueue(new TextEncoder().encode(sse));
      c.close();
    },
  });
  const out = await new Response(restoreToolNamesInStream(src, map)).text();
  const names = out
    .split("\n")
    .filter((l) => l.startsWith("data:") && !l.includes("[DONE]"))
    .map((l) => JSON.parse(l.slice(5)).choices[0].delta.tool_calls[0].function.name)
    .join("");
  assert.equal(names, longName);
});

test("loader.fetch: 非流式请求强制 stream:true 上行并将 SSE 折叠为单个 JSON（含同 index 多 tool_call 与工具名还原）", async () => {
  const longName = "mcp__plugin_android-emulator_android-emulator__android_discover_project";
  let upstreamBody;
  const plugin = await mod.default({}, {
    fetch: async (_u, init) => {
      upstreamBody = JSON.parse(init.body);
      const cut = upstreamBody.tools[0].function.name;
      const sse = [
        `data: ${JSON.stringify({ id: "cmpl-1", model: "glm-5.3", choices: [{ index: 0, delta: { reasoning_content: "想一下" } }] })}`,
        `data: ${JSON.stringify({ id: "cmpl-1", choices: [{ index: 0, delta: { content: "好的" } }] })}`,
        `data: ${JSON.stringify({ id: "cmpl-1", choices: [{ index: 0, delta: { tool_calls: [{ index: 0, id: "call_1", type: "function", function: { name: cut, arguments: "{\"a\":1}" } }] } }] })}`,
        `data: ${JSON.stringify({ id: "cmpl-1", choices: [{ index: 0, delta: { tool_calls: [{ index: 0, id: "call_2", type: "function", function: { name: cut, arguments: "{\"b\":2}" } }] } }] })}`,
        `data: ${JSON.stringify({ id: "cmpl-1", choices: [{ index: 0, delta: {}, finish_reason: "tool_calls" }], usage: { total_tokens: 10 } })}`,
        `data: [DONE]`,
      ].join("\n") + "\n";
      return new Response(sse, { status: 200, headers: { "content-type": "text/event-stream" } });
    },
  });
  const l = await plugin.auth.loader(async () => ({ type: "api", key: AK, metadata: { sk: SK } }));
  const res = await l.fetch(`${SNAP_HOST}${CHAT_PATH}`, {
    method: "POST",
    body: JSON.stringify({
      model: "glm-5.3",
      stream: false,
      tools: [{ type: "function", function: { name: longName } }],
      messages: [{ role: "user", content: "go" }],
    }),
  });
  assert.equal(upstreamBody.stream, true);
  assert.equal(upstreamBody.tool_stream, true);
  assert.equal(res.status, 200);
  assert.match(res.headers.get("content-type"), /application\/json/);
  const json = await res.json();
  assert.equal(json.object, "chat.completion");
  assert.equal(json.choices[0].message.reasoning_content, "想一下");
  assert.equal(json.choices[0].message.content, "好的");
  assert.equal(json.choices[0].message.tool_calls.length, 2, "同 index 不同 id 应拆为两个 tool_call");
  assert.equal(json.choices[0].message.tool_calls[0].function.name, longName);
  assert.equal(json.choices[0].message.tool_calls[1].function.name, longName);
  assert.equal(json.usage.total_tokens, 10);
});

test("loader.fetch: 400 拒收自动注入的 thinking 或 tool_stream 时自动剥离重试一次", async () => {
  const bodies = [];
  const plugin = await mod.default({}, {
    fetch: async (_u, init) => {
      const b = JSON.parse(init.body);
      bodies.push(b);
      if (b.thinking) return jsonResponse({ error_code: "400", error_msg: "unknown field thinking" }, 400);
      if (b.tool_stream) return jsonResponse({ error_code: "400", error_msg: "unsupported tool_stream" }, 400);
      return new Response(`data: ${JSON.stringify({ id: "ok", choices: [{ index: 0, delta: { content: "ok" }, finish_reason: "stop" }] })}\ndata: [DONE]\n`, {
        status: 200, headers: { "content-type": "text/event-stream" },
      });
    },
  });
  const l = await plugin.auth.loader(async () => ({ type: "api", key: AK, metadata: { sk: SK } }));
  const res = await l.fetch(`${SNAP_HOST}${CHAT_PATH}`, {
    method: "POST",
    body: JSON.stringify({
      model: "glm-5.3",
      stream: false,
      tools: [{ type: "function", function: { name: "read" } }],
      messages: [{ role: "user", content: "hi" }],
    }),
  });
  assert.equal(res.status, 200);
  assert.equal(bodies.length, 3);
  assert.ok(bodies[0].thinking && bodies[0].tool_stream);
  assert.equal(bodies[1].thinking, undefined);
  assert.ok(bodies[1].tool_stream);
  assert.equal(bodies[2].thinking, undefined);
  assert.equal(bodies[2].tool_stream, undefined);
});

test("loader.fetch: 81011.403 内容审核拒答（HTTP 403、流中途、非流式折叠）统一转 content_filter 并保活登录", async () => {
  // 1) HTTP 403
  let plugin = await mod.default({}, {
    fetch: async () => jsonResponse({ error_code: "InferHub.ModelArts.81011.403", error_msg: "抱歉，我无法提供建议" }, 403),
  });
  let l = await plugin.auth.loader(async () => ({ type: "api", key: AK, metadata: { sk: SK } }));
  let res = await l.fetch(`${SNAP_HOST}${CHAT_PATH}`, {
    method: "POST",
    body: JSON.stringify({ model: "glm-5.3", stream: true, messages: [{ role: "user", content: "hi" }] }),
  });
  assert.equal(res.status, 400);
  assert.equal(res.headers.get("X-Magpie-Sign-In"), "kept");
  assert.equal((await res.json()).error.code, "content_filter");

  // 2) 流中途（先出 reasoning 再拒答）
  const midSse =
    `data: ${JSON.stringify({ id: "1", choices: [{ index: 0, delta: { reasoning_content: "thinking..." } }] })}\n` +
    `data: ${JSON.stringify({ error_code: "InferHub.ModelArts.81011.403", error_msg: "抱歉，无法回答" })}\n` +
    `data: [DONE]\n`;
  plugin = await mod.default({}, {
    fetch: async () => new Response(midSse, { status: 200, headers: { "content-type": "text/event-stream" } }),
  });
  l = await plugin.auth.loader(async () => ({ type: "api", key: AK, metadata: { sk: SK } }));
  const streamRes = await l.fetch(`${SNAP_HOST}${CHAT_PATH}`, {
    method: "POST",
    body: JSON.stringify({ model: "glm-5.3", stream: true, messages: [{ role: "user", content: "hi" }] }),
  });
  const streamOut = await streamRes.text();
  assert.match(streamOut, /"type":"content_filter"/);
  assert.doesNotMatch(streamOut, /\[DONE\]/, "命中 81011 后应立即收尾流");

  // 3) 非流式折叠捕获中途 81011 -> 400 content_filter
  const foldRes = await l.fetch(`${SNAP_HOST}${CHAT_PATH}`, {
    method: "POST",
    body: JSON.stringify({ model: "glm-5.3", stream: false, messages: [{ role: "user", content: "hi" }] }),
  });
  assert.equal(foldRes.status, 400);
  assert.equal(foldRes.headers.get("X-Magpie-Sign-In"), "kept");
  assert.equal((await foldRes.json()).error.code, "content_filter");
});

test("loader.fetch: 403 精细分类（WAF TM.00000001 -> 503 kept，APIG.0613 -> expired，普通 403 -> kept）", async () => {
  const run = async (body, status = 403) => {
    const plugin = await mod.default({}, { fetch: async () => jsonResponse(body, status) });
    const l = await plugin.auth.loader(async () => ({ type: "api", key: AK, metadata: { sk: SK } }));
    return l.fetch(`${SNAP_HOST}${CHAT_PATH}`, {
      method: "POST",
      body: JSON.stringify({ model: "glm-5.3", stream: true, messages: [{ role: "user", content: "hi" }] }),
    });
  };
  const waf = await run({ error_code: "TM.00000001", error_msg: "网络繁忙，请稍后重试" });
  assert.equal(waf.status, 503);
  assert.equal(waf.headers.get("X-Magpie-Sign-In"), "kept");

  const dead = await run({ error_code: "APIG.0613", error_msg: "token expired" });
  assert.equal(dead.status, 403);
  assert.equal(dead.headers.get("X-Magpie-Sign-In"), "expired");

  const perm = await run({ error_code: "TM.00001005", error_msg: "not authorized" });
  assert.equal(perm.status, 403);
  assert.equal(perm.headers.get("X-Magpie-Sign-In"), "kept");

  const noImg = await run({ error_code: "InferHub.001001020.406", error_msg: "The request model is not multimodal" }, 406);
  assert.equal(noImg.status, 400);
});

test("loader.fetch: >12MB 请求体预拦截返回 413（绝不发出网络请求）", async () => {
  let called = false;
  const plugin = await mod.default({}, {
    fetch: async () => { called = true; return new Response("ok"); },
  });
  const l = await plugin.auth.loader(async () => ({ type: "api", key: AK, metadata: { sk: SK } }));
  const huge = "x".repeat(12 * 1024 * 1024 + 100);
  const res = await l.fetch(`${SNAP_HOST}${CHAT_PATH}`, {
    method: "POST",
    body: JSON.stringify({ model: "glm-5.3", stream: true, messages: [{ role: "user", content: huge }] }),
  });
  assert.equal(called, false);
  assert.equal(res.status, 413);
  assert.match((await res.json()).error.message, /12 MB/);
});

test("loader.fetch: 429 queue-status=queued（带 x-magpie-fallback:1 秒退队返 503；不带则轮询至 promoted 重发）", async () => {
  // 1) 带 x-magpie-fallback: 1 -> DELETE 退队 + 503 Retry-After
  const methods1 = [];
  let plugin = await mod.default({}, {
    fetch: async (url, init) => {
      methods1.push(`${init.method} ${new URL(url).pathname}`);
      if (init.method === "DELETE") return new Response("", { status: 200 });
      return new Response("queued", {
        status: 429,
        headers: { "queue-status": "queued", "trace-id": "tr-1", "retry-after": "12" },
      });
    },
  });
  let l = await plugin.auth.loader(async () => ({ type: "api", key: AK, metadata: { sk: SK } }));
  const res1 = await l.fetch(`${SNAP_HOST}${CHAT_PATH}`, {
    method: "POST",
    headers: { [FALLBACK_HEADER]: "1" },
    body: JSON.stringify({ model: "glm-5.3", stream: true, messages: [{ role: "user", content: "hi" }] }),
  });
  assert.equal(res1.status, 503);
  assert.equal(res1.headers.get("retry-after"), "12");
  assert.ok(methods1.some((m) => m === "DELETE /api/v1/concurrency/trace-queues/tr-1"));

  // 2) 不带 fallback -> 轮询 GET 到 promoted 后重发成功
  let chatTries = 0;
  const methods2 = [];
  plugin = await mod.default({}, {
    sleep: async () => {},
    fetch: async (url, init) => {
      const p = new URL(url).pathname;
      methods2.push(`${init.method} ${p}`);
      if (p.includes("/trace-queues/")) return jsonResponse({ status: "promoted" });
      if (++chatTries === 1) {
        return new Response("queued", {
          status: 429,
          headers: { "queue-status": "queued", "trace-id": "tr-2", "retry-after": "1" },
        });
      }
      return new Response(`data: ${JSON.stringify({ id: "ok", choices: [{ index: 0, delta: { content: "done" }, finish_reason: "stop" }] })}\ndata: [DONE]\n`, {
        status: 200, headers: { "content-type": "text/event-stream" },
      });
    },
  });
  l = await plugin.auth.loader(async () => ({ type: "api", key: AK, metadata: { sk: SK } }));
  const res2 = await l.fetch(`${SNAP_HOST}${CHAT_PATH}`, {
    method: "POST",
    body: JSON.stringify({ model: "glm-5.3", stream: false, messages: [{ role: "user", content: "hi" }] }),
  });
  assert.equal(res2.status, 200);
  assert.equal((await res2.json()).choices[0].message.content, "done");
  assert.deepEqual(methods2, [
    "POST /api/v2/chat/completions",
    "GET /api/v1/concurrency/trace-queues/tr-2",
    "POST /api/v2/chat/completions",
  ]);
});

test("loader.fetch: TM.00001041 退避重试，预算内恢复则成功，超预算返 429 且避开「上限」", async () => {
  let tries = 0;
  let plugin = await mod.default({}, {
    sleep: async () => {},
    retryDelays: [10],
    retryBudgetMs: 1000,
    fetch: async () => {
      if (++tries < 3) return jsonResponse({ error_code: SESSION_LIMIT_CODE, error_msg: "并发会话数已达上限(3个)" }, 400);
      return new Response(`data: ${JSON.stringify({ id: "ok", choices: [{ index: 0, delta: { content: "recovered" }, finish_reason: "stop" }] })}\ndata: [DONE]\n`, {
        status: 200, headers: { "content-type": "text/event-stream" },
      });
    },
  });
  let l = await plugin.auth.loader(async () => ({ type: "api", key: AK, metadata: { sk: SK } }));
  const ok = await l.fetch(`${SNAP_HOST}${CHAT_PATH}`, {
    method: "POST",
    body: JSON.stringify({ model: "glm-5.3", stream: false, messages: [{ role: "user", content: "hi" }] }),
  });
  assert.equal(ok.status, 200);
  assert.equal(tries, 3);

  // 预算为 0 -> 直接返 429 且文案不含「上限」
  plugin = await mod.default({}, {
    retryBudgetMs: 0,
    fetch: async () => jsonResponse({ error_code: SESSION_LIMIT_CODE, error_msg: "并发会话数已达上限(3个)" }, 400),
  });
  l = await plugin.auth.loader(async () => ({ type: "api", key: AK, metadata: { sk: SK } }));
  const fail = await l.fetch(`${SNAP_HOST}${CHAT_PATH}`, {
    method: "POST",
    body: JSON.stringify({ model: "glm-5.3", stream: false, messages: [{ role: "user", content: "hi" }] }),
  });
  assert.equal(fail.status, 429);
  const body = await fail.json();
  assert.doesNotMatch(body.error.message, /上限/);
});

test("createConcurrencyGate: 账号并发闸门限制在途请求数并在释放后按序放行", async () => {
  const gate = createConcurrencyGate(2);
  const r1 = await gate.acquire();
  const r2 = await gate.acquire();
  assert.equal(gate.active, 2);
  let thirdAdmitted = false;
  const p3 = gate.acquire().then((rel) => {
    thirdAdmitted = true;
    return rel;
  });
  await Promise.resolve();
  assert.equal(thirdAdmitted, false);
  assert.equal(gate.waiting, 1);
  r1();
  const r3 = await p3;
  assert.equal(thirdAdmitted, true);
  assert.equal(gate.active, 2);
  r2();
  r3();
  assert.equal(gate.active, 0);
});

test("安全边界: loader.fetch 绝不替 STS/IAM 主机签名转发", async () => {
  const plugin = await mod.default({}, {});
  const l = await plugin.auth.loader(async () => ({ type: "api", key: AK, metadata: { sk: SK } }));
  let forwardedAuth = "UNSET";
  await withFetch(
    async (_url, init) => {
      forwardedAuth = new Headers(init?.headers).get("Authorization");
      return jsonResponse({ ok: true });
    },
    async () => {
      await l.fetch(`${STS_HOST}${STS_CALLER_IDENTITY_PATH}`, { method: "GET" });
      assert.equal(forwardedAuth, null, "绝不能给转发到 STS 的请求加 AK/SK 签名");
      await l.fetch(`${IAM_HOST}/v3.0/OS-USER/users/u1`, { method: "GET" });
      assert.equal(forwardedAuth, null, "绝不能给转发到 IAM 的请求加 AK/SK 签名");
    },
  );
});
