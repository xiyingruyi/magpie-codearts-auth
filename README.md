# magpie-codearts-auth

华为云码道 CodeArts 的 Magpie / OpenCode 供应商插件。

> 本插件基于 [liuxigreen/magpie-codearts-auth](https://github.com/liuxigreen/magpie-codearts-auth)（MIT）复刻并由 AI Agent 生成改造，项目仅供个人自用。

## 功能

- **AK/SK 鉴权与账号名显示**：使用华为云访问密钥（SDK-HMAC-SHA256）登录，并通过 STS/IAM 自动展示可读账号名。
- **每日自动签到与积分查询**：支持 Magpie 原生每日自动签到领积分，并在额度页展示积分余额与到期时间。
- **动态模型与对话**：实时拉取 CodeArts 内置模型列表，OpenAI 兼容对话转发（已处理透传 `User-Agent` 导致的 403 问题）。

## 安装

```bash
magpie plugin add github:xiyingruyi/magpie-codearts-auth
```

安装后在 Magpie 添加 `CodeArts` 账号，按 `AccessKeyId:SecretAccessKey` 格式粘贴访问密钥即可。
