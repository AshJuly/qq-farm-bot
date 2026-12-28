# 双轨登录与多账号防风控架构升级说明

> [!CAUTION]
> **重要风控警示（2026-12-28 实测）**
> 腾讯已升级 ACE/TSDK 客户端环境校验并与 QQ 安全中心联动风控。**实测即便不经过任何扫码容器、仅在本地获取一次性 `code` 提交协议端挂机，次日（T+1）仍可能触发 QQ 安全中心「身份验证信息已失效 / QQ 功能限制提醒」**（反复触发有升级为冻结的风险）。
> **切勿使用主力 QQ 账号或向群聊开放多账号挂机**，本项目现仅作为网络协议与双轨架构研究归档。

本项目基于上游 [muyuewang/qq-farm-bot-li](https://github.com/muyuewang/qq-farm-bot-li) 进行二次开发，针对多用户集中部署场景下的**异地机房扫码风控**与**一次性 `code` 极速失效**痛点，实现了 **「动态同省代理扫码（主通道）+ 一人一链本地自动推码（风控兜底）」** 双轨架构，并配套提供零依赖的 Windows 免配置一键取码助手。

## 四大核心改造模块

### 模块一：高实时性接码与瞬时握手接口
- **独立 `upload_token` 鉴权**（`core/src/models/upload-token-store.ts`）：为每个用户签发短期有效、可随时重置/吊销的专属上传令牌，日志全程脱敏（仅保留前 4 位与后 4 位）。
- **瞬时握手接口**（`POST /api/farm/code/submit`，`core/src/services/farm-code-submit.ts`）：校验令牌后跳过慢队列，立即异步向 `wss://gate-obt.nqf.qq.com/prod/ws` 发起握手并透传 `client_version`；握手解出游戏 `GID` 后执行跨用户归属冲突校验，防止串号或越权顶替。

### 模块二：按地域匹配的动态住宅代理与会话级 IP 绑定
- **用户真实 IP → 省份解析**（`core/src/services/geo-ip.ts`）：从 `X-Forwarded-For` / `X-Real-IP` 提取公网 IP，预留兼容本地 `ip2region` 与外部 HTTP GeoIP 查询（6 小时缓存）。
- **`ProxyProvider` 抽象与流量隔离**（`core/src/services/proxy-provider.ts`）：内置零依赖 `HttpProxyAgent`、`DirectMockProxyProvider` 与通用 `GenericHttpApiProxyProvider`。同一扫码会话（`qr_session_id`）全流程复用同一同省代理 IP，每次刷新强制新建会话防止旧码污染；默认仅扫码 HTTP 流量走代理，游戏 WebSocket 保持服务端直连（预留 `wsProxyUrl`）。

### 模块三：「一人一链」抓码脚本动态生成与 Windows 免配置助手
- **动态脚本订阅接口**（`GET /api/farm/capture-script/:target`，`core/src/services/capture-script-generator.ts`）：按 `upload_token` 动态注入服务端域名，输出 **ProxyPin (JS)**、**Reqable (Python)**、**Quantumult X / Loon** 规则，严格仅解密 `gate-obt.nqf.qq.com` 并阻断原 WS 请求。
- **Windows 免配置一键取码助手**（`tools/qq-farm-pusher/` + `core/src/utils/mini-zip.ts`）：纯 Go 标准库单文件工具，搭配 `GET /api/farm/capture-script/win-guide` 与 `GET /api/farm/capture-script/win-bundle` 内存动态打包（`.exe` + 专属 `farm-token.txt`），用户解压双击即用、登录成功或关闭窗口自动还原 Windows 系统代理。

### 模块四：多账号防风控错峰抖动与掉线重登闭环
- **错峰抖动（Jitter）**（`core/src/utils/jitter.ts`）：对多账号启动相位、心跳、ACE、收菜与好友巡逻引入随机时间偏移，避免单机并发尖峰。
- **断连分类与重登钩子**（`core/src/services/relogin-webhook.ts`）：区分正常关闭、被顶号（`kickout`）与会话过期，持久化 `needsRelogin` 与 `lastDisconnectReason`，预留带 HMAC-SHA256 签名的 `RELOGIN_WEBHOOK_URL` 回调。

## 架构红线
- **严禁服务端集中式 MITM 代理**：所有 CA 证书信任与 TLS 解密严格留在用户本地设备，且白名单仅限 `gate-obt.nqf.qq.com`。
- **禁止放行原 WS 抓码请求**：拦截到 `code` 后必须阻断原连接，防止官方客户端抢先消费。
- **全链路敏感信息脱敏**：日志绝不明文打印完整 `upload_token`、`code` 或代理鉴权信息。

## 致谢与贡献者

### 上游核心仓库与本次同步贡献者
- 核心底座：[muyuewang/qq-farm-bot-li](https://github.com/muyuewang/qq-farm-bot-li)（已同步至 `83a85f0`）
- 本次上游功能同步贡献者（`0c753ba..83a85f0`）：
  - [@muyuewang](https://github.com/muyuewang)：雪乡围炉活动（祈愿/兑换/有福同享/好友分享码）、密友 4 级帮收帮种、智能催熟批量提交、旧版藏品状态修复
  - [@huashang21](https://github.com/huashang21)（PR #56）：农场「同气连枝礼包」与牧场「闪耀礼包」每日自动开箱
- 上游仓库主要历史贡献者：[@muyuewang](https://github.com/muyuewang)、[@liyangpengs](https://github.com/liyangpengs)、[@ccpopy](https://github.com/ccpopy)、[@huashang21](https://github.com/huashang21)、[@fu-zc23](https://github.com/fu-zc23)、[@k1ngbanana](https://github.com/k1ngbanana)、[@iBreaker](https://github.com/iBreaker)、[@HT-ZH](https://github.com/HT-ZH)、[@Iparuochen](https://github.com/Iparuochen) 等。

### 集成与参考的开源项目
- [cloudflare/cloudflared](https://github.com/cloudflare/cloudflared)：公网 HTTPS 最小化路由隧道（仅暴露接码与脚本下载路径）
- [tailscale/tailscale](https://github.com/tailscale/tailscale)：可选容器级出口隔离（`docker-compose.override.example.yml`）
- [wanghongenpin/proxypin](https://github.com/wanghongenpin/proxypin)：抓包脚本适配参考
- [lionsoul2014/ip2region](https://github.com/lionsoul2014/ip2region)：可选本地 GeoIP 省市库接口适配

## 快速配置参考
- 环境变量完整说明见 `.env.example`
- Cloudflare Tunnel + Tailscale 出口隔离部署示例见 `docker-compose.override.example.yml`
- Windows 取码助手编译与用法见 `tools/qq-farm-pusher/README.md`
