export {};

export type CaptureScriptTarget = 'proxypin' | 'reqable' | 'qx' | 'loon' | 'qx-conf' | 'loon-plugin';

export interface CaptureScriptRenderInput {
    target: CaptureScriptTarget;
    token: string;
    publicBaseUrl: string;
    userId: string;
    platform?: 'qq' | 'wx';
    scriptUrl?: string;
}

export interface RenderedCaptureScript {
    target: CaptureScriptTarget;
    filename: string;
    contentType: string;
    content: string;
    mitmHostWhitelist: string[];
    submitUrl: string;
}

export const MITM_TARGET_HOST = 'gate-obt.nqf.qq.com';
export const MITM_TARGET_PATH = '/prod/ws';

export function normalizePublicBaseUrl(raw?: string, fallbackOrigin?: string): string {
    const candidate = String(raw || process.env.PUBLIC_BASE_URL || fallbackOrigin || '').trim();
    if (!candidate) return 'https://your-farm-domain.example.com';
    return candidate.replace(/\/+$/, '');
}

function escapeJsString(value: string): string {
    return JSON.stringify(String(value || ''));
}

function escapePyString(value: string): string {
    return JSON.stringify(String(value || ''));
}

function renderProxyPinJs(submitUrl: string, token: string, defaultPlatform: string, userId: string): string {
    return `/**
 * QQ 经典农场 — 一人一链本地自动推码脚本 (ProxyPin)
 * =====================================================================
 * 【安全配置要求（必须严格遵守）】
 * 1. ProxyPin 域名代理列表 → 白名单【仅限】添加: ${MITM_TARGET_HOST}
 *    严禁开启全局解密或添加其他任何域名！
 * 2. 脚本匹配规则 URL: *${MITM_TARGET_HOST}${MITM_TARGET_PATH}*
 * 3. 本脚本拦截到一次性 code 后会立即 await POST 上报上海服务端，
 *    随后 return null 强制阻断原请求，防止官方客户端抢先消费 code。
 *    （注意：ProxyPin 每次请求会在同一 QuickJS 全局作用域重复 eval，
 *      因此顶层严禁使用 const/let，全部封装在 onRequest 内部。）
 *
 * 归属用户: ${userId}
 * =====================================================================
 */

async function onRequest(context, request) {
  const submitUrl = ${escapeJsString(submitUrl)};
  const uploadToken = ${escapeJsString(token)};
  const defaultPlatform = ${escapeJsString(defaultPlatform)};
  const targetHost = ${escapeJsString(MITM_TARGET_HOST)};
  const targetPath = ${escapeJsString(MITM_TARGET_PATH)};

  function mask(v) {
    const s = String(v || '').trim();
    if (s.length <= 8) return s ? s.slice(0, 2) + '***' : '';
    return s.slice(0, 4) + '***' + s.slice(-4);
  }

  function parseQuery(urlStr) {
    const out = {};
    const qIndex = String(urlStr || '').indexOf('?');
    if (qIndex < 0) return out;
    const query = String(urlStr).slice(qIndex + 1).split('#')[0];
    for (const part of query.split('&')) {
      if (!part) continue;
      const eq = part.indexOf('=');
      const k = eq >= 0 ? part.slice(0, eq) : part;
      const v = eq >= 0 ? part.slice(eq + 1) : '';
      try {
        out[decodeURIComponent(k)] = decodeURIComponent(v);
      } catch (_) {
        out[k] = v;
      }
    }
    return out;
  }

  const rawUrl = String((request && (request.url || request.path)) || '');
  const host = String((request && request.host) || '').toLowerCase();
  const path = String((request && request.path) || '');
  const isTarget = (host === targetHost || rawUrl.toLowerCase().includes(targetHost))
    && (path.includes(targetPath) || rawUrl.includes(targetPath));
  if (!isTarget) {
    return request;
  }

  const parsed = parseQuery(rawUrl);
  const q = (request && request.queries) || {};
  const code = String(q.code || parsed.code || '').trim();
  const clientVersion = String(q.ver || q.client_version || parsed.ver || parsed.client_version || '').trim();
  const platform = String(q.platform || parsed.platform || defaultPlatform || 'qq').trim().toLowerCase();

  if (!code) {
    console.log('[QQ农场] 命中网关路径但未提取到 code，跳过。url=' + rawUrl);
    return request;
  }

  // 防小程序短时间连发多次重试重复上报同一个 code（仍阻断原请求）
  const g = (typeof globalThis !== 'undefined') ? globalThis : this;
  const dedup = g.__qqFarmLastPush || (g.__qqFarmLastPush = { code: '', at: 0 });
  const now = Date.now();
  if (code === dedup.code && now - dedup.at < 15000) {
    console.log('[QQ农场] 忽略重复重试 code=' + mask(code) + '，继续阻断原请求');
    return null;
  }
  dedup.code = code;
  dedup.at = now;

  console.log('[QQ农场] 截获 code=' + mask(code) + ' (ver=' + (clientVersion || 'default') + ')，正在提交上海服务端并阻断原请求...');

  try {
    const resp = await fetch(submitUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        token: uploadToken,
        code: code,
        client_version: clientVersion || undefined,
        platform: platform === 'wx' ? 'wx' : 'qq',
      }),
    });
    const text = await resp.text();
    let json = {};
    try { json = JSON.parse(text); } catch (_) {}
    if (json && json.ok) {
      console.log('[QQ农场] 登录成功 | GID=' + (json.data && json.data.gid || '-') + ' | 昵称=' + (json.data && json.data.nickname || '-'));
    } else {
      const reason = (json && (json.error || json.code)) || ('HTTP ' + resp.status + ' ' + text);
      console.log('[QQ农场] 推码失败: ' + reason);
    }
  } catch (err) {
    console.log('[QQ农场] 推码请求异常: ' + (err && err.message ? err.message : String(err)));
  }

  // ProxyPin 官方规范：return null 立即中断/阻断原请求，严禁放行给腾讯服务器消耗 code
  return null;
}

async function onResponse(context, request, response) {
  return response;
}
`;
}

function renderReqablePython(submitUrl: string, token: string, defaultPlatform: string, userId: string): string {
    return `# -*- coding: utf-8 -*-
"""
QQ 经典农场 — 一人一链本地自动推码脚本 (Reqable Python)
=====================================================================
【安全配置要求（必须严格遵守）】
1. Reqable SSL 代理白名单【仅限】配置: ${MITM_TARGET_HOST}
   严禁解密其他任何域名！
2. 脚本生效 URL 匹配: https://${MITM_TARGET_HOST}${MITM_TARGET_PATH}*
3. 截获一次性 code 后立即异步 POST 上报上海服务端，并强制阻断原请求，
   防止官方客户端抢先消耗 code。

归属用户: ${userId}
=====================================================================
"""

import json
import threading
import urllib.error
import urllib.parse
import urllib.request

from reqable import *  # noqa: F401,F403

SUBMIT_URL = ${escapePyString(submitUrl)}
UPLOAD_TOKEN = ${escapePyString(token)}
DEFAULT_PLATFORM = ${escapePyString(defaultPlatform)}
TARGET_HOST = ${escapePyString(MITM_TARGET_HOST)}
TARGET_PATH = ${escapePyString(MITM_TARGET_PATH)}


def _mask(value: str) -> str:
    s = (value or "").strip()
    if len(s) <= 8:
        return (s[:2] + "***") if s else ""
    return f"{s[:4]}***{s[-4:]}"


def _post_code_async(payload: dict) -> None:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        SUBMIT_URL,
        data=data,
        headers={"Content-Type": "application/json", "User-Agent": "QQFarm-Reqable/1.0"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=25) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            try:
                body = json.loads(raw)
            except Exception:
                body = {}
            if body.get("ok"):
                info = body.get("data") or {}
                print(f"[QQ农场] 登录成功 | GID={info.get('gid', '-')} | 昵称={info.get('nickname', '-')}")
            else:
                print(f"[QQ农场] 推码失败: {body.get('error') or body.get('code') or resp.status}")
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="replace")
        try:
            body = json.loads(raw)
            msg = body.get("error") or body.get("code") or raw
        except Exception:
            msg = raw or str(e)
        print(f"[QQ农场] 推码失败 (HTTP {e.code}): {msg}")
    except Exception as e:
        print(f"[QQ农场] 推码网络异常: {e}")


def onRequest(context, request):
    url = str(getattr(context, "url", "") or getattr(request, "url", "") or "")
    parsed = urllib.parse.urlparse(url)
    host = (parsed.hostname or "").lower()
    if host != TARGET_HOST or not parsed.path.startswith(TARGET_PATH):
        return request

    qs = urllib.parse.parse_qs(parsed.query)
    code = (qs.get("code") or [""])[0].strip()
    client_version = (qs.get("ver") or qs.get("client_version") or [""])[0].strip()
    platform = (qs.get("platform") or [DEFAULT_PLATFORM])[0].strip().lower()

    if not code:
        print("[QQ农场] 命中网关但 URL 中缺少 code 参数")
        return request

    print(f"[QQ农场] 已截获一次性 code={_mask(code)} (ver={client_version or 'default'})，阻断原请求并异步提交...")

    payload = {
        "token": UPLOAD_TOKEN,
        "code": code,
        "platform": "wx" if platform == "wx" else "qq",
    }
    if client_version:
        payload["client_version"] = client_version

    threading.Thread(target=_post_code_async, args=(payload,), daemon=True).start()

    # 硬性要求：必须中断/阻断原请求，严禁放行给腾讯网关消耗 code
    if hasattr(context, "abort"):
        context.abort()
        return None
    if hasattr(request, "abort"):
        request.abort()
        return None
    return None
`;
}

function renderUniversalMobileJs(submitUrl: string, token: string, defaultPlatform: string, userId: string): string {
    return `/**
 * QQ 经典农场 — 一人一链本地自动推码通用脚本 (Quantumult X / Loon)
 * =====================================================================
 * 【安全红线】MITM hostname 仅限: ${MITM_TARGET_HOST}
 * 匹配 URL: ^https?:\\/\\/gate-obt\\.nqf\\.qq\\.com\\/prod\\/ws
 * 归属用户: ${userId}
 * =====================================================================
 */

const SUBMIT_URL = ${escapeJsString(submitUrl)};
const UPLOAD_TOKEN = ${escapeJsString(token)};
const DEFAULT_PLATFORM = ${escapeJsString(defaultPlatform)};

const isQX = typeof $task !== 'undefined';
const isLoon = !isQX && typeof $httpClient !== 'undefined';

function notify(subtitle, body) {
  if (typeof $notify === 'function') {
    $notify('QQ 经典农场', subtitle, body);
  } else if (typeof $notification !== 'undefined' && typeof $notification.post === 'function') {
    $notification.post('QQ 经典农场', subtitle, body);
  }
  console.log('[QQ农场] ' + subtitle + ' - ' + body);
}

function mask(v) {
  const s = String(v || '').trim();
  if (s.length <= 8) return s ? s.slice(0, 2) + '***' : '';
  return s.slice(0, 4) + '***' + s.slice(-4);
}

function parseQuery(urlStr) {
  const out = {};
  const idx = String(urlStr || '').indexOf('?');
  if (idx < 0) return out;
  const query = String(urlStr).slice(idx + 1).split('#')[0];
  for (const part of query.split('&')) {
    if (!part) continue;
    const eq = part.indexOf('=');
    const k = eq >= 0 ? part.slice(0, eq) : part;
    const v = eq >= 0 ? part.slice(eq + 1) : '';
    try {
      out[decodeURIComponent(k)] = decodeURIComponent(v);
    } catch (_) {
      out[k] = v;
    }
  }
  return out;
}

function blockResponse() {
  if (isQX) {
    $done({
      status: 'HTTP/1.1 403 Forbidden',
      headers: { 'Content-Type': 'text/plain; charset=utf-8', 'X-QQ-Farm-Captured': '1' },
      body: 'Captured by QQ Farm Bot',
    });
  } else {
    $done({
      response: {
        status: 403,
        headers: { 'Content-Type': 'text/plain; charset=utf-8', 'X-QQ-Farm-Captured': '1' },
        body: 'Captured by QQ Farm Bot',
      },
    });
  }
}

(function main() {
  const reqUrl = (typeof $request !== 'undefined' && $request && $request.url) ? String($request.url) : '';
  const qs = parseQuery(reqUrl);
  const code = String(qs.code || '').trim();
  const clientVersion = String(qs.ver || qs.client_version || '').trim();
  const platform = String(qs.platform || DEFAULT_PLATFORM || 'qq').trim().toLowerCase();

  if (!code) {
    $done({});
    return;
  }

  const payload = JSON.stringify({
    token: UPLOAD_TOKEN,
    code: code,
    client_version: clientVersion || undefined,
    platform: platform === 'wx' ? 'wx' : 'qq',
  });

  const handleResult = (statusCode, rawBody) => {
    let json = {};
    try { json = JSON.parse(rawBody || '{}'); } catch (_) {}
    if (json && json.ok) {
      const gid = (json.data && json.data.gid) ? String(json.data.gid) : '-';
      const nick = (json.data && json.data.nickname) ? String(json.data.nickname) : '已上线';
      notify('登录成功', '账号: ' + nick + ' (GID: ' + gid + ') | code: ' + mask(code));
    } else {
      const reason = (json && (json.error || json.code)) || ('HTTP ' + statusCode);
      notify('推码失败', String(reason));
    }
    blockResponse();
  };

  if (isQX) {
    $task.fetch({
      url: SUBMIT_URL,
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: payload,
    }).then(
      (resp) => handleResult(resp.statusCode, resp.body),
      (err) => {
        notify('推码异常', String((err && err.error) || err || '网络错误'));
        blockResponse();
      }
    );
    return;
  }

  if (isLoon) {
    $httpClient.post({
      url: SUBMIT_URL,
      headers: { 'Content-Type': 'application/json' },
      body: payload,
    }, (err, resp, data) => {
      if (err) {
        notify('推码异常', String(err));
        blockResponse();
        return;
      }
      handleResult((resp && resp.status) || 0, data);
    });
    return;
  }

  // 兜底：依然阻断原请求防止 code 被消费
  blockResponse();
})();
`;
}

function renderQxRewriteConf(scriptUrl: string, userId: string): string {
    return `#!name=QQ 经典农场自动推码 (${userId})
#!desc=仅对 ${MITM_TARGET_HOST} 启用 MITM，截获一次性登录 code 并阻断原请求，自动提交至服务端。

[rewrite_local]
^https?:\\/\\/gate-obt\\.nqf\\.qq\\.com\\/prod\\/ws url script-request-header ${scriptUrl}

[mitm]
hostname = ${MITM_TARGET_HOST}
`;
}

function renderLoonPlugin(scriptUrl: string, userId: string): string {
    return `#!name = QQ 经典农场自动推码 (${userId})
#!desc = 仅解密 ${MITM_TARGET_HOST}，截获一次性登录 code 后阻断原请求并自动提交至服务端。
#!tag = QQFarm

[Script]
http-request ^https?:\\/\\/gate-obt\\.nqf\\.qq\\.com\\/prod\\/ws script-path=${scriptUrl}, requires-body=false, timeout=25, tag=QQFarmCodeCapture

[MitM]
hostname = ${MITM_TARGET_HOST}
`;
}

export function renderCaptureScript(input: CaptureScriptRenderInput): RenderedCaptureScript {
    const baseUrl = normalizePublicBaseUrl(input.publicBaseUrl);
    const submitUrl = `${baseUrl}/api/farm/code/submit`;
    const platform = input.platform === 'wx' ? 'wx' : 'qq';
    const safeUser = String(input.userId || 'user').replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 32) || 'user';
    const jsSubUrl = input.scriptUrl || `${baseUrl}/api/farm/capture-script/${encodeURIComponent(input.target === 'loon-plugin' ? 'loon' : 'qx')}?token=${encodeURIComponent(input.token)}`;

    switch (input.target) {
        case 'proxypin':
            return {
                target: 'proxypin',
                filename: `qq-farm-proxypin-${safeUser}.js`,
                contentType: 'application/javascript; charset=utf-8',
                content: renderProxyPinJs(submitUrl, input.token, platform, input.userId),
                mitmHostWhitelist: [MITM_TARGET_HOST],
                submitUrl,
            };
        case 'reqable':
            return {
                target: 'reqable',
                filename: `qq-farm-reqable-${safeUser}.py`,
                contentType: 'text/x-python; charset=utf-8',
                content: renderReqablePython(submitUrl, input.token, platform, input.userId),
                mitmHostWhitelist: [MITM_TARGET_HOST],
                submitUrl,
            };
        case 'qx':
        case 'loon':
            return {
                target: input.target,
                filename: `qq-farm-${input.target}-${safeUser}.js`,
                contentType: 'application/javascript; charset=utf-8',
                content: renderUniversalMobileJs(submitUrl, input.token, platform, input.userId),
                mitmHostWhitelist: [MITM_TARGET_HOST],
                submitUrl,
            };
        case 'qx-conf':
            return {
                target: 'qx-conf',
                filename: `qq-farm-qx-${safeUser}.conf`,
                contentType: 'text/plain; charset=utf-8',
                content: renderQxRewriteConf(jsSubUrl, input.userId),
                mitmHostWhitelist: [MITM_TARGET_HOST],
                submitUrl,
            };
        case 'loon-plugin':
            return {
                target: 'loon-plugin',
                filename: `qq-farm-loon-${safeUser}.plugin`,
                contentType: 'text/plain; charset=utf-8',
                content: renderLoonPlugin(jsSubUrl, input.userId),
                mitmHostWhitelist: [MITM_TARGET_HOST],
                submitUrl,
            };
        default:
            throw new Error(`Unsupported script target: ${String(input.target)}`);
    }
}
