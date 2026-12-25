import type { Application, Request, Response } from 'express';
import type { AdminContext } from './context';
import type { CaptureScriptTarget } from '../../services/capture-script-generator';

export {};

const fs = require('node:fs');
const path = require('node:path');
const { createAuthRequired } = require('./middleware');
const { buildZipBuffer } = require('../../utils/mini-zip');
const {
    issueUploadToken,
    resetUploadToken,
    revokeUploadToken,
    verifyUploadToken,
    listUploadTokens,
    getUploadTokenByUser,
} = require('../../models/upload-token-store');
const { submitFarmLoginCode } = require('../../services/farm-code-submit');
const {
    renderCaptureScript,
    normalizePublicBaseUrl,
    MITM_TARGET_HOST,
} = require('../../services/capture-script-generator');
const { maskSecret } = require('../../utils/mask');

const VALID_TARGETS = new Set<CaptureScriptTarget>(['proxypin', 'reqable', 'qx', 'loon', 'qx-conf', 'loon-plugin']);

function inferRequestOrigin(req: Request): string {
    const protoHeader = String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim();
    const proto = protoHeader || req.protocol || 'http';
    const hostHeader = String(req.headers['x-forwarded-host'] || req.headers.host || '').split(',')[0].trim();
    return hostHeader ? `${proto}://${hostHeader}` : '';
}

function buildSubscriptionLinks(baseUrl: string, token: string) {
    const q = encodeURIComponent(token);
    return {
        submit_url: `${baseUrl}/api/farm/code/submit`,
        win_guide: `${baseUrl}/api/farm/capture-script/win-guide?token=${q}`,
        win_bundle: `${baseUrl}/api/farm/capture-script/win-bundle?token=${q}`,
        proxypin_js: `${baseUrl}/api/farm/capture-script/proxypin?token=${q}`,
        reqable_py: `${baseUrl}/api/farm/capture-script/reqable?token=${q}`,
        qx_js: `${baseUrl}/api/farm/capture-script/qx?token=${q}`,
        qx_conf: `${baseUrl}/api/farm/capture-script/qx-conf?token=${q}`,
        loon_js: `${baseUrl}/api/farm/capture-script/loon?token=${q}`,
        loon_plugin: `${baseUrl}/api/farm/capture-script/loon-plugin?token=${q}`,
        mitm_host_whitelist: [MITM_TARGET_HOST],
    };
}

function escapeHtml(text: string): string {
    return String(text || '')
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
}

function resolveWinHelperExePath(): string {
    const dataDir = process.env.FARM_DATA_DIR || '/app/core/data';
    const candidates = [
        process.env.WIN_HELPER_EXE_PATH || '',
        path.join(dataDir, 'helper', 'qq-farm-pusher.exe'),
    ].filter(Boolean);
    for (const p of candidates) {
        if (fs.existsSync(p)) {
            return p;
        }
    }
    return '';
}

function renderWinGuideHtml(params: {
    userId: string;
    token: string;
    tokenMasked: string;
    expiresAt: number;
    bundleUrl: string;
    helperReady: boolean;
}): string {
    const expStr = new Date(params.expiresAt).toLocaleString('zh-CN', { timeZone: 'Asia/Shanghai', hour12: false });
    const safeUser = escapeHtml(params.userId);
    const safeMasked = escapeHtml(params.tokenMasked);
    const safeToken = escapeHtml(params.token);
    const safeBundleUrl = escapeHtml(params.bundleUrl);
    const downloadBtn = params.helperReady
        ? `<a class="btn" href="${safeBundleUrl}">一键下载免配置取码助手（已内置你的口令）</a>`
        : `<div class="warn">服务端尚未放置 qq-farm-pusher.exe，请联系管理员。</div>`;

    return `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>QQ 经典农场 · 专属一键取码</title>
<style>
  body { margin: 0; font-family: -apple-system, "Segoe UI", "PingFang SC", "Microsoft YaHei", sans-serif; background: #0f172a; color: #e2e8f0; }
  .wrap { max-width: 560px; margin: 36px auto; padding: 24px; }
  .card { background: #1e293b; border: 1px solid #334155; border-radius: 14px; padding: 24px; box-shadow: 0 12px 30px rgba(0,0,0,.35); }
  h1 { margin: 0 0 8px; font-size: 20px; color: #f8fafc; }
  .sub { margin: 0 0 18px; font-size: 13px; color: #94a3b8; }
  .btn { display: block; text-align: center; background: #22c55e; color: #052e16; font-weight: 700; text-decoration: none; padding: 13px 16px; border-radius: 10px; font-size: 15px; margin: 16px 0; }
  .btn:hover { background: #4ade80; }
  .steps { margin: 18px 0; padding-left: 20px; line-height: 1.8; font-size: 14px; color: #cbd5e1; }
  .box { background: #0f172a; border: 1px solid #334155; border-radius: 8px; padding: 10px 12px; font-family: Consolas, monospace; font-size: 12px; word-break: break-all; color: #93c5fd; }
  .copy { margin-top: 8px; background: #334155; color: #f8fafc; border: 0; border-radius: 6px; padding: 6px 12px; cursor: pointer; font-size: 12px; }
  .meta { font-size: 12px; color: #94a3b8; margin-top: 16px; line-height: 1.6; }
  .warn { background: #7f1d1d; color: #fecaca; padding: 10px 12px; border-radius: 8px; font-size: 13px; }
</style>
</head>
<body>
<div class="wrap"><div class="card">
  <h1>🌾 QQ 经典农场 · Windows 一键取码</h1>
  <p class="sub">账号：${safeUser} ｜ 口令：${safeMasked} ｜ 有效期至：${escapeHtml(expStr)}</p>
  ${downloadBtn}
  <ol class="steps">
    <li>下载后 <b>解压 ZIP</b>，得到 <code>qq-farm-pusher.exe</code> 和你专属的 <code>farm-token.txt</code>。</li>
    <li><b>双击运行</b> <code>qq-farm-pusher.exe</code>（首次会弹一次 Windows 证书信任窗口，点「是」即可；仅解密 <code>gate-obt.nqf.qq.com</code>）。</li>
    <li>打开<b>电脑版 QQ</b> → 点进 <b>QQ 经典农场</b>（游戏弹「网络异常」属于正常拦截），等 3 秒弹窗提示<b>「登录成功」</b>，系统代理会自动还原。</li>
  </ol>
  <div style="font-size:13px;margin-bottom:6px;color:#cbd5e1;">如之前已下载过助手，只需复制下方专属口令更新：</div>
  <div class="box" id="tok">${safeToken}</div>
  <button class="copy" onclick="navigator.clipboard.writeText(document.getElementById('tok').innerText).then(()=>this.innerText='已复制')">复制专属口令</button>
  <div class="meta">
    ⚠️ 请勿把本链接或压缩包发给他人；如需作废旧口令，请在 QQ 给机器人发「农场重置取码」。<br/>
    💡 以后手动做完限时活动被顶掉线，直接再次双击 <code>qq-farm-pusher.exe</code> 即可 3 秒恢复挂机，无需重复下载。
  </div>
</div></div>
</body>
</html>`;
}

/**
 * 挂载模块一（独立 Token 接码与瞬时握手）与模块三（一人一链本地抓码脚本动态生成）路由。
 * 注意：公开给用户本地抓包工具调用的两个端点使用 upload_token 独立鉴权，
 * 管理端 Token 签发/重置/吊销端点仍由 admin authRequired 保护。
 */
function mountFarmCodeRoutes(app: Application, ctx: AdminContext): void {
    const authRequired = createAuthRequired(ctx);

    // ==================== 模块一：高实时性接码与瞬时握手（upload_token 鉴权） ====================
    app.post('/api/farm/code/submit', async (req: Request, res: Response) => {
        const body = (req.body && typeof req.body === 'object') ? req.body : {};
        const token = String(
            body.token
            || body.upload_token
            || req.headers['x-upload-token']
            || req.query?.token
            || '',
        ).trim();
        const code = String(body.code || '').trim();
        const clientVersion = String(body.client_version || body.clientVersion || body.ver || '').trim();
        const platform = String(body.platform || '').trim();

        const result = await submitFarmLoginCode(ctx.provider, {
            token,
            code,
            clientVersion: clientVersion || undefined,
            platform: platform || undefined,
        });

        res.status(result.httpStatus).json({
            ok: result.ok,
            code: result.code,
            message: result.message,
            ...(result.error ? { error: result.error } : {}),
            ...(result.data ? { data: result.data } : {}),
        });
    });

    // ==================== Windows 免配置一键取码引导页与专属打包下载（upload_token 鉴权） ====================
    app.get('/api/farm/capture-script/win-guide', (req: Request, res: Response) => {
        const token = String(req.query?.token || req.headers['x-upload-token'] || '').trim();
        const verified = verifyUploadToken(token);
        if (!verified.ok) {
            return res.status(401).type('text/plain; charset=utf-8').send(`口令无效或已过期 (${verified.code})，请在 QQ 给机器人发「农场取码」重新获取。`);
        }
        const requestedBase = typeof req.query?.base_url === 'string' ? req.query.base_url : '';
        const publicBaseUrl = normalizePublicBaseUrl(requestedBase, inferRequestOrigin(req));
        const bundleUrl = `${publicBaseUrl}/api/farm/capture-script/win-bundle?token=${encodeURIComponent(token)}`;
        const helperReady = Boolean(resolveWinHelperExePath());
        res.setHeader('Content-Type', 'text/html; charset=utf-8');
        res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate');
        res.setHeader('Referrer-Policy', 'no-referrer');
        return res.status(200).send(renderWinGuideHtml({
            userId: verified.record.userId,
            token,
            tokenMasked: maskSecret(token),
            expiresAt: verified.record.expiresAt,
            bundleUrl,
            helperReady,
        }));
    });

    app.get('/api/farm/capture-script/win-bundle', (req: Request, res: Response) => {
        const token = String(req.query?.token || req.headers['x-upload-token'] || '').trim();
        const verified = verifyUploadToken(token);
        if (!verified.ok) {
            return res.status(401).json({
                ok: false,
                code: verified.code,
                error: verified.error,
            });
        }
        const exePath = resolveWinHelperExePath();
        if (!exePath) {
            return res.status(503).json({
                ok: false,
                code: 'helper_unavailable',
                error: '服务端尚未放置 Windows 取码助手二进制文件',
            });
        }
        const requestedBase = typeof req.query?.base_url === 'string' ? req.query.base_url : '';
        const publicBaseUrl = normalizePublicBaseUrl(requestedBase, inferRequestOrigin(req));
        const exeBuf = fs.readFileSync(exePath);
        const tokenTxt = [
            '# QQ 经典农场取码助手专属配置（请勿发给他人）',
            `# 所属用户: ${verified.record.userId}`,
            `server=${publicBaseUrl}`,
            `token=${token}`,
            '',
        ].join('\r\n');
        const readmeTxt = [
            'QQ 经典农场 · Windows 免配置一键取码助手',
            '========================================',
            '1. 请先将本压缩包全部解压到一个文件夹（不要在压缩包预览窗口里直接双击）。',
            '2. 双击运行 qq-farm-pusher.exe：',
            '   - 首次运行会弹出 Windows 证书信任提示，点击「是」（证书仅本机生成、仅解密 gate-obt.nqf.qq.com）。',
            '   - 程序会自动开启临时系统代理，并在登录成功或关闭窗口时自动还原，绝不影响正常上网。',
            '3. 打开电脑版 QQ → 点进「QQ 经典农场」：',
            '   - 农场弹窗「网络异常」属于正常拦截（防止官方客户端抢先消耗一次性 code），直接等 3 秒即可。',
            '   - 看到「登录成功」弹窗后，关闭电脑上的农场窗口即可。',
            '4. 以后手动玩完限时活动被顶掉线，直接再次双击 qq-farm-pusher.exe 即可 3 秒回挂。',
            '',
        ].join('\r\n');

        const zipBuf = buildZipBuffer([
            { name: 'qq-farm-pusher.exe', data: exeBuf },
            { name: 'farm-token.txt', data: Buffer.from(tokenTxt, 'utf8') },
            { name: '使用说明.txt', data: Buffer.from(readmeTxt, 'utf8') },
        ]);

        const safeId = verified.record.userId.replace(/[^a-zA-Z0-9_-]/g, '_');
        res.setHeader('Content-Type', 'application/zip');
        res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate');
        res.setHeader('Content-Disposition', `attachment; filename="qq-farm-pusher-${safeId}.zip"`);
        res.setHeader('Content-Length', String(zipBuf.length));
        return res.status(200).send(zipBuf);
    });

    // ==================== 模块三：「一人一链」本地抓码脚本动态订阅/下载（upload_token 鉴权） ====================
    app.get('/api/farm/capture-script/:target', (req: Request, res: Response) => {
        const rawTarget = String(req.params.target || '').trim().toLowerCase() as CaptureScriptTarget;
        if (!VALID_TARGETS.has(rawTarget)) {
            return res.status(400).json({
                ok: false,
                code: 'invalid_target',
                error: '不支持的脚本格式，可选: proxypin, reqable, qx, loon, qx-conf, loon-plugin',
            });
        }

        const token = String(req.query?.token || req.headers['x-upload-token'] || '').trim();
        const verified = verifyUploadToken(token);
        if (!verified.ok) {
            return res.status(401).json({
                ok: false,
                code: verified.code,
                error: verified.error,
            });
        }

        const requestedBase = typeof req.query?.base_url === 'string' ? req.query.base_url : '';
        const publicBaseUrl = normalizePublicBaseUrl(requestedBase, inferRequestOrigin(req));
        const rendered = renderCaptureScript({
            target: rawTarget,
            token,
            publicBaseUrl,
            userId: verified.record.userId,
            platform: verified.record.platform,
        });

        res.setHeader('Content-Type', rendered.contentType);
        res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate');
        res.setHeader('X-MITM-Host-Whitelist', rendered.mitmHostWhitelist.join(','));
        if (String(req.query?.download || '') === '1') {
            res.setHeader('Content-Disposition', `attachment; filename="${rendered.filename}"`);
        }
        return res.status(200).send(rendered.content);
    });

    // ==================== 管理端：专属 upload_token 签发 / 重置 / 吊销 / 查询 ====================
    app.get('/api/farm/upload-tokens', authRequired, (_req: Request, res: Response) => {
        res.json({ ok: true, data: { tokens: listUploadTokens() } });
    });

    app.post('/api/farm/upload-tokens', authRequired, (req: Request, res: Response) => {
        try {
            const body = (req.body && typeof req.body === 'object') ? req.body : {};
            const userId = String(body.user_id || body.userId || '').trim();
            if (!userId) {
                return res.status(400).json({ ok: false, error: 'user_id 不能为空' });
            }
            const record = issueUploadToken({
                userId,
                accountId: body.account_id || body.accountId,
                platform: body.platform,
                remark: body.remark,
                ttlSec: body.ttl_sec ?? body.ttlSec,
            });
            const publicBaseUrl = normalizePublicBaseUrl(body.public_base_url, inferRequestOrigin(req));
            console.log(`[UploadToken] 已签发令牌 user=${record.userId} token=${maskSecret(record.token)} expiresAt=${new Date(record.expiresAt).toISOString()}`);
            return res.json({
                ok: true,
                data: {
                    user_id: record.userId,
                    upload_token: record.token,
                    token_masked: maskSecret(record.token),
                    account_id: record.accountId || '',
                    platform: record.platform,
                    remark: record.remark || '',
                    expires_at: record.expiresAt,
                    links: buildSubscriptionLinks(publicBaseUrl, record.token),
                },
            });
        } catch (error: any) {
            return res.status(400).json({ ok: false, error: error?.message || '签发 upload_token 失败' });
        }
    });

    app.post('/api/farm/upload-tokens/:userId/reset', authRequired, (req: Request, res: Response) => {
        try {
            const userId = String(req.params.userId || '').trim();
            const body = (req.body && typeof req.body === 'object') ? req.body : {};
            const record = resetUploadToken(userId, {
                accountId: body.account_id || body.accountId,
                platform: body.platform,
                remark: body.remark,
                ttlSec: body.ttl_sec ?? body.ttlSec,
            });
            const publicBaseUrl = normalizePublicBaseUrl(body.public_base_url, inferRequestOrigin(req));
            console.log(`[UploadToken] 已重置令牌 user=${record.userId} newToken=${maskSecret(record.token)}`);
            return res.json({
                ok: true,
                data: {
                    user_id: record.userId,
                    upload_token: record.token,
                    token_masked: maskSecret(record.token),
                    account_id: record.accountId || '',
                    platform: record.platform,
                    expires_at: record.expiresAt,
                    links: buildSubscriptionLinks(publicBaseUrl, record.token),
                },
            });
        } catch (error: any) {
            return res.status(400).json({ ok: false, error: error?.message || '重置 upload_token 失败' });
        }
    });

    app.delete('/api/farm/upload-tokens/:userId', authRequired, (req: Request, res: Response) => {
        const userId = String(req.params.userId || '').trim();
        const ok = revokeUploadToken(userId);
        console.log(`[UploadToken] 吊销令牌 user=${userId} changed=${ok}`);
        res.json({ ok: true, data: { user_id: userId, revoked: ok } });
    });

    // 便捷接口：管理端直接拉取指定用户的「一人一链」订阅清单
    app.get('/api/farm/upload-tokens/:userId/links', authRequired, (req: Request, res: Response) => {
        const userId = String(req.params.userId || '').trim();
        const record = getUploadTokenByUser(userId);
        if (!record || record.expiresAt <= Date.now()) {
            return res.status(404).json({ ok: false, error: '该用户暂无有效 upload_token，请先签发或重置' });
        }
        const publicBaseUrl = normalizePublicBaseUrl(
            typeof req.query?.base_url === 'string' ? req.query.base_url : '',
            inferRequestOrigin(req),
        );
        return res.json({
            ok: true,
            data: {
                user_id: record.userId,
                token_masked: maskSecret(record.token),
                expires_at: record.expiresAt,
                links: buildSubscriptionLinks(publicBaseUrl, record.token),
            },
        });
    });
}

module.exports = { mountFarmCodeRoutes };
