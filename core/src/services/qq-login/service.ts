import type { LoginSettings } from '../../types/config';
export {};

const axios = require('axios').default;
const store = require('../../models/store');
const crypto = require('node:crypto');
const fs = require('node:fs');
const QRCode = require('qrcode');
const { resolveProvinceNapcatEndpoint } = require('../proxy-provider');
const { maskSecret } = require('../../utils/mask');

const QQ_MINIAPP_APP_ID = '1112386029';
const REQUEST_TIMEOUT_MS = 120_000;
// QQ 登录二维码真实有效期约 120s（实测 120-125s 被 NapCat 自动刷新换新），
// 任务 TTL 取 115s，保证过期提醒在二维码失效前几秒发出，不让用户扫死码干等。
const TTL_MS = 115000;
// 现有任务剩余时间低于此值时不再复用旧二维码，刷新重建
const REUSE_MIN_REMAINING_MS = 30000;
const TOKEN_FILE = process.env.NAPCAT_TOKEN_FILE || '/app/napcat-auth/token';

let webUiCredential = '';

// 全局任务存储
declare global {
    var _qqLoginTask: {
        id: string;
        owner: string;
        status: QqLoginTaskStatus;
        qrImage: string;
        qrUrl?: string;
        province?: string;
        napcatEndpoint?: string;
        expiresAt: number;
        user?: any;
        result?: { code: string; uin: string; nickname: string };
        cleanupPromise?: Promise<void>;
    } | undefined;
}

export type QqLoginTaskStatus
    = 'waiting_scan'
    | 'scanned'
    | 'confirmed'
    | 'cancelled'
    | 'expired'
    | 'failed'
    | 'cleaning'
    | 'cleanup_failed';

export interface QqLoginTask {
    taskId: string;
    status: QqLoginTaskStatus;
    qrImage: string;
    qrUrl?: string;
    province?: string;
    expiresAt: number;
    uin: string;
    nickname: string;
}

function authToken(): string {
    try {
        return fs.readFileSync(TOKEN_FILE, 'utf8').trim();
    } catch {
        return '';
    }
}

function napCatEndpoint(override?: string): string {
    return String(override || globalThis._qqLoginTask?.napcatEndpoint || process.env.NAPCAT_WEBUI_URL || 'http://napcat:6099/api').trim();
}

function napCatOpenAuthEndpoint(): string {
    return process.env.NAPCAT_OPENAUTH_URL || 'http://napcat:6099/plugin/qq-miniapp-openauth/api';
}

function loginSettings(): LoginSettings {
    const settings = store.getLoginSettings();
    if (!settings?.qqQrLogin)
        throw new Error('QQ扫码登录未开启');
    return settings;
}

function apiUrl(endpoint: string, path: string): string {
    return `${endpoint.replace(/\/+$/, '')}${path}`;
}

async function webUiLogin(): Promise<string> {
    if (webUiCredential) return webUiCredential;
    
    const token = authToken();
    if (!token) throw new Error('NapCat Token 文件不存在或为空');
    
    const hash = crypto.createHash('sha256').update(`${token}.napcat`).digest('hex');
    const endpoint = napCatEndpoint();
    
    console.log('[QQ Login] 尝试登录NapCat WebUI...');
    
    try {
        const response = await axios.post(apiUrl(endpoint, '/auth/login'), { hash }, {
            timeout: REQUEST_TIMEOUT_MS,
            validateStatus: status => status === 200,
            headers: { 'Content-Type': 'application/json' },
        });
        const credential = response?.data?.data?.Credential || '';
        if (!credential) throw new Error('NapCat WebUI 登录失败');
        webUiCredential = credential;
        console.log('[QQ Login] WebUI登录成功');
        return credential;
    } catch (error: any) {
        console.error('[QQ Login] WebUI登录失败:', error.message);
        throw new Error(`NapCat WebUI 登录失败: ${error.message}`);
    }
}

async function requestWebUI(path: string, body: any = {}): Promise<any> {
    const credential = await webUiLogin();
    const endpoint = napCatEndpoint();
    try {
        const response = await axios.post(apiUrl(endpoint, path), body, {
            timeout: REQUEST_TIMEOUT_MS,
            validateStatus: status => status === 200,
            headers: {
                'Content-Type': 'application/json',
                'Authorization': `Bearer ${credential}`,
            },
        });
        const data = response?.data;
        if (data?.code !== undefined && Number(data.code) !== 0) {
            throw new Error(data.message || 'NapCat WebUI 请求失败');
        }
        return normalize(data);
    } catch (error: any) {
        if (/unauthorized|credential|凭证|认证/i.test(error.message)) {
            webUiCredential = '';
        }
        throw error;
    }
}

function normalize(value: any): any {
    if (!value || typeof value !== 'object') return value;
    return { ...value, ...(value.data || {}), ...(value.result || {}), ...(value.data?.result || {}) };
}

function hasQqSession(state: any): boolean {
    return state?.isLogin === true || state?.isOffline === true;
}

async function logout(): Promise<void> {
    const openAuthEndpoint = napCatOpenAuthEndpoint();
    const token = authToken();
    // 清除快速登录（防止NapCat重启后恢复会话）
    await requestWebUI('/QQLogin/SetQuickLoginQQ', { uin: '' }).catch(() => {});
    // 调用插件登出
    try {
        await axios.post(apiUrl(openAuthEndpoint, '/logout'), undefined, {
            timeout: 10000,
            headers: { 'Authorization': `Bearer ${token}` },
        });
    } catch {}
    // 等待并确认登出
    await new Promise(resolve => setTimeout(resolve, 250));
    try {
        const state = await requestWebUI('/QQLogin/CheckLoginStatus');
        if (!hasQqSession(state)) return;
    } catch {}
    // 仍未登出，重启NapCat
    await resetNapcat();
}

async function resetNapcat(): Promise<void> {
    await requestWebUI('/QQLogin/RestartNapCat').catch(() => {});
    for (let i = 0; i < 24; i++) {
        await new Promise(resolve => setTimeout(resolve, i ? 250 : 1000));
        try {
            const state = await requestWebUI('/QQLogin/CheckLoginStatus');
            if (!hasQqSession(state)) return;
        } catch {}
    }
    console.warn('[QQ Login] NapCat 重启后仍未确认退出登录');
}

async function clearStaleSession(): Promise<void> {
    try {
        const state = await requestWebUI('/QQLogin/CheckLoginStatus');
        if (hasQqSession(state)) await logout();
    } catch (error: any) {
        if (!/QQ Is Logined/i.test(error.message)) return;
        await logout();
    }
}

function extractUin(user: any): string {
    // NapCat GetQQLoginInfo 返回 selfInfo，uin 为纯数字 QQ 号（number|string）
    const raw = String(user?.uin || user?.user_id || user?.qq || '').trim();
    return /^\d+$/.test(raw) ? raw : '';
}

function extractNickname(user: any): string {
    return String(user?.nickname || user?.nick || '').trim();
}

function taskPublic(task: any) {
    return { taskId: task.id, status: task.status, qrImage: task.qrImage || '', qrUrl: task.qrUrl || '', province: task.province || '', expiresAt: task.expiresAt, uin: String(task.result?.uin || extractUin(task.user) || ''), nickname: String(task.result?.nickname || extractNickname(task.user) || '') };
}

async function createLoginTask(options: { province?: string; forceRefresh?: boolean } = {}): Promise<QqLoginTask> {
    loginSettings();
    const province = String(options.province || '').trim();
    const provinceEndpoint = province ? resolveProvinceNapcatEndpoint(province) : '';
    const forceRefresh = options.forceRefresh !== false;

    console.log(`[QQ Login] 开始创建全新登录任务 (province=${province || 'default'}, forceRefresh=${forceRefresh})...`);

    const current = globalThis._qqLoginTask;
    if (current) {
        if (current.status === 'cleaning') {
            if (current.cleanupPromise) {
                console.log('[QQ Login] 检测到上一账号正在清理会话，等待清理完成...');
                await Promise.race([
                    current.cleanupPromise.catch(() => {}),
                    new Promise(resolve => setTimeout(resolve, 15000)),
                ]);
            }
            const afterWait = globalThis._qqLoginTask;
            if (afterWait === current) {
                if (afterWait.status === 'cleaning' || afterWait.status === 'cleanup_failed') {
                    await resetNapcat();
                }
                delete globalThis._qqLoginTask;
            }
        } else if (current.status === 'cleanup_failed') {
            await resetNapcat();
            delete globalThis._qqLoginTask;
        } else if (
            forceRefresh
            || current.expiresAt <= Date.now()
            || current.status === 'expired'
            || current.status === 'cancelled'
            || current.status === 'failed'
            || ((current.status === 'waiting_scan' || current.status === 'scanned')
                && current.expiresAt - Date.now() < REUSE_MIN_REMAINING_MS)
        ) {
            // 防二维码污染：每次请求/刷新二维码都彻底作废旧会话，绝不缓存已失效或报错的旧码。
            delete globalThis._qqLoginTask;
        } else {
            return taskPublic(current);
        }
    }

    // 清除旧的credential（如命中按省 NapCat 节点映射，先设置目标节点）
    webUiCredential = '';
    if (provinceEndpoint) {
        globalThis._qqLoginTask = {
            id: '',
            owner: '',
            status: 'waiting_scan',
            qrImage: '',
            province,
            napcatEndpoint: provinceEndpoint,
            expiresAt: 0,
        };
    }
    
    // 清理可能存在的旧会话
    await clearStaleSession();
    
    // 刷新二维码
    try {
        console.log('[QQ Login] 刷新二维码...');
        await requestWebUI('/QQLogin/RefreshQRcode');
        await new Promise(resolve => setTimeout(resolve, 300));
    } catch (error: any) {
        console.log('[QQ Login] 刷新二维码失败，继续尝试获取:', error.message);
    }
    
    // 获取二维码
    console.log('[QQ Login] 获取二维码...');
    let result;
    try {
        result = await requestWebUI('/QQLogin/GetQQLoginQrcode');
    } catch (error: any) {
        if (/QQ Is Logined/i.test(error.message)) {
            await logout();
        }
        await requestWebUI('/QQLogin/RefreshQRcode');
        await new Promise(resolve => setTimeout(resolve, 300));
        result = await requestWebUI('/QQLogin/GetQQLoginQrcode');
    }
    
    const raw = result.qrcode || result.qrCode || result.qrUrl || result.qr_url || result.image || result.base64;
    if (!raw) {
        console.error('[QQ Login] NapCat返回数据:', JSON.stringify(result));
        throw new Error('NapCat 未返回登录二维码');
    }
    
    console.log('[QQ Login] 二维码获取成功');
    
    let qrImage: string;
    if (/^data:image\//i.test(raw)) {
        qrImage = raw;
    } else if (/^[a-z0-9+/]+={0,2}$/i.test(raw) && raw.length > 128) {
        qrImage = `data:image/png;base64,${raw}`;
    } else {
        qrImage = await QRCode.toDataURL(raw, { width: 280, margin: 1 });
    }
    
    // 记录当前二维码 URL：二维码失效后 NapCat 会自动刷新换新码并清掉 loginError，
    // 之后只能靠 qrcodeurl 变化识别旧码已失效。
    let qrUrl = '';
    for (let i = 0; i < 4 && !qrUrl; i++) {
        try {
            const state = await requestWebUI('/QQLogin/CheckLoginStatus');
            qrUrl = String(state.qrcodeurl || '');
        } catch {}
        if (!qrUrl) await new Promise(resolve => setTimeout(resolve, 300));
    }

    const task = {
        id: crypto.randomBytes(18).toString('hex'),
        owner: '',
        status: 'waiting_scan' as QqLoginTaskStatus,
        qrImage,
        qrUrl,
        province: province || undefined,
        napcatEndpoint: provinceEndpoint || undefined,
        expiresAt: Date.now() + TTL_MS,
    };

    // 保存任务到全局变量
    globalThis._qqLoginTask = task;

    console.log(`[QQ Login] 登录任务创建成功，ID=${maskSecret(task.id, 4, 4)}, province=${province || 'default'}`);
    
    return taskPublic(task);
}

async function queryLoginStatus(taskId: string): Promise<QqLoginTask> {
    loginSettings();
    const task = globalThis._qqLoginTask;
    
    if (!task || task.id !== taskId) {
        throw new Error('登录任务不存在或已过期');
    }
    
    if (task.result) return taskPublic(task);

    if (task.status === 'expired' || task.expiresAt <= Date.now()) {
        task.status = 'expired';
        return taskPublic(task);
    }

    const state = await requestWebUI('/QQLogin/CheckLoginStatus');
    // NapCat CheckLoginStatus 实际返回 {isLogin,isOffline,loginPhase,qrLoginAccepted,coreReady,qrcodeurl,loginError}，
    // 没有 status/message 文本。loginPhase: waiting_qrcode|generating_qrcode|qrcode_scanned|initializing|ready|offline|reconnecting。
    // 二维码失效时 ErrType=1/ErrCode=3，NapCat 置 loginError='二维码已过期，请刷新' 后自动刷新新码，
    // 新码生成又会清掉 loginError，所以还要靠 qrcodeurl 变化识别旧码失效。
    const phase = String(state.loginPhase || '');
    const loginError = String(state.loginError || '');
    const qrUrl = String(state.qrcodeurl || '');
    if (!task.qrUrl && qrUrl) task.qrUrl = qrUrl;

    if (state.isLogin === true) {
        task.status = 'confirmed';
        try {
            const user = normalize(await requestWebUI('/QQLogin/GetQQLoginInfo'));
            if (extractUin(user)) {
                task.user = user;
            }
        } catch {}
    } else if (phase === 'qrcode_scanned' || state.qrLoginAccepted === true) {
        task.status = 'scanned';
    } else if (/过期|失效|expired|timeout/i.test(loginError)) {
        task.status = 'expired';
    } else if (task.qrUrl && qrUrl && qrUrl !== task.qrUrl) {
        // 二维码已被 NapCat 自动刷新换新，旧码失效
        task.status = 'expired';
    }

    return taskPublic(task);
}

async function getMiniappCode(taskId: string): Promise<{ code: string; nickname: string; uin: string }> {
    loginSettings();
    const task = globalThis._qqLoginTask;
    
    if (!task || task.id !== taskId) {
        throw new Error('登录任务不存在或已过期');
    }
    
    if (task.result) return { code: task.result.code, nickname: task.result.nickname, uin: task.result.uin };
    
    if (task.status !== 'confirmed') {
        throw new Error('请先完成 QQ 扫码确认');
    }
    
    // 防抢扫校验依赖 uin：取码前若登录态 uin 还没拿到，再补拉一次 GetQQLoginInfo
    if (!extractUin(task.user)) {
        try {
            const user = normalize(await requestWebUI('/QQLogin/GetQQLoginInfo'));
            if (extractUin(user)) task.user = user;
        } catch {}
    }

    const token = authToken();
    const openAuthEndpoint = napCatOpenAuthEndpoint();
    
    // 检查插件状态
    let ready = false;
    for (let i = 0; i < 40; i++) {
        try {
            const health = await axios.get(apiUrl(openAuthEndpoint, '/status'), {
                timeout: 5000,
                headers: { 'Authorization': `Bearer ${token}` },
            });
            if (health.data?.ok === true && health.data?.ready === true) {
                ready = true;
                break;
            }
        } catch {}
        await new Promise(resolve => setTimeout(resolve, 500));
    }
    
    if (!ready) {
        throw new Error('QQ 已确认登录，但 NapCat 上下文尚未就绪，请稍后重试');
    }
    
    // 获取小程序授权码
    const result = await axios.post(apiUrl(openAuthEndpoint, '/miniapp'),
        { appId: QQ_MINIAPP_APP_ID, interactive: true },
        {
            timeout: REQUEST_TIMEOUT_MS,
            headers: {
                'Content-Type': 'application/json',
                'Authorization': `Bearer ${token}`,
            },
        }
    );
    
    const authCode = String(result.data?.code || '').trim();
    if (!result.data?.ok || !authCode) {
        throw new Error(result.data?.error || 'NapCat 未返回小程序授权 Code');
    }
    
    // 保存结果
    task.result = {
        code: authCode,
        // openauth 插件 /miniapp 响应不带 uin/nickname，唯一可信来源是 NapCat 登录态 selfInfo
        uin: extractUin(result.data) || extractUin(task.user),
        nickname: extractNickname(result.data) || extractNickname(task.user),
    };
    
    // 登出NapCat临时会话，节省资源并避免QQ异地登录被封
    console.log('[QQ Login] 获取授权码成功，登出NapCat会话...');
    task.status = 'cleaning';
    task.cleanupPromise = logout()
        .then(() => {
            console.log('[QQ Login] NapCat 会话清理完成');
            if (globalThis._qqLoginTask === task) {
                delete globalThis._qqLoginTask;
            }
        })
        .catch((error) => {
            task.status = 'cleanup_failed';
            console.error('[QQ Login] 登出失败:', error.message);
        });
    
    return { code: authCode, nickname: task.result.nickname, uin: task.result.uin };
}

async function cancelLoginTask(taskId: string): Promise<void> {
    const task = globalThis._qqLoginTask;
    if (!task || task.id !== taskId) return;
    
    if (task.status === 'confirmed' || task.status === 'scanned') {
        await logout().catch(() => {});
    }
    delete globalThis._qqLoginTask;
}

export {
    cancelLoginTask,
    createLoginTask,
    getMiniappCode,
    QQ_MINIAPP_APP_ID,
    queryLoginStatus,
};
