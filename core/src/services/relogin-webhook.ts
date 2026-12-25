import crypto from 'node:crypto';

export {};

export type DisconnectCategory = 'normal_close' | 'kickout' | 'session_expired' | 'network_disconnect';

export interface ReloginRequiredEvent {
    accountId: string;
    accountName: string;
    ownerUserId?: string;
    gid?: string;
    platform?: string;
    category: DisconnectCategory;
    reason: string;
    disconnectCode?: number;
    timestamp: number;
    guidance: string;
}

type ReloginHookListener = (event: ReloginRequiredEvent) => void | Promise<void>;

const listeners = new Set<ReloginHookListener>();

export function onReloginRequired(listener: ReloginHookListener): () => void {
    listeners.add(listener);
    return () => { listeners.delete(listener); };
}

/**
 * 区分正常关闭、被顶号下线、会话过期与其他异常断连。
 */
export function classifyDisconnectEvent(params: {
    intentional?: boolean;
    source?: string;
    code?: number;
    reason?: string;
}): DisconnectCategory {
    if (params.intentional) return 'normal_close';
    const source = String(params.source || '').toLowerCase();
    const reason = String(params.reason || '').toLowerCase();
    const code = Number(params.code) || 0;

    if (source.includes('kickout') || /被踢|顶号|异地|kick/.test(reason)) {
        return 'kickout';
    }
    if (
        source.includes('heartbeat_timeout')
        || source.includes('login_timeout')
        || code === 400
        || code === 401
        || code === 403
        || code === 1008
        || /expired|失效|过期|invalid|unauthorized|forbidden/.test(reason)
    ) {
        return 'session_expired';
    }
    if (code === 1000 && !reason) {
        return 'normal_close';
    }
    return 'network_disconnect';
}

export function buildReloginGuidance(category: DisconnectCategory): string {
    switch (category) {
        case 'kickout':
            return '账号在其他设备登录被顶号下线，请重新扫码登录，或打开本地抓码工具进一次游戏自动补码。';
        case 'session_expired':
            return '登录会话已过期且无法自动恢复，请重新扫码或开关一次本地抓码工具重新推码上线。';
        case 'network_disconnect':
            return '游戏连接异常断开且重连失败，请重新扫码或使用专属本地抓码链接重新上线。';
        default:
            return '';
    }
}

async function postWebhook(event: ReloginRequiredEvent): Promise<void> {
    const url = String(process.env.RELOGIN_WEBHOOK_URL || '').trim();
    if (!url) return;

    const body = JSON.stringify({
        event: 'farm.account.needs_relogin',
        data: event,
    });
    const headers: Record<string, string> = {
        'Content-Type': 'application/json',
        'User-Agent': 'qq-farm-bot/relogin-webhook',
    };
    const bearer = String(process.env.RELOGIN_WEBHOOK_TOKEN || '').trim();
    if (bearer) {
        headers.Authorization = /^bearer\s+/i.test(bearer) ? bearer : `Bearer ${bearer}`;
    }
    const secret = String(process.env.RELOGIN_WEBHOOK_SECRET || '').trim();
    if (secret) {
        headers['X-Farm-Signature'] = crypto.createHmac('sha256', secret).update(body).digest('hex');
    }

    const timeoutMs = Math.max(2000, Math.min(15_000, Number.parseInt(String(process.env.RELOGIN_WEBHOOK_TIMEOUT_MS || '5000'), 10) || 5000));
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
        const res = await fetch(url, { method: 'POST', headers, body, signal: controller.signal });
        if (!res.ok) {
            console.warn(`[ReloginWebhook] 推送失败 HTTP ${res.status} (accountId=${event.accountId}, category=${event.category})`);
        }
    } catch (err: any) {
        console.warn(`[ReloginWebhook] 推送异常 (accountId=${event.accountId}): ${err?.message || err}`);
    } finally {
        clearTimeout(timer);
    }
}

export async function dispatchReloginRequired(event: ReloginRequiredEvent): Promise<void> {
    if (event.category === 'normal_close') return;
    const tasks: Array<Promise<void>> = [postWebhook(event)];
    for (const listener of listeners) {
        tasks.push(
            Promise.resolve()
                .then(() => listener(event))
                .catch((err: any) => {
                    console.warn(`[ReloginHook] 监听器异常: ${err?.message || err}`);
                }),
        );
    }
    await Promise.allSettled(tasks);
}
