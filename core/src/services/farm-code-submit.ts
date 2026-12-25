export {};

const { verifyUploadToken, touchUploadTokenUsage } = require('../models/upload-token-store');
const { maskSecret } = require('../utils/mask');

export interface SubmitCodeInput {
    token: string;
    code: string;
    clientVersion?: string;
    platform?: string;
}

export interface SubmitCodeResult {
    ok: boolean;
    httpStatus: number;
    code:
        | 'ok'
        | 'token_missing'
        | 'token_invalid'
        | 'token_revoked'
        | 'token_expired'
        | 'code_missing'
        | 'code_invalid'
        | 'handshake_timeout'
        | 'handshake_failed'
        | 'gid_bound_other_user'
        | 'internal_error';
    message: string;
    error?: string;
    data?: {
        account_id: string;
        user_id: string;
        gid: string;
        nickname: string;
        level: number;
        platform: string;
        online: boolean;
    };
}

function getHandshakeTimeoutMs(): number {
    const raw = Number.parseInt(String(process.env.FARM_CODE_HANDSHAKE_TIMEOUT_MS ?? ''), 10);
    if (!Number.isFinite(raw)) return 25_000;
    return Math.min(60_000, Math.max(5_000, raw));
}

function normalizePlatform(input?: string, fallback: 'qq' | 'wx' = 'qq'): 'qq' | 'wx' {
    const text = String(input || '').trim().toLowerCase();
    if (text === 'wx' || text === 'wechat') return 'wx';
    if (text === 'qq') return 'qq';
    return fallback;
}

function classifyHandshakeError(result: any): { code: 'code_invalid' | 'handshake_timeout' | 'handshake_failed'; httpStatus: number; error: string } {
    if (result?.code === 'handshake_timeout') {
        return {
            code: 'handshake_timeout',
            httpStatus: 504,
            error: result?.error || '连接游戏网关握手超时，请重试',
        };
    }
    const wsCode = Number(result?.wsErrorCode) || 0;
    const rawMsg = String(result?.error || '').trim();
    if (
        wsCode === 400
        || wsCode === 401
        || wsCode === 403
        || /code.*(失效|过期|无效|expired|invalid)|400|401|403|登录失败|Unexpected server response: 400/i.test(rawMsg)
    ) {
        return {
            code: 'code_invalid',
            httpStatus: 400,
            error: '登录 code 已失效或已被官方客户端消耗，请重新获取',
        };
    }
    return {
        code: 'handshake_failed',
        httpStatus: 502,
        error: rawMsg || '游戏网关握手失败，请稍后重试',
    };
}

/**
 * 模块一核心：高实时性接码与瞬时握手。
 * 校验 upload_token 后零排队直接拉起/重启对应账号 Worker 建立 wss://gate-obt.nqf.qq.com/prod/ws 握手，
 * 等待解出 GID 后完成归属绑定校验并实时反馈明确 JSON 状态。
 */
export async function submitFarmLoginCode(provider: any, input: SubmitCodeInput): Promise<SubmitCodeResult> {
    const verified = verifyUploadToken(input.token);
    if (!verified.ok) {
        return {
            ok: false,
            httpStatus: 401,
            code: verified.code,
            message: verified.error,
            error: verified.error,
        };
    }

    const code = String(input.code || '').trim();
    if (!code) {
        return {
            ok: false,
            httpStatus: 400,
            code: 'code_missing',
            message: '缺少登录 code 参数',
            error: '缺少登录 code 参数',
        };
    }

    const record = verified.record;
    const platform = normalizePlatform(input.platform, record.platform);
    const clientVersion = String(input.clientVersion || '').trim();
    const maskedToken = maskSecret(input.token);
    const maskedCode = maskSecret(code);

    console.log(
        `[FarmCodeSubmit] 收到接码请求 user=${record.userId} token=${maskedToken} code=${maskedCode} platform=${platform} ver=${clientVersion || 'default'}`,
    );

    if (!provider || typeof provider.getAccounts !== 'function' || typeof provider.addOrUpdateAccount !== 'function') {
        return {
            ok: false,
            httpStatus: 500,
            code: 'internal_error',
            message: '服务端运行态未就绪',
            error: '服务端运行态未就绪',
        };
    }

    const allAccounts: any[] = Array.isArray(provider.getAccounts()?.accounts) ? provider.getAccounts().accounts : [];

    // 查找当前用户已有绑定账号（优先 token 绑定的 accountId，其次 ownerUserId + platform）
    let targetAccount = record.accountId
        ? allAccounts.find(a => String(a.id) === String(record.accountId))
        : null;
    if (targetAccount && targetAccount.ownerUserId && String(targetAccount.ownerUserId) !== record.userId) {
        targetAccount = null;
    }
    if (!targetAccount) {
        targetAccount = allAccounts.find(
            a => String(a.ownerUserId || '') === record.userId && String(a.platform || 'qq') === platform,
        ) || allAccounts.find(a => String(a.ownerUserId || '') === record.userId) || null;
    }

    let createdNewAccount = false;
    let targetAccountId = '';

    try {
        if (targetAccount) {
            targetAccountId = String(targetAccount.id);
            provider.addOrUpdateAccount({
                id: targetAccountId,
                name: targetAccount.name || record.remark || record.userId,
                code,
                platform,
                ownerUserId: record.userId,
                needsRelogin: false,
                lastDisconnectReason: '',
                ...(clientVersion ? { lastClientVersion: clientVersion } : {}),
            });
        } else {
            createdNewAccount = true;
            const saved = provider.addOrUpdateAccount({
                name: record.remark || `用户-${record.userId}`,
                code,
                platform,
                ownerUserId: record.userId,
                needsRelogin: false,
                lastDisconnectReason: '',
                ...(clientVersion ? { lastClientVersion: clientVersion } : {}),
            });
            const added = Array.isArray(saved?.accounts) ? saved.accounts.at(-1) : null;
            if (!added?.id) {
                throw new Error('创建账号记录失败');
            }
            targetAccountId = String(added.id);
        }

        const timeoutMs = getHandshakeTimeoutMs();
        const handshake = await provider.connectAccountAndWaitHandshake(targetAccountId, {
            clientVersion: clientVersion || undefined,
            timeoutMs,
        });

        if (!handshake || !handshake.ok || !handshake.gid) {
            const classified = classifyHandshakeError(handshake);
            if (createdNewAccount) {
                await provider.stopAccount(targetAccountId).catch(() => {});
                try { provider.deleteAccount(targetAccountId); } catch {}
            } else {
                provider.addOrUpdateAccount({
                    id: targetAccountId,
                    needsRelogin: true,
                    lastDisconnectReason: classified.error,
                });
            }
            console.warn(
                `[FarmCodeSubmit] 握手失败 user=${record.userId} token=${maskedToken} code=${maskedCode} err=${classified.code}: ${classified.error}`,
            );
            return {
                ok: false,
                httpStatus: classified.httpStatus,
                code: classified.code,
                message: classified.error,
                error: classified.error,
            };
        }

        const liveGid = String(handshake.gid).trim();
        const latestAccounts: any[] = Array.isArray(provider.getAccounts()?.accounts) ? provider.getAccounts().accounts : [];

        // GID 归属绑定校验：防止不同用户之间串号覆盖
        const conflicting = latestAccounts.find(
            a => String(a.id) !== targetAccountId && String(a.gid || '').trim() === liveGid,
        );

        if (conflicting) {
            const existingOwner = String(conflicting.ownerUserId || '').trim();
            if (existingOwner && existingOwner !== record.userId) {
                // 严格拒绝跨用户覆盖：立刻停止本次连接并回滚临时账号
                await provider.stopAccount(targetAccountId).catch(() => {});
                if (createdNewAccount) {
                    try { provider.deleteAccount(targetAccountId); } catch {}
                } else {
                    provider.addOrUpdateAccount({
                        id: targetAccountId,
                        needsRelogin: true,
                        lastDisconnectReason: `GID ${liveGid} 已绑定其他用户`,
                    });
                }
                console.warn(
                    `[FarmCodeSubmit] GID 冲突拒绝 user=${record.userId} gid=${liveGid} existingOwner=${existingOwner}`,
                );
                return {
                    ok: false,
                    httpStatus: 409,
                    code: 'gid_bound_other_user',
                    message: '该游戏账号 (GID) 已绑定其他用户，已拒绝本次登录',
                    error: '该游戏账号 (GID) 已绑定其他用户，已拒绝本次登录',
                };
            }

            // 同用户历史旧记录或未归属旧账号：停掉旧记录的 worker（不中断刚建好的新连接，避免浪费一次性 code）
            if (provider.isAccountRunning && provider.isAccountRunning(String(conflicting.id))) {
                await provider.stopAccount(String(conflicting.id)).catch(() => {});
            }
            if (!existingOwner) {
                provider.addOrUpdateAccount({
                    id: String(conflicting.id),
                    ownerUserId: record.userId,
                });
            }
        }

        // 写回绑定信息与在线状态
        provider.addOrUpdateAccount({
            id: targetAccountId,
            gid: liveGid,
            ownerUserId: record.userId,
            needsRelogin: false,
            lastDisconnectReason: '',
            ...(handshake.nickname ? { nick: handshake.nickname } : {}),
            ...(handshake.avatar ? { avatar: handshake.avatar } : {}),
            ...(clientVersion ? { lastClientVersion: clientVersion } : {}),
        });
        touchUploadTokenUsage(input.token, { accountId: targetAccountId });

        if (typeof provider.addAccountLog === 'function') {
            provider.addAccountLog(
                'code_submit',
                `通过专属推码通道上线 (user=${record.userId}, gid=${liveGid}, code=${maskedCode})`,
                targetAccountId,
                handshake.nickname || record.remark || record.userId,
                { userId: record.userId, gid: liveGid, platform },
            );
        }

        console.log(
            `[FarmCodeSubmit] 瞬时握手上线成功 user=${record.userId} accountId=${targetAccountId} gid=${liveGid} nick=${handshake.nickname || '-'}`,
        );

        return {
            ok: true,
            httpStatus: 200,
            code: 'ok',
            message: '登录成功，挂机实例已上线',
            data: {
                account_id: targetAccountId,
                user_id: record.userId,
                gid: liveGid,
                nickname: String(handshake.nickname || ''),
                level: Number(handshake.level) || 0,
                platform,
                online: true,
            },
        };
    } catch (error: any) {
        const msg = String(error?.message || error || '内部错误');
        if (createdNewAccount && targetAccountId) {
            await provider.stopAccount(targetAccountId).catch(() => {});
            try { provider.deleteAccount(targetAccountId); } catch {}
        }
        console.error(`[FarmCodeSubmit] 异常 user=${record.userId} token=${maskedToken}: ${msg}`);
        return {
            ok: false,
            httpStatus: 500,
            code: 'internal_error',
            message: msg,
            error: msg,
        };
    }
}
