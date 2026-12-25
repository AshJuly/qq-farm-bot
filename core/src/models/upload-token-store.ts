import crypto from 'node:crypto';

export {};

const { ensureDataDir, getDataFile } = require('../config/runtime-paths');
const { readJsonFileStrict, writeJsonFileAtomic, storageError } = require('../services/json-db');
const { maskSecret } = require('../utils/mask');

const TOKENS_FILE: string = getDataFile('upload-tokens.json');
const MIN_TTL_SEC = 60;
const MAX_TTL_SEC = 30 * 86400;
const DEFAULT_TTL_SEC = 86400;

export interface UploadTokenRecord {
    userId: string;
    token: string;
    accountId?: string;
    platform: 'qq' | 'wx';
    remark?: string;
    createdAt: number;
    updatedAt: number;
    expiresAt: number;
    lastUsedAt?: number;
    revoked?: boolean;
}

interface UploadTokenStoreData {
    tokens: UploadTokenRecord[];
}

export type VerifyUploadTokenResult =
    | { ok: true; record: UploadTokenRecord }
    | { ok: false; code: 'token_missing' | 'token_invalid' | 'token_revoked' | 'token_expired'; error: string };

let cache: UploadTokenStoreData | null = null;

export function getDefaultTokenTtlSec(): number {
    const raw = Number.parseInt(String(process.env.UPLOAD_TOKEN_TTL_SEC ?? ''), 10);
    if (!Number.isFinite(raw)) return DEFAULT_TTL_SEC;
    return Math.min(MAX_TTL_SEC, Math.max(MIN_TTL_SEC, raw));
}

function clampTtlSec(ttlSec?: number): number {
    const raw = Number.parseInt(String(ttlSec ?? ''), 10);
    if (!Number.isFinite(raw) || raw <= 0) return getDefaultTokenTtlSec();
    return Math.min(MAX_TTL_SEC, Math.max(MIN_TTL_SEC, raw));
}

function normalizePlatform(input?: string): 'qq' | 'wx' {
    return String(input || '').trim().toLowerCase() === 'wx' ? 'wx' : 'qq';
}

function normalizeRecord(raw: any): UploadTokenRecord | null {
    if (!raw || typeof raw !== 'object') return null;
    const userId = String(raw.userId || '').trim();
    const token = String(raw.token || '').trim();
    if (!userId || !token) return null;
    const now = Date.now();
    const record: UploadTokenRecord = {
        userId,
        token,
        platform: normalizePlatform(raw.platform),
        createdAt: Number(raw.createdAt) || now,
        updatedAt: Number(raw.updatedAt) || now,
        expiresAt: Number(raw.expiresAt) || (now + DEFAULT_TTL_SEC * 1000),
    };
    const accountId = String(raw.accountId || '').trim();
    if (accountId) record.accountId = accountId;
    const remark = String(raw.remark || '').trim();
    if (remark) record.remark = remark;
    const lastUsedAt = Number(raw.lastUsedAt);
    if (Number.isFinite(lastUsedAt) && lastUsedAt > 0) record.lastUsedAt = lastUsedAt;
    if (raw.revoked === true) record.revoked = true;
    return record;
}

function loadStore(): UploadTokenStoreData {
    if (cache) return { tokens: cache.tokens.map(item => ({ ...item })) };
    try {
        ensureDataDir();
        const raw = readJsonFileStrict(TOKENS_FILE, () => ({ tokens: [] }));
        const tokens = (Array.isArray(raw?.tokens) ? raw.tokens : [])
            .map(normalizeRecord)
            .filter((item: UploadTokenRecord | null): item is UploadTokenRecord => Boolean(item));
        cache = { tokens };
        return { tokens: tokens.map(item => ({ ...item })) };
    } catch (error: any) {
        throw storageError('读取', TOKENS_FILE, error);
    }
}

function saveStore(data: UploadTokenStoreData): void {
    try {
        ensureDataDir();
        const normalized: UploadTokenStoreData = {
            tokens: (Array.isArray(data.tokens) ? data.tokens : [])
                .map(normalizeRecord)
                .filter((item: UploadTokenRecord | null): item is UploadTokenRecord => Boolean(item)),
        };
        writeJsonFileAtomic(TOKENS_FILE, normalized);
        cache = normalized;
    } catch (error: any) {
        throw storageError('保存', TOKENS_FILE, error);
    }
}

function generateRawToken(): string {
    return `agy_${crypto.randomBytes(24).toString('hex')}`;
}

export function issueUploadToken(params: {
    userId: string;
    accountId?: string;
    platform?: 'qq' | 'wx' | string;
    remark?: string;
    ttlSec?: number;
}): UploadTokenRecord {
    const userId = String(params.userId || '').trim();
    if (!userId) throw new Error('userId 不能为空');
    const now = Date.now();
    const ttlSec = clampTtlSec(params.ttlSec);
    const data = loadStore();

    // 同一用户签发/重置新令牌时，立刻替换旧令牌（保留单一有效令牌，防越权与旧链接复用）。
    const existing = data.tokens.find(item => item.userId === userId && !item.revoked);
    const remaining = data.tokens.filter(item => item.userId !== userId);

    const record: UploadTokenRecord = {
        userId,
        token: generateRawToken(),
        platform: normalizePlatform(params.platform || existing?.platform || 'qq'),
        createdAt: now,
        updatedAt: now,
        expiresAt: now + ttlSec * 1000,
    };
    const accountId = String(params.accountId ?? existing?.accountId ?? '').trim();
    if (accountId) record.accountId = accountId;
    const remark = String(params.remark ?? existing?.remark ?? '').trim();
    if (remark) record.remark = remark;

    remaining.push(record);
    saveStore({ tokens: remaining });
    return { ...record };
}

export function resetUploadToken(
    userId: string,
    opts: { accountId?: string; platform?: 'qq' | 'wx' | string; remark?: string; ttlSec?: number } = {},
): UploadTokenRecord {
    return issueUploadToken({ userId, ...opts });
}

export function revokeUploadToken(userIdOrToken: string): boolean {
    const target = String(userIdOrToken || '').trim();
    if (!target) return false;
    const data = loadStore();
    let changed = false;
    const now = Date.now();
    for (const item of data.tokens) {
        if (item.userId === target || item.token === target) {
            if (!item.revoked) {
                item.revoked = true;
                item.updatedAt = now;
                changed = true;
            }
        }
    }
    if (changed) saveStore(data);
    return changed;
}

export function verifyUploadToken(rawToken: unknown): VerifyUploadTokenResult {
    const token = String(rawToken ?? '').trim();
    if (!token) {
        return { ok: false, code: 'token_missing', error: '缺少 upload_token' };
    }
    const data = loadStore();
    const record = data.tokens.find(item => item.token === token);
    if (!record) {
        return { ok: false, code: 'token_invalid', error: 'upload_token 无效' };
    }
    if (record.revoked) {
        return { ok: false, code: 'token_revoked', error: 'upload_token 已被重置或吊销' };
    }
    if (record.expiresAt <= Date.now()) {
        return { ok: false, code: 'token_expired', error: 'upload_token 已过期，请重新获取专属链接' };
    }
    return { ok: true, record: { ...record } };
}

export function touchUploadTokenUsage(token: string, updates: { accountId?: string } = {}): void {
    const target = String(token || '').trim();
    if (!target) return;
    const data = loadStore();
    const record = data.tokens.find(item => item.token === target);
    if (!record) return;
    const now = Date.now();
    record.lastUsedAt = now;
    record.updatedAt = now;
    if (updates.accountId) record.accountId = String(updates.accountId).trim();
    saveStore(data);
}

export function getUploadTokenByUser(userId: string): UploadTokenRecord | null {
    const target = String(userId || '').trim();
    if (!target) return null;
    const data = loadStore();
    const record = data.tokens.find(item => item.userId === target && !item.revoked);
    return record ? { ...record } : null;
}

export function listUploadTokens(): Array<Omit<UploadTokenRecord, 'token'> & { tokenMasked: string; expired: boolean }> {
    const data = loadStore();
    const now = Date.now();
    return data.tokens.map(({ token, ...rest }) => ({
        ...rest,
        tokenMasked: maskSecret(token),
        expired: rest.expiresAt <= now,
    }));
}
