import crypto from 'node:crypto';

export {};

function readEnvInt(name: string, fallback: number, min: number, max: number): number {
    const raw = Number.parseInt(String(process.env[name] ?? ''), 10);
    if (!Number.isFinite(raw)) return fallback;
    return Math.min(max, Math.max(min, raw));
}

export function getTaskJitterBoundsMs(): { minMs: number; maxMs: number } {
    const minMs = readEnvInt('FARM_JITTER_MIN_MS', 3000, 0, 60000);
    const maxMs = readEnvInt('FARM_JITTER_MAX_MS', 30000, minMs, 120000);
    return { minMs, maxMs };
}

export function getHeartbeatJitterBoundsMs(): { minMs: number; maxMs: number } {
    const minMs = readEnvInt('FARM_HEARTBEAT_JITTER_MIN_MS', 1000, 0, 15000);
    const maxMs = readEnvInt('FARM_HEARTBEAT_JITTER_MAX_MS', 6000, minMs, 20000);
    return { minMs, maxMs };
}

/**
 * 返回 [minMs, maxMs] 内的随机毫秒抖动。
 */
export function randomJitterMs(minMs?: number, maxMs?: number): number {
    const defaults = getTaskJitterBoundsMs();
    const lo = Math.max(0, Math.floor(minMs ?? defaults.minMs));
    const hi = Math.max(lo, Math.floor(maxMs ?? defaults.maxMs));
    if (hi <= lo) return lo;
    return lo + crypto.randomInt(0, hi - lo + 1);
}

/**
 * 基于账号 ID 生成确定性启动相位偏移（0..maxOffsetMs），避免多账号同时重启在同一秒并发打网关。
 */
export function computeAccountPhaseOffsetMs(accountKey: string, maxOffsetMs?: number): number {
    const cap = Math.max(0, Math.floor(maxOffsetMs ?? getTaskJitterBoundsMs().maxMs));
    if (cap <= 0) return 0;
    const key = String(accountKey || '').trim() || 'default';
    const digest = crypto.createHash('sha256').update(key, 'utf8').digest();
    const num = digest.readUInt32BE(0);
    return num % (cap + 1);
}

/**
 * 为周期基准间隔叠加随机抖动，避免单机多账号同秒同质并发。
 */
export function applyJitterMs(
    baseMs: number,
    options: { minJitterMs?: number; maxJitterMs?: number; floorMs?: number } = {},
): number {
    const safeBase = Math.max(0, Math.floor(Number(baseMs) || 0));
    const floorMs = Math.max(0, Math.floor(options.floorMs ?? 1000));
    const jitter = randomJitterMs(options.minJitterMs, options.maxJitterMs);
    return Math.max(floorMs, safeBase + jitter);
}
