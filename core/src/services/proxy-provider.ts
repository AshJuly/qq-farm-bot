import crypto from 'node:crypto';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import tls from 'node:tls';

export {};

const { getProvinceCode, normalizeProvince } = require('./geo-ip');
const { maskProxyUrl } = require('../utils/mask');

export interface ProxyLease {
    leaseId: string;
    sessionId: string;
    province: string;
    proxyUrl: string;
    exitIp?: string;
    provider: string;
    acquiredAt: number;
    expiresAt: number;
}

export interface ProxyProvider {
    readonly name: string;
    acquire(province: string, sessionId: string, ttlMs?: number): Promise<ProxyLease | null>;
    release(lease: ProxyLease): Promise<void>;
}

/**
 * 零外部依赖的 HTTP/HTTPS/WSS CONNECT 隧道 Agent。
 * 既可用于微信扫码的 Node https.request，也可直接作为 `ws` 的 `{ agent }` 选项。
 */
export class HttpProxyAgent extends https.Agent {
    readonly proxyUrl: URL;
    private readonly proxyAuthHeader?: string;
    private readonly connectTimeoutMs: number;

    constructor(proxyUrl: string, options: https.AgentOptions & { connectTimeoutMs?: number } = {}) {
        super({ keepAlive: false, ...options });
        this.proxyUrl = new URL(proxyUrl);
        if (this.proxyUrl.username || this.proxyUrl.password) {
            const creds = `${decodeURIComponent(this.proxyUrl.username)}:${decodeURIComponent(this.proxyUrl.password)}`;
            this.proxyAuthHeader = `Basic ${Buffer.from(creds, 'utf8').toString('base64')}`;
        }
        this.connectTimeoutMs = Math.max(2000, Number(options.connectTimeoutMs) || 15_000);
    }

    createConnection(options: any, callback?: (err: Error | null, stream?: net.Socket) => void): any {
        const targetHost = String(options.host || options.hostname || '');
        const targetPort = Number(options.port) || (options.protocol === 'http:' || options.protocol === 'ws:' ? 80 : 443);
        const isTls = options.protocol === 'https:' || options.protocol === 'wss:' || targetPort === 443 || Boolean(options.servername);
        const proxyPort = Number(this.proxyUrl.port) || (this.proxyUrl.protocol === 'https:' ? 443 : 80);
        const proxyHost = this.proxyUrl.hostname;

        const connectHeaders: Record<string, string> = {
            Host: `${targetHost}:${targetPort}`,
            'Proxy-Connection': 'Keep-Alive',
        };
        if (this.proxyAuthHeader) {
            connectHeaders['Proxy-Authorization'] = this.proxyAuthHeader;
        }

        const req = (this.proxyUrl.protocol === 'https:' ? https : http).request({
            host: proxyHost,
            port: proxyPort,
            method: 'CONNECT',
            path: `${targetHost}:${targetPort}`,
            headers: connectHeaders,
            timeout: this.connectTimeoutMs,
        });

        let settled = false;
        const finish = (err: Error | null, stream?: net.Socket) => {
            if (settled) return;
            settled = true;
            if (callback) callback(err, stream);
        };

        req.once('timeout', () => {
            req.destroy();
            finish(new Error(`Proxy CONNECT timeout (${this.connectTimeoutMs}ms)`));
        });

        req.once('error', (err: Error) => {
            finish(err);
        });

        req.once('connect', (res: http.IncomingMessage, socket: net.Socket, head: Buffer) => {
            if (res.statusCode !== 200) {
                socket.destroy();
                finish(new Error(`Proxy CONNECT rejected with HTTP ${res.statusCode}`));
                return;
            }
            if (head && head.length > 0) {
                socket.unshift(head);
            }
            if (!isTls) {
                finish(null, socket);
                return;
            }
            const tlsSocket = tls.connect({
                socket,
                servername: options.servername || targetHost,
                rejectUnauthorized: options.rejectUnauthorized !== false,
            });
            tlsSocket.once('error', (err: Error) => finish(err));
            tlsSocket.once('secureConnect', () => finish(null, tlsSocket));
        });

        req.end();
        return undefined;
    }
}

function normalizeProxyUrlString(raw: string, defaultUser?: string, defaultPass?: string): string {
    const trimmed = String(raw || '').trim();
    if (!trimmed) return '';
    let candidate = trimmed;
    if (!/^https?:\/\//i.test(candidate)) {
        candidate = `http://${candidate}`;
    }
    const parsed = new URL(candidate);
    if (!parsed.username && defaultUser) {
        parsed.username = defaultUser;
        parsed.password = defaultPass || '';
    }
    return parsed.toString().replace(/\/+$/, '');
}

/**
 * 本地 Mock / 静态代理实现：
 * - 若配置了 RESIDENTIAL_PROXY_MOCK_URL（如测试用本地代理），则返回该代理并绑定到会话；
 * - 否则返回 null（走上海直连，保证未配置代理商 API 时主流程零报错）。
 */
export class DirectMockProxyProvider implements ProxyProvider {
    readonly name = 'mock';

    async acquire(province: string, sessionId: string, ttlMs = 180_000): Promise<ProxyLease | null> {
        const mockUrl = String(process.env.RESIDENTIAL_PROXY_MOCK_URL || '').trim();
        const normalizedProvince = normalizeProvince(province) || '上海';
        if (!mockUrl) return null;
        const proxyUrl = normalizeProxyUrlString(
            mockUrl,
            process.env.RESIDENTIAL_PROXY_USERNAME,
            process.env.RESIDENTIAL_PROXY_PASSWORD,
        );
        const now = Date.now();
        let exitIp = '';
        try { exitIp = new URL(proxyUrl).hostname; } catch {}
        return {
            leaseId: `mock_${crypto.randomBytes(8).toString('hex')}`,
            sessionId,
            province: normalizedProvince,
            proxyUrl,
            exitIp,
            provider: this.name,
            acquiredAt: now,
            expiresAt: now + Math.max(30_000, ttlMs),
        };
    }

    async release(_lease: ProxyLease): Promise<void> {}
}

/**
 * 通用 HTTP API 短效住宅/ISP 代理商适配器。
 */
export class GenericHttpApiProxyProvider implements ProxyProvider {
    readonly name = 'http-api';

    async acquire(province: string, sessionId: string, ttlMs = 180_000): Promise<ProxyLease | null> {
        const template = String(process.env.RESIDENTIAL_PROXY_API_URL || '').trim();
        if (!template) return null;

        const normalizedProvince = normalizeProvince(province) || '上海';
        const provinceCode = getProvinceCode(normalizedProvince);
        const apiKey = String(process.env.RESIDENTIAL_PROXY_API_KEY || '').trim();
        const ttlSec = Math.max(60, Math.ceil(ttlMs / 1000));

        const requestUrl = template
            .replace(/\{province\}/g, encodeURIComponent(normalizedProvince))
            .replace(/\{province_code\}/g, encodeURIComponent(provinceCode))
            .replace(/\{session_id\}/g, encodeURIComponent(sessionId))
            .replace(/\{ttl_sec\}/g, String(ttlSec))
            .replace(/\{api_key\}/g, encodeURIComponent(apiKey));

        const headers: Record<string, string> = {
            'User-Agent': 'qq-farm-bot/proxy-provider',
        };
        if (apiKey && !template.includes('{api_key}')) {
            const authHeader = String(process.env.RESIDENTIAL_PROXY_API_AUTH_HEADER || 'Authorization').trim();
            headers[authHeader] = authHeader.toLowerCase() === 'authorization' && !/^bearer\s+/i.test(apiKey)
                ? `Bearer ${apiKey}`
                : apiKey;
        }

        const timeoutMs = Math.max(2000, Math.min(15_000, Number.parseInt(String(process.env.RESIDENTIAL_PROXY_API_TIMEOUT_MS || '6000'), 10) || 6000));
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), timeoutMs);
        try {
            const response = await fetch(requestUrl, { method: 'GET', headers, signal: controller.signal });
            if (!response.ok) {
                throw new Error(`Proxy API returned HTTP ${response.status}`);
            }
            const rawText = (await response.text()).trim();
            const extracted = parseProxyFromApiResponse(rawText);
            if (!extracted) {
                throw new Error('Proxy API response did not contain a valid host:port or proxy URL');
            }
            const proxyUrl = normalizeProxyUrlString(
                extracted,
                process.env.RESIDENTIAL_PROXY_USERNAME,
                process.env.RESIDENTIAL_PROXY_PASSWORD,
            );
            const now = Date.now();
            let exitIp = '';
            try { exitIp = new URL(proxyUrl).hostname; } catch {}
            return {
                leaseId: `lease_${crypto.randomBytes(8).toString('hex')}`,
                sessionId,
                province: normalizedProvince,
                proxyUrl,
                exitIp,
                provider: this.name,
                acquiredAt: now,
                expiresAt: now + Math.max(60_000, ttlMs),
            };
        } finally {
            clearTimeout(timer);
        }
    }

    async release(_lease: ProxyLease): Promise<void> {}
}

function parseProxyFromApiResponse(rawText: string): string {
    if (!rawText) return '';
    if (rawText.startsWith('{') || rawText.startsWith('[')) {
        try {
            const json = JSON.parse(rawText);
            const pick = (obj: any): string => {
                if (!obj) return '';
                if (typeof obj === 'string') return obj.trim();
                if (Array.isArray(obj)) return obj.length ? pick(obj[0]) : '';
                if (typeof obj.proxy === 'string' && obj.proxy.trim()) return obj.proxy.trim();
                if (typeof obj.proxyUrl === 'string' && obj.proxyUrl.trim()) return obj.proxyUrl.trim();
                if (typeof obj.url === 'string' && obj.url.trim()) return obj.url.trim();
                if (obj.ip && obj.port) {
                    const scheme = obj.protocol || obj.scheme || 'http';
                    const auth = obj.username ? `${encodeURIComponent(obj.username)}:${encodeURIComponent(obj.password || '')}@` : '';
                    return `${scheme}://${auth}${obj.ip}:${obj.port}`;
                }
                if (obj.host && obj.port) {
                    return `http://${obj.host}:${obj.port}`;
                }
                if (obj.data) return pick(obj.data);
                if (obj.list) return pick(obj.list);
                return '';
            };
            const picked = pick(json);
            if (picked) return picked;
        } catch {}
    }
    const firstLine = rawText.split(/\r?\n/).map(line => line.trim()).find(Boolean) || '';
    if (/^(https?:\/\/)?([^\s:@]+:[^\s@]+@)?[\w.-]+:\d+$/i.test(firstLine)) {
        return firstLine;
    }
    return '';
}

function createConfiguredProvider(): ProxyProvider {
    const mode = String(process.env.RESIDENTIAL_PROXY_MODE || '').trim().toLowerCase();
    if (mode === 'http-api' || (!mode && String(process.env.RESIDENTIAL_PROXY_API_URL || '').trim())) {
        return new GenericHttpApiProxyProvider();
    }
    return new DirectMockProxyProvider();
}

export interface SessionProxyEntry {
    lease: ProxyLease;
    agent: HttpProxyAgent;
}

class SessionProxyManager {
    private readonly sessions = new Map<string, SessionProxyEntry>();

    async acquireForSession(sessionId: string, province: string, ttlMs = 180_000): Promise<SessionProxyEntry | null> {
        const key = String(sessionId || '').trim();
        if (!key) return null;
        const existing = this.sessions.get(key);
        if (existing && existing.lease.expiresAt > Date.now()) {
            return existing;
        }
        const provider = createConfiguredProvider();
        try {
            const lease = await provider.acquire(province, key, ttlMs);
            if (!lease) return null;
            const agent = new HttpProxyAgent(lease.proxyUrl);
            const entry: SessionProxyEntry = { lease, agent };
            this.sessions.set(key, entry);
            console.log(`[ProxyProvider] 会话 ${key.slice(0, 8)} 绑定同省代理 (${lease.province}): ${maskProxyUrl(lease.proxyUrl)}`);
            return entry;
        } catch (error: any) {
            console.warn(`[ProxyProvider] 获取同省代理失败 (province=${province}, provider=${provider.name}): ${error?.message || error}，降级直连`);
            return null;
        }
    }

    getForSession(sessionId: string): SessionProxyEntry | null {
        const key = String(sessionId || '').trim();
        if (!key) return null;
        const entry = this.sessions.get(key);
        if (!entry) return null;
        if (entry.lease.expiresAt <= Date.now()) {
            void this.releaseSession(key);
            return null;
        }
        return entry;
    }

    async releaseSession(sessionId: string): Promise<void> {
        const key = String(sessionId || '').trim();
        if (!key) return;
        const entry = this.sessions.get(key);
        if (!entry) return;
        this.sessions.delete(key);
        try { entry.agent.destroy(); } catch {}
        const provider = createConfiguredProvider();
        await provider.release(entry.lease).catch(() => {});
    }
}

export const sessionProxyManager = new SessionProxyManager();

/**
 * 流量隔离：WebSocket 长连接默认直连上海本地网络；
 * 仅当显式传入单账号 wsProxyUrl 或环境变量 FARM_WS_PROXY_URL 时才创建代理 Agent。
 */
export function createOptionalWsProxyAgent(accountWsProxyUrl?: string): HttpProxyAgent | undefined {
    const raw = String(accountWsProxyUrl || process.env.FARM_WS_PROXY_URL || '').trim();
    if (!raw) return undefined;
    try {
        const normalized = normalizeProxyUrlString(raw);
        return new HttpProxyAgent(normalized);
    } catch (error: any) {
        console.warn(`[ProxyProvider] 无效的挂机代理地址 (${maskProxyUrl(raw)}): ${error?.message || error}，回退直连`);
        return undefined;
    }
}

/**
 * 可选：按省份映射独立 NapCat 扫码节点（NAPCAT_PROVINCE_ENDPOINTS='{"广东":"http://..."}'）。
 */
export function resolveProvinceNapcatEndpoint(province: string): string {
    const raw = String(process.env.NAPCAT_PROVINCE_ENDPOINTS || '').trim();
    if (!raw) return '';
    try {
        const map = JSON.parse(raw);
        const key = normalizeProvince(province);
        if (key && typeof map[key] === 'string' && map[key].trim()) {
            return map[key].trim();
        }
    } catch {}
    return '';
}
