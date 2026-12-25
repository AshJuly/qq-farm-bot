import type { Request } from 'express';
import net from 'node:net';

export {};

export interface GeoIpResult {
    ip: string;
    province: string;
    city: string;
    source: 'override' | 'ip2region' | 'external' | 'cache' | 'fallback';
    isPrivate: boolean;
}

const CACHE_TTL_MS = 6 * 3600 * 1000;
const CACHE_MAX_ENTRIES = 4096;
const geoCache = new Map<string, { value: GeoIpResult; expiresAt: number }>();

const PROVINCE_ALIASES: Array<[RegExp, string]> = [
    [/北京|beijing/i, '北京'],
    [/上海|shanghai/i, '上海'],
    [/天津|tianjin/i, '天津'],
    [/重庆|chongqing/i, '重庆'],
    [/河北|hebei/i, '河北'],
    [/陕西|shaanxi/i, '陕西'],
    [/山西|shanxi/i, '山西'],
    [/内蒙古|inner\s*mongolia|neimenggu/i, '内蒙古'],
    [/辽宁|liaoning/i, '辽宁'],
    [/吉林|jilin/i, '吉林'],
    [/黑龙江|heilongjiang/i, '黑龙江'],
    [/江苏|jiangsu/i, '江苏'],
    [/浙江|zhejiang/i, '浙江'],
    [/安徽|anhui/i, '安徽'],
    [/福建|fujian/i, '福建'],
    [/江西|jiangxi/i, '江西'],
    [/山东|shandong/i, '山东'],
    [/河南|henan/i, '河南'],
    [/湖北|hubei/i, '湖北'],
    [/湖南|hunan/i, '湖南'],
    [/广东|guangdong/i, '广东'],
    [/广西|guangxi/i, '广西'],
    [/海南|hainan/i, '海南'],
    [/四川|sichuan/i, '四川'],
    [/贵州|guizhou/i, '贵州'],
    [/云南|yunnan/i, '云南'],
    [/西藏|tibet|xizang/i, '西藏'],
    [/甘肃|gansu/i, '甘肃'],
    [/青海|qinghai/i, '青海'],
    [/宁夏|ningxia/i, '宁夏'],
    [/新疆|xinjiang/i, '新疆'],
    [/香港|hong\s*kong/i, '香港'],
    [/澳门|macau|macao/i, '澳门'],
    [/台湾|taiwan/i, '台湾'],
];

const PROVINCE_CODES: Record<string, string> = {
    北京: '110000', 天津: '120000', 河北: '130000', 山西: '140000', 内蒙古: '150000',
    辽宁: '210000', 吉林: '220000', 黑龙江: '230000', 上海: '310000', 江苏: '320000',
    浙江: '330000', 安徽: '340000', 福建: '350000', 江西: '360000', 山东: '370000',
    河南: '410000', 湖北: '420000', 湖南: '430000', 广东: '440000', 广西: '450000',
    海南: '460000', 重庆: '500000', 四川: '510000', 贵州: '520000', 云南: '530000',
    西藏: '540000', 陕西: '610000', 甘肃: '620000', 青海: '630000', 宁夏: '640000',
    新疆: '650000', 台湾: '710000', 香港: '810000', 澳门: '820000',
};

let ip2regionSearcher: any | null | undefined;

function getIp2RegionSearcher(): any | null {
    if (ip2regionSearcher !== undefined) return ip2regionSearcher;
    try {
        const IP2Region = require('ip2region');
        const Ctor = IP2Region?.default || IP2Region;
        ip2regionSearcher = typeof Ctor === 'function' ? new Ctor() : null;
    } catch {
        ip2regionSearcher = null;
    }
    return ip2regionSearcher;
}

export function normalizeProvince(raw: unknown): string {
    const text = String(raw ?? '').trim();
    if (!text || text === '0' || /^unknown$/i.test(text)) return '';
    for (const [pattern, canonical] of PROVINCE_ALIASES) {
        if (pattern.test(text)) return canonical;
    }
    return text.replace(/(省|市|壮族自治区|回族自治区|维吾尔自治区|自治区|特别行政区)$/, '').trim();
}

export function getProvinceCode(province: string): string {
    return PROVINCE_CODES[normalizeProvince(province)] || '';
}

export function cleanIp(raw: unknown): string {
    let text = String(raw ?? '').trim();
    if (!text) return '';
    if (text.startsWith('[') && text.includes(']')) {
        text = text.slice(1, text.indexOf(']'));
    } else if (text.includes('.') && text.includes(':') && !text.startsWith('::ffff:')) {
        text = text.split(':')[0];
    }
    if (text.toLowerCase().startsWith('::ffff:')) {
        text = text.slice(7);
    }
    return net.isIP(text) ? text : '';
}

export function isPrivateOrReservedIp(ip: string): boolean {
    const cleaned = cleanIp(ip);
    if (!cleaned) return true;
    if (cleaned === '::1' || cleaned.toLowerCase().startsWith('fc') || cleaned.toLowerCase().startsWith('fd') || cleaned.toLowerCase().startsWith('fe80:')) {
        return true;
    }
    if (net.isIPv4(cleaned)) {
        const parts = cleaned.split('.').map(n => Number.parseInt(n, 10));
        const [a, b] = parts;
        if (a === 10 || a === 127 || a === 0) return true;
        if (a === 169 && b === 254) return true;
        if (a === 172 && b >= 16 && b <= 31) return true;
        if (a === 192 && b === 168) return true;
        if (a === 100 && b >= 64 && b <= 127) return true;
    }
    return false;
}

/**
 * 优先从 X-Forwarded-For / X-Real-IP 提取最左侧公网 IP，回退到 req.ip / socket.remoteAddress。
 */
export function extractClientPublicIp(req: Request): string {
    const candidates: string[] = [];
    const xff = req.headers['x-forwarded-for'];
    if (typeof xff === 'string' && xff.trim()) {
        for (const piece of xff.split(',')) {
            const ip = cleanIp(piece);
            if (ip) candidates.push(ip);
        }
    } else if (Array.isArray(xff)) {
        for (const item of xff) {
            for (const piece of String(item).split(',')) {
                const ip = cleanIp(piece);
                if (ip) candidates.push(ip);
            }
        }
    }
    const xRealIp = cleanIp(req.headers['x-real-ip']);
    if (xRealIp) candidates.push(xRealIp);
    const reqIp = cleanIp((req as any).ip);
    if (reqIp) candidates.push(reqIp);
    const sockIp = cleanIp(req.socket?.remoteAddress);
    if (sockIp) candidates.push(sockIp);

    const firstPublic = candidates.find(ip => !isPrivateOrReservedIp(ip));
    return firstPublic || candidates[0] || '';
}

function writeCache(ip: string, value: GeoIpResult): void {
    if (geoCache.size >= CACHE_MAX_ENTRIES) {
        const oldest = geoCache.keys().next().value;
        if (oldest) geoCache.delete(oldest);
    }
    geoCache.set(ip, { value, expiresAt: Date.now() + CACHE_TTL_MS });
}

async function queryExternalGeoIp(ip: string): Promise<{ province: string; city: string } | null> {
    if (String(process.env.GEOIP_EXTERNAL_ENABLED ?? 'true').trim().toLowerCase() === 'false') {
        return null;
    }
    const template = String(
        process.env.GEOIP_API_URL
        || 'http://ip-api.com/json/{ip}?lang=zh-CN&fields=status,country,regionName,city',
    ).trim();
    if (!template) return null;
    const url = template.replace(/\{ip\}/g, encodeURIComponent(ip));
    const timeoutMs = Math.max(1000, Math.min(8000, Number.parseInt(String(process.env.GEOIP_TIMEOUT_MS || '3000'), 10) || 3000));
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
        const response = await fetch(url, {
            method: 'GET',
            headers: { 'User-Agent': 'qq-farm-bot/geo-ip' },
            signal: controller.signal,
        });
        if (!response.ok) return null;
        const json: any = await response.json();
        if (json?.status && json.status !== 'success' && json.status !== 0 && json.code !== 0) {
            return null;
        }
        const rawProvince = json?.regionName || json?.province || json?.region || json?.data?.province || json?.data?.region || '';
        const rawCity = json?.city || json?.data?.city || '';
        const province = normalizeProvince(rawProvince);
        if (!province) return null;
        return { province, city: String(rawCity || '').trim() };
    } catch {
        return null;
    } finally {
        clearTimeout(timer);
    }
}

export async function resolveIpProvince(ip: string, overrideProvince?: string): Promise<GeoIpResult> {
    const manualProvince = normalizeProvince(overrideProvince);
    const cleaned = cleanIp(ip);
    const isPrivate = isPrivateOrReservedIp(cleaned);
    if (manualProvince) {
        return { ip: cleaned, province: manualProvince, city: '', source: 'override', isPrivate };
    }
    if (!cleaned || isPrivate) {
        const fallbackProvince = normalizeProvince(process.env.GEOIP_DEFAULT_PROVINCE || '上海') || '上海';
        return { ip: cleaned, province: fallbackProvince, city: '', source: 'fallback', isPrivate: true };
    }

    const cached = geoCache.get(cleaned);
    if (cached && cached.expiresAt > Date.now()) {
        return { ...cached.value, source: 'cache' };
    }

    // 1. 优先本地 ip2region 库（零网络耗时）
    const searcher = getIp2RegionSearcher();
    if (searcher && typeof searcher.search === 'function') {
        try {
            const hit = searcher.search(cleaned);
            const province = normalizeProvince(hit?.province || hit?.region);
            if (province) {
                const res: GeoIpResult = {
                    ip: cleaned,
                    province,
                    city: String(hit?.city || '').trim(),
                    source: 'ip2region',
                    isPrivate: false,
                };
                writeCache(cleaned, res);
                return res;
            }
        } catch {}
    }

    // 2. 外部轻量 GeoIP 查询
    const ext = await queryExternalGeoIp(cleaned);
    if (ext && ext.province) {
        const res: GeoIpResult = {
            ip: cleaned,
            province: ext.province,
            city: ext.city,
            source: 'external',
            isPrivate: false,
        };
        writeCache(cleaned, res);
        return res;
    }

    const fallbackProvince = normalizeProvince(process.env.GEOIP_DEFAULT_PROVINCE || '上海') || '上海';
    return { ip: cleaned, province: fallbackProvince, city: '', source: 'fallback', isPrivate: false };
}

export async function resolveRequestGeo(req: Request, bodyProvince?: string): Promise<GeoIpResult> {
    const ip = extractClientPublicIp(req);
    const headerProvince = typeof req.headers['x-user-province'] === 'string' ? req.headers['x-user-province'] : '';
    return resolveIpProvince(ip, bodyProvince || headerProvince);
}
