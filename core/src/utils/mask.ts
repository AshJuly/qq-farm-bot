export {};

/**
 * 敏感信息脱敏：默认仅保留前 4 位与后 4 位，杜绝日志明文泄露 token/code/凭据。
 */
export function maskSecret(value: unknown, head = 4, tail = 4): string {
    const raw = String(value ?? '').trim();
    if (!raw) return '';
    if (raw.length <= head + tail) {
        if (raw.length <= 2) return '***';
        return `${raw.slice(0, Math.min(2, raw.length))}***`;
    }
    return `${raw.slice(0, head)}***${raw.slice(-tail)}`;
}

/**
 * 脱敏代理 URL 中的账号密码（保留协议、主机和端口用于排查）。
 */
export function maskProxyUrl(rawUrl: unknown): string {
    const text = String(rawUrl ?? '').trim();
    if (!text) return '';
    try {
        const parsed = new URL(text);
        if (parsed.username || parsed.password) {
            const user = parsed.username ? maskSecret(parsed.username, 2, 2) : '';
            parsed.username = user;
            parsed.password = '***';
        }
        return parsed.toString();
    } catch {
        return maskSecret(text, 6, 4);
    }
}
