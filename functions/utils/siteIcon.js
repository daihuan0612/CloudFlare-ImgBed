// 把后台配置的站点图标反映到稳定的 /favicon.ico 入口。
// 页面脚本会在运行时替换 <link rel="icon">；但导航站的图标代理、第三方收藏夹不执行脚本，
// 它们只请求 /favicon.ico。这里让该入口 302 到同一个 siteIcon，避免两处各显示一张图。

const FAVICON_PATH = '/favicon.ico';

/** 从 page 配置里取出 siteIcon；兼容后台原样数组、JSON 字符串和单个 URL 字符串。 */
export function readSiteIcon(pageConfig) {
    const entries = Array.isArray(pageConfig?.config) ? pageConfig.config : [];
    const entry = entries.find((item) => item?.id === 'siteIcon');
    if (!entry) return '';

    let value = entry.value;
    if (typeof value === 'string') {
        const trimmed = value.trim();
        if (!trimmed) return '';
        if (trimmed.startsWith('[') || trimmed.startsWith('"')) {
            try {
                value = JSON.parse(trimmed);
            } catch (error) {
                return '';
            }
        } else {
            value = trimmed;
        }
    }
    if (Array.isArray(value)) {
        for (const item of value) {
            if (typeof item === 'string' && item.trim()) return item.trim();
        }
        return '';
    }
    return typeof value === 'string' ? value.trim() : '';
}

/**
 * 仅对 GET/HEAD 的 /favicon.ico 返回重定向目标；没有配置或目标不安全时返回空串，
 * 让请求继续落到原来的静态 favicon（默认图）。返回绝对地址，支持同源相对路径。
 */
export function getFaviconRedirectLocation(request, pageConfig) {
    const method = String(request?.method || 'GET').toUpperCase();
    if (method !== 'GET' && method !== 'HEAD') return '';

    let requestUrl;
    try {
        requestUrl = new URL(request.url);
    } catch (error) {
        return '';
    }
    if (requestUrl.pathname !== FAVICON_PATH) return '';

    const icon = readSiteIcon(pageConfig);
    if (!icon) return '';

    // 只接受绝对 http(s) 地址或本站根相对路径。不能把任意文字交给 URL 解析器当相对路径，
    // 反斜杠开头的路径按 WHATWG 规则也可能被当成外站地址。
    const isAbsolute = /^https?:\/\//i.test(icon);
    const isRootRelative = icon.startsWith('/') && !icon.startsWith('//') && !icon.startsWith('/\\');
    if (!isAbsolute && !isRootRelative) return '';

    let target;
    try {
        target = new URL(icon, requestUrl.origin);
    } catch (error) {
        return '';
    }
    if (target.protocol !== 'http:' && target.protocol !== 'https:') return '';
    if (target.username || target.password) return '';

    // 防止后台把 siteIcon 填成 /favicon.ico 后自己重定向自己。
    if (target.origin === requestUrl.origin && target.pathname === FAVICON_PATH) return '';

    return target.toString();
}
