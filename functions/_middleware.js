// 全局安全响应头 + 前端 CSP
// 注意：/dav 和 /file 自己会设置更严格的 CSP（sandbox），这里不覆盖已有值。

import { getFaviconRedirectLocation } from './utils/siteIcon.js';

const APP_CSP = [
    "default-src 'self' https: data: blob:",
    // Vue 2 / vue-i18n 在运行时会用到 new Function，保留 unsafe-eval；仍然禁止内联脚本
    "script-src 'self' 'unsafe-eval' https://cdn.plyr.io",
    "style-src 'self' 'unsafe-inline' https:",
    "img-src 'self' data: blob: https:",
    "media-src 'self' blob: https:",
    "font-src 'self' data: https:",
    "connect-src 'self' https:",
    "frame-src 'self' https:",
    "worker-src 'self' blob:",
    "object-src 'none'",
    "base-uri 'none'",
    "form-action 'self'",
    "frame-ancestors 'self'",
].join('; ');

function cloneHeaders(response) {
    const headers = new Headers(response.headers);

    // Set-Cookie 可能有多条，不能简单合并；运行时不支持 getSetCookie 时不要重建响应
    const getSetCookie = response.headers.getSetCookie;
    if (typeof getSetCookie === 'function') {
        const cookies = getSetCookie.call(response.headers);
        if (cookies && cookies.length > 0) {
            headers.delete('Set-Cookie');
            for (const cookie of cookies) headers.append('Set-Cookie', cookie);
        }
    }

    return headers;
}

function withSecurityHeaders(response, url) {
    const headers = cloneHeaders(response);

    headers.set('X-Content-Type-Options', 'nosniff');
    headers.set('X-Frame-Options', 'SAMEORIGIN');
    headers.set('Referrer-Policy', 'no-referrer');
    headers.set('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');

    if (url.protocol === 'https:') {
        headers.set('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
    }

    const contentType = (headers.get('Content-Type') || '').toLowerCase();
    if (contentType.includes('text/html') && !headers.has('Content-Security-Policy')) {
        headers.set('Content-Security-Policy', APP_CSP);
    }

    return new Response(response.body, {
        status: response.status,
        statusText: response.statusText,
        headers,
    });
}

export async function onRequest(context) {
    const url = new URL(context.request.url);

    // /favicon.ico 是脚本抓取图标时的稳定入口：后台配置了 siteIcon 就 302 到它，不在这里代理图片。
    if (url.pathname === '/favicon.ico') {
        try {
            // 仅 favicon 请求加载配置模块，其他静态资源不增加这份冷启动开销。
            const { fetchPageConfig } = await import('./utils/sysConfig.js');
            const location = getFaviconRedirectLocation(context.request, await fetchPageConfig(context.env));
            if (location) {
                const redirect = new Response(null, {
                    status: 302,
                    headers: {
                        Location: location,
                        'Cache-Control': 'public, max-age=300',
                        // 原来的静态 /favicon.ico 可跨域读取，动态跳转保持同一个头。
                        'Access-Control-Allow-Origin': '*',
                    },
                });
                return withSecurityHeaders(redirect, url);
            }
        } catch (error) {
            console.error('Failed to resolve configured favicon:', error);
        }
    }

    const response = await context.next();

    // 旧运行时没有 getSetCookie，重建响应会把多条 Set-Cookie 合并坏；这类响应直接放过
    if (response.headers.has('Set-Cookie') && typeof response.headers.getSetCookie !== 'function') {
        return response;
    }

    return withSecurityHeaders(response, url);
}
