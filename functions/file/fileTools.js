/* ======== 文件读取工具函数 ======== */

// 判断请求域名是否在允许的域名列表中
export function isDomainAllowed(context) {
    const { Referer, securityConfig, url } = context;

    const allowedDomains = securityConfig.access.allowedDomains;

    if (Referer) {
        try {
            const refererUrl = new URL(Referer);
            if (allowedDomains && allowedDomains.trim() !== '') {
                const domains = allowedDomains.split(',');
                domains.push(url.hostname);// 把自身域名加入白名单

                let isAllowed = domains.some(domain => {
                    const target = String(domain).trim();
                    if (!target) return false;
                    // 全量转义正则元字符：原实现只 replace('.', '\\.')，只换掉第一个点，
                    // 其余的点仍是“任意字符”，配置里的 * + ? ( ) [ ] 也会被当正则。
                    const escaped = target.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
                    const domainPattern = new RegExp(`(^|\\.)${escaped}$`);
                    return domainPattern.test(refererUrl.hostname);
                });

                if (!isAllowed) {
                    return false;
                }
            }
        } catch (e) {
            return false;
        }
    }

    return true;
}

// 判断请求是否来自公开图库页面 (/browse 或 /browse/*)
export function isFromPublicBrowse(Referer, origin) {
    if (!Referer) return false;
    try {
        const refererUrl = new URL(Referer);
        // 检查是否来自同源的 /browse 或 /browse/* 路径
        if (refererUrl.origin === origin) {
            const pathname = refererUrl.pathname;
            if (pathname === '/kf' || pathname.startsWith('/kf/')) {
                return true;
            }
        }
    } catch (e) {
        return false;
    }
    return false;
}

export const FILE_CACHE_CONTROL = {
    PUBLIC: 'public, max-age=2592000',
    PRIVATE: 'private, max-age=86400',
    NO_STORE: 'private, no-store, max-age=0',
};

// 允许在浏览器内联展示的类型；HTML/SVG/XML/JS 等一律下载，避免同源 XSS
const SAFE_INLINE_TYPES = new Set([
    'image/jpeg', 'image/png', 'image/gif', 'image/webp', 'image/avif', 'image/bmp', 'image/x-icon',
    'video/mp4', 'video/webm', 'video/ogg',
    'audio/mpeg', 'audio/ogg', 'audio/wav', 'audio/webm', 'audio/aac', 'audio/flac',
    'application/pdf',
    'text/plain',
]);

// 公共响应头设置函数
export function setCommonHeaders(headers, encodedFileName, fileType, cacheControl = FILE_CACHE_CONTROL.PUBLIC) {
    const normalizedType = String(fileType || '').split(';')[0].trim().toLowerCase();
    const isSafeInline = SAFE_INLINE_TYPES.has(normalizedType);

    headers.set('Content-Disposition', `${isSafeInline ? 'inline' : 'attachment'}; filename="${encodedFileName}"; filename*=UTF-8''${encodedFileName}`);
    headers.set('Access-Control-Allow-Origin', '*');
    headers.set('Accept-Ranges', 'bytes');
    headers.set('Vary', 'Range');
    headers.set('X-Content-Type-Options', 'nosniff');
    headers.set('Content-Type', isSafeInline ? normalizedType : 'application/octet-stream');

    if (!isSafeInline) {
        headers.set('Content-Security-Policy', "sandbox; default-src 'none'");
    }

    headers.set('Cache-Control', cacheControl || FILE_CACHE_CONTROL.PUBLIC);
}

// 设置Range请求相关头部
export function setRangeHeaders(headers, rangeStart, rangeEnd, totalSize) {
    const contentLength = rangeEnd - rangeStart + 1;
    headers.set('Content-Length', contentLength.toString());
    headers.set('Content-Range', `bytes ${rangeStart}-${rangeEnd}/${totalSize}`);
}

// 处理HEAD请求的公共函数
export function handleHeadRequest(headers, etag = null) {
    const responseHeaders = new Headers();

    // 复制关键头部
    responseHeaders.set('Content-Length', headers.get('Content-Length') || '0');
    responseHeaders.set('Content-Type', headers.get('Content-Type') || 'application/octet-stream');
    responseHeaders.set('Content-Disposition', headers.get('Content-Disposition') || 'inline');
    responseHeaders.set('Access-Control-Allow-Origin', headers.get('Access-Control-Allow-Origin') || '*');
    responseHeaders.set('Accept-Ranges', headers.get('Accept-Ranges') || 'bytes');
    responseHeaders.set('Cache-Control', headers.get('Cache-Control') || 'public, max-age=2592000');

    if (etag) {
        responseHeaders.set('ETag', etag);
    }

    return new Response(null, {
        status: 200,
        headers: responseHeaders,
    });
}

export async function getFileContent(request, targetUrl, max_retries = 2) {
    // 只允许 GET / HEAD：原实现把 request.method 原样转发给上游（POST/PUT/DELETE 也会照发），
    // 一旦将来有新分支让 targetUrl 可被控制，就是带写副作用的 SSRF。
    const method = String(request.method || 'GET').toUpperCase();
    if (method !== 'GET' && method !== 'HEAD') {
        return new Response('Method Not Allowed', { status: 405, headers: { 'Allow': 'GET, HEAD' } });
    }

    // 只转发与文件读取相关的头，绝不把本站 Cookie/Authorization 带给上游
    const forwardedHeaders = new Headers();
    for (const name of ['range', 'if-range', 'if-none-match', 'if-modified-since', 'accept', 'accept-language']) {
        const value = request.headers.get(name);
        if (value) forwardedHeaders.set(name, value);
    }

    let retries = 0;
    while (retries <= max_retries) {
        try {
            const response = await fetch(targetUrl, {
                method,
                headers: forwardedHeaders,
            });
            if (response.ok || response.status === 304) {
                return response;
            } else if (response.status === 404) {
                return new Response('Error: Image Not Found', { status: 404 });
            } else {
                retries++;
            }
        } catch (error) {
            retries++;
        }
    }
    return null;
}

export function isTgChannel(imgRecord) {
    return imgRecord.metadata?.Channel === 'Telegram' || imgRecord.metadata?.Channel === 'TelegramNew';
}

// 图片可访问性检查
export async function returnWithCheck(context, imgRecord) {
    const { url, securityConfig } = context;
    const whiteListMode = securityConfig.access.whiteListMode;
    const isAdminPreview = context.fileAccess?.isAdminPreview === true;
    const adminAuthorized = context.fileAccess?.adminAuthResult?.authorized === true;
    const response = new Response('success', { status: 200 });

    if (isAdminPreview && !adminAuthorized) {
        return unauthorizedAdminPreviewResponse();
    }

    const record = imgRecord;
    if (record.metadata === null) {
        context.fileAccess.cacheControl = isAdminPreview ? FILE_CACHE_CONTROL.PRIVATE : FILE_CACHE_CONTROL.PUBLIC;
        return response;
    }

    if (isAdminPreview) {
        context.fileAccess.cacheControl = FILE_CACHE_CONTROL.PRIVATE;
        return response;
    }

    context.fileAccess.cacheControl = FILE_CACHE_CONTROL.PUBLIC;

    if (record.metadata.ListType == "White") {
        return response;
    } else if (record.metadata.ListType == "Block") {
        return await returnBlockImg(url);
    } else if (record.metadata.Label == "adult") {
        return await returnBlockImg(url);
    }

    if (whiteListMode) {
        return await returnWhiteListImg(url);
    }

    return response;
}

function unauthorizedAdminPreviewResponse() {
    return new Response('Admin authentication required', {
        status: 401,
        statusText: 'Unauthorized',
        headers: {
            'Content-Type': 'text/plain;charset=UTF-8',
            'Cache-Control': FILE_CACHE_CONTROL.NO_STORE,
        },
    });
}

// 1x1 透明 GIF：文件不存在时返回，<img> 渲染为不可见像素而非破碎图标
const TRANSPARENT_PIXEL = new Uint8Array([
    0x47, 0x49, 0x46, 0x38, 0x39, 0x61, 0x01, 0x00, 0x01, 0x00,
    0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x21, 0xf9,
    0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x2c, 0x00, 0x00, 0x00,
    0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x02, 0x02, 0x44, 0x01,
    0x00, 0x3b
]);

export async function return404(url) {
    return new Response(TRANSPARENT_PIXEL, {
        status: 404,
        headers: {
            "Content-Type": "image/gif",
            "Content-Disposition": "inline",
            "Cache-Control": FILE_CACHE_CONTROL.NO_STORE,
        },
    });
}

export async function returnBlockImg(url) {
    const blockImg = await fetch(url.origin + "/static/media/BlockImg.png");
    if (!blockImg.ok) {
        return new Response(null, {
            status: 302,
            headers: {
                "Location": url.origin + "/blockimg",
                "Cache-Control": FILE_CACHE_CONTROL.NO_STORE
            }
        })
    } else {
        return new Response(blockImg.body, {
            status: 403,
            headers: {
                "Content-Type": "image/png",
                "Content-Disposition": "inline",
                // 屏蔽状态可能随时变更，占位图禁止缓存
                "Cache-Control": FILE_CACHE_CONTROL.NO_STORE,
            },
        });
    }
}

export async function returnWhiteListImg(url) {
    const WhiteListImg = await fetch(url.origin + "/static/media/WhiteListOn.png");
    if (!WhiteListImg.ok) {
        return new Response(null, {
            status: 302,
            headers: {
                "Location": url.origin + "/whiteliston",
                "Cache-Control": FILE_CACHE_CONTROL.NO_STORE
            }
        })
    } else {
        return new Response(WhiteListImg.body, {
            status: 403,
            headers: {
                "Content-Type": "image/png",
                "Content-Disposition": "inline",
                // 白名单模式可能随时变更，占位图禁止缓存
                "Cache-Control": FILE_CACHE_CONTROL.NO_STORE,
            },
        });
    }
}
