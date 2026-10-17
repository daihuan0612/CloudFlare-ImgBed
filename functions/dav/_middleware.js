import { fetchOthersConfig } from '../utils/sysConfig.js';
import { checkDatabaseConfig } from '../utils/middleware.js';

// 内部保留键：设置、会话、分片上传状态等，WebDAV 不允许读写删
const RESERVED_PREFIXES = ['manage@', 'upload_session_', 'chunk_', 'multipart_'];

function isReservedPath(pathname) {
    let decoded = pathname;
    try {
        decoded = decodeURIComponent(pathname);
    } catch {
        // 非法编码保留原样，后续仍按原路径判断
    }

    const relative = decoded.replace(/^\/dav\/?/, '').replace(/^\/+/, '');
    if (!relative) return false;

    return relative.split('/').some(segment =>
        RESERVED_PREFIXES.some(prefix => segment.startsWith(prefix))
    );
}

function addSecurityHeaders(response) {
    const headers = new Headers(response.headers);
    headers.set('X-Content-Type-Options', 'nosniff');
    headers.set('X-Frame-Options', 'SAMEORIGIN');

    // WebDAV 目录列表和文件都由用户输入命名：统一 sandbox，禁止脚本执行
    headers.set('Content-Security-Policy', "sandbox; default-src 'none'; style-src 'unsafe-inline'");
    headers.set('Cache-Control', 'no-store');

    return new Response(response.body, {
        status: response.status,
        statusText: response.statusText,
        headers,
    });
}

async function webdavSecurity(context) {
    const { request, env } = context;

    let others;
    try {
        others = await fetchOthersConfig(env);
    } catch (error) {
        console.error('WebDAV middleware: failed to load config', error);
        return new Response('WebDAV unavailable', { status: 503 });
    }

    const webdav = others?.webDAV;
    if (!webdav?.enabled) {
        return new Response('WebDAV is disabled', { status: 403 });
    }

    // 关键：没设账号密码时直接拒绝，避免“空密码 = 任何人可读写删”
    if (!webdav.username || !webdav.password) {
        return new Response('WebDAV credentials are not configured', { status: 403 });
    }

    const pathname = new URL(request.url).pathname;
    if (isReservedPath(pathname)) {
        return new Response('Forbidden', { status: 403 });
    }

    // MOVE/COPY 的目标路径也要检查，防止把文件挪到内部键上
    const destination = request.headers.get('Destination');
    if (destination) {
        try {
            if (isReservedPath(new URL(destination).pathname)) {
                return new Response('Forbidden', { status: 403 });
            }
        } catch {
            return new Response('Invalid Destination header', { status: 400 });
        }
    }

    try {
        return addSecurityHeaders(await context.next());
    } catch (error) {
        console.error('WebDAV middleware error:', error);
        return new Response('Internal Server Error', { status: 500 });
    }
}

export const onRequest = [checkDatabaseConfig, webdavSecurity];
