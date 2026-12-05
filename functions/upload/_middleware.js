import { authenticate, AUTH_SCOPE } from '../utils/auth/authCore.js';
import { validateAdminRequest } from '../utils/auth/sessionManager.js';
import { fetchPageConfig, fetchSecurityConfig } from '../utils/sysConfig.js';
import { isProtectedPrivateDir } from '../utils/publicAccess.js';
import { sanitizeUploadFolder } from './uploadTools.js';
import { checkDatabaseConfig } from '../utils/middleware.js';
import { onRequest as uploadHandler } from './index.js';

// CORS 跨域响应头
const corsHeaders = {
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-Admin-Tab',
    'Access-Control-Max-Age': '86400',
};

// OPTIONS 预检请求处理
async function handleOptions(context) {
    if (context.request.method === 'OPTIONS') {
        return new Response(null, {
            status: 204,
            headers: corsHeaders
        });
    }
    return context.next();
}

async function isAdmin(context, url) {
    try {
        const security = await fetchSecurityConfig(context.env, { throwOnError: true });
        const admin = security?.auth?.admin || {};
        const adminConfigured = !!(String(admin.adminUsername || '').trim() || String(admin.adminPassword || '').trim());
        if (!adminConfigured) return false;

        const result = await authenticate({
            env: context.env,
            request: context.request,
            url,
            requiredPermission: 'manage',
            authScope: AUTH_SCOPE.ADMIN,
        });
        if (!result.authorized) return false;

        const cookieHeader = context.request.headers.get('Cookie') || '';
        if (/(?:^|;\s*)admin_session=/.test(cookieHeader)) {
            return validateAdminRequest(context.env, context.request);
        }
        return true;
    } catch {
        return false;
    }
}

// 上传处理器在 uploadFolder 为空时会从文件名里的路径推导目录（如 filename="KF/x.png"）。
// 这里只读 multipart 开头一小段，提前拿到文件名；HuggingFace 的 JSON 接口则读 uploadFolder/fullId。
async function readJsonUploadFolder(request, forceJson = false) {
    const contentType = (request.headers.get('Content-Type') || '').toLowerCase();
    if (!forceJson && !contentType.includes('application/json')) {
        return null;
    }
    if (!request.body) {
        return null;
    }

    try {
        const body = await request.clone().json();
        if (!body || typeof body !== 'object') return null;

        // HuggingFace 的 getUploadUrl 用 uploadFolder；commitUpload 用 fullId
        const uploadFolder = Array.isArray(body.uploadFolder) ? body.uploadFolder[0] : body.uploadFolder;
        if (typeof uploadFolder === 'string' && uploadFolder.trim()) {
            return uploadFolder;
        }
        const fullId = Array.isArray(body.fullId) ? body.fullId[0] : body.fullId;
        if (typeof fullId === 'string' && fullId.trim()) {
            return fullId.split('/').slice(0, -1).join('/');
        }
        return null;
    } catch {
        return null;
    }
}

// 读取 multipart 里出现的**所有**文件名（不只第一个）。
// 原实现只取第一个 filename= 就判定落盘目录，而上传处理器真正写入的是 formData.get('file')：
// 攻击者可以让第一个 filename 指向普通目录（校验通过），真正的 file 字段指向「导航站备份」。
// 因此这里收集全部文件名，由调用方要求“恰好一个”且不得落在私有目录。
const MULTIPART_SCAN_LIMIT = 524288; // 512 KB

async function readMultipartFileNames(request) {
    const contentType = (request.headers.get('Content-Type') || '').toLowerCase();
    if (!contentType.includes('multipart/form-data') || !request.body) {
        return { names: [], complete: false };
    }

    let reader = null;
    try {
        const clone = request.clone();
        reader = clone.body.getReader();
        const decoder = new TextDecoder();
        let text = '';
        let bytes = 0;
        let truncated = false;

        while (bytes < MULTIPART_SCAN_LIMIT) {
            const { done, value } = await reader.read();
            if (done) break;
            bytes += value.byteLength;
            text += decoder.decode(value, { stream: true });

            if (bytes >= MULTIPART_SCAN_LIMIT) {
                truncated = true;
            }
        }

        const names = [];
        const pattern = /filename\*?=(?:UTF-8'')?"?([^";\r\n]+)"?/gi;
        let match;
        while ((match = pattern.exec(text)) !== null) {
            let name = match[1].trim();
            try {
                name = decodeURIComponent(name);
            } catch {
                // 保留原始文件名
            }
            names.push(name);
        }

        return { names, complete: !truncated };
    } catch {
        return { names: [], complete: false };
    } finally {
        // 不要 await cancel：request.clone() 的另一个分支还没被消费，
        // 某些运行时里 await cancel 会一直等下去，导致整个上传挂起。
        if (reader) {
            try {
                reader.cancel().catch(() => {});
            } catch {
                // ignore
            }
        }
    }
}

// 非管理员不能自己选“存储路径/上传渠道”：强制使用后台设置的默认渠道。
// 目录（uploadFolder）仍然保留，用户可以在文件树里选普通目录。
async function buildDefaultChannelRequest(context) {
    const pageConfig = await fetchPageConfig(context.env);
    const values = {};
    for (const item of pageConfig?.config || []) {
        values[item.id] = item.value;
    }

    const defaultChannel = String(values.defaultUploadChannel || 'telegram').trim() || 'telegram';
    const defaultChannelName = String(values.defaultChannelName || '').trim();

    const url = new URL(context.request.url);
    url.searchParams.set('uploadChannel', defaultChannel);
    if (defaultChannelName) {
        url.searchParams.set('channelName', defaultChannelName);
    } else {
        url.searchParams.delete('channelName');
    }

    return new Request(url.toString(), context.request);
}

async function uploadSecurity(context) {
    const { request } = context;

    const url = new URL(request.url);
    const folder = sanitizeUploadFolder(url.searchParams.get('uploadFolder') || '');
    const admin = await isAdmin(context, url);

    const isChunkedRequest =
        url.searchParams.get('initChunked') === 'true' ||
        url.searchParams.get('chunked') === 'true' ||
        url.searchParams.get('cleanup') === 'true';
    const isMultipartRequest = (request.headers.get('Content-Type') || '')
        .toLowerCase()
        .includes('multipart/form-data');
    const isHuggingFaceRequest = url.pathname.includes('/upload/huggingface');

    // 查询参数没给目录时，上传处理器会从 multipart 文件名里推导目录；这里提前算出来
    let effectiveFolder = folder;
    let unknownFileName = false;
    if (!folder && !isChunkedRequest) {
        if (isMultipartRequest) {
            const { names, complete } = await readMultipartFileNames(request);
            if (names.length === 0) {
                // 读不到文件名就无法判断会落到哪个目录：要求管理员，避免绕过备份目录保护
                unknownFileName = true;
            } else if (names.length > 1) {
                // 上传处理器只认 formData.get('file')，出现多个 filename 说明第一个可能是诱饵。
                // 非管理员一律拒绝（浏览器正常上传只会有 1 个 filename）。
                if (admin) return context.next();
                return new Response('Forbidden: multiple file fields are not allowed', { status: 403 });
            } else if (!complete && !names[0].includes('/')) {
                // 扫描窗口读满还没读完，且文件名看不出目录 —— 无法保证落盘目录安全
                unknownFileName = true;
            } else if (names[0].includes('/')) {
                effectiveFolder = sanitizeUploadFolder(names[0].split('/').slice(0, -1).join('/'));
            }
        } else if (isHuggingFaceRequest) {
            // HuggingFace 的 JSON 上传接口把目录放在 uploadFolder / fullId 里
            const jsonFolder = await readJsonUploadFolder(request, true);
            if (jsonFolder) {
                effectiveFolder = sanitizeUploadFolder(jsonFolder);
            }
        }
    }

    if (unknownFileName) {
        if (admin) return context.next();
        return new Response('Forbidden: unable to determine upload folder', { status: 403 });
    }

    // 正常目录（包括 KF 和其他分类目录）都允许上传和外链；
    // 只有备份类目录（导航站备份、xx备份、backup）必须管理员/WebDAV 内部 Token。
    if (isProtectedPrivateDir(effectiveFolder)) {
        if (admin) return context.next();
        return new Response('Forbidden: backup folder requires admin', { status: 403 });
    }

    if (admin) {
        return context.next();
    }

    // 普通用户/匿名用户不能自选存储渠道，强制使用后台默认渠道。
    const defaultChannelRequest = await buildDefaultChannelRequest(context);
    return uploadHandler({ ...context, request: defaultChannelRequest });
}

export const onRequest = [checkDatabaseConfig, handleOptions, uploadSecurity];
