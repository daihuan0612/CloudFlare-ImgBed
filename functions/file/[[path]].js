import { S3Client, GetObjectCommand, HeadObjectCommand } from "@aws-sdk/client-s3";
import { fetchSecurityConfig } from "../utils/sysConfig";
import { isProtectedPrivateDir } from "../utils/publicAccess.js";
import { TelegramAPI } from "../utils/storage/telegramAPI";
import { DiscordAPI } from "../utils/storage/discordAPI";
import { HuggingFaceAPI } from "../utils/storage/huggingfaceAPI";
import { buildWebDAVUrl, WebDAVAPI } from "../utils/storage/webdavAPI";
import {
    setCommonHeaders, setRangeHeaders, handleHeadRequest, getFileContent, isTgChannel,
    returnWithCheck, return404, returnBlockImg, isDomainAllowed, FILE_CACHE_CONTROL
} from './fileTools';
import { getDatabase } from '../utils/databaseAdapter.js';
import { authenticate, AUTH_SCOPE } from '../utils/auth/authCore.js';
import { validateAdminRequest, validateAdminFileAccess } from '../utils/auth/sessionManager.js';
import {
    resolveDiscordCredentials,
    resolveHuggingFaceCredentials,
    resolveS3Credentials,
    resolveTelegramCredentials,
    resolveWebDAVCredentials,
} from '../utils/metadata/channelCredentials.js';
import { buildCdnFileUrl } from '../utils/metadata/metadataView.js';
import {
    parseImageTransform,
    transformImageRequestViaUrl,
    transformImageResponse,
    validateImageTransformRequest,
    validateImageTransformSource,
} from './imageTransform.js';


// 图片床的正常目录都允许外链；只有备份类目录必须管理员登录后才能看。
function isPublicFile(fileId) {
    const normalized = String(fileId || '').replace(/^\/+/, '');
    const lastSlash = normalized.lastIndexOf('/');
    const dir = lastSlash >= 0 ? normalized.slice(0, lastSlash) : '';

    // 不允许通过 .. 把备份目录伪装成普通目录
    if (dir.split('/').includes('..')) return false;

    // 备份目录（导航站备份、其他 xx备份/backup）永远不公开
    return !isProtectedPrivateDir(dir);
}

// 管理端 Cookie 必须同时带当前标签页的 X-Admin-Tab；
// API Token / WebDAV 内部 Token 没有 admin_session Cookie，不受影响。
// allowTabless 只给 ?from=admin 预览用：浏览器直接请求图片/下载带不了自定义头，
// 那种请求只要 admin_session 有效就放行（带了 tab 头仍然要匹配）。
async function isAdminAuthorized(context, result, { allowTabless = false } = {}) {
    if (!result?.authorized) return false;
    const cookieHeader = context.request.headers.get('Cookie') || '';
    if (!/(?:^|;\s*)admin_session=/.test(cookieHeader)) return true;
    if (allowTabless) {
        return validateAdminFileAccess(context.env, context.request);
    }
    return validateAdminRequest(context.env, context.request);
}

async function enforceFileVisibility(context, fileId) {
    if (isPublicFile(fileId)) {
        return null;
    }

    // 已经通过 ?from=admin 验证过的管理员预览
    if (context.fileAccess?.isAdminPreview && context.fileAccess?.adminAuthResult?.authorized) {
        return null;
    }

    const result = await authenticate({
        env: context.env,
        request: context.request,
        requiredPermission: 'manage',
        authScope: AUTH_SCOPE.ADMIN,
    });

    if (!await isAdminAuthorized(context, result)) {
        return new Response('Forbidden', {
            status: 403,
            headers: {
                'Content-Type': 'text/plain; charset=utf-8',
                'Cache-Control': 'no-store',
            },
        });
    }

    // 非公开文件按管理员预览处理：不套用公开图库的缓存策略
    context.fileAccess.isAdminPreview = true;
    context.fileAccess.adminAuthResult = result;
    return null;
}


export async function onRequest(context) {  // Contents of context object
    const {
        request, // same as existing Worker API
        env, // same as existing Worker API
        params, // if filename includes [id] or [[path]]
        waitUntil, // same as ctx.waitUntil in existing Worker API
        next, // used for middleware or to fetch assets
        data, // arbitrary space for passing data between middlewares
    } = context;

    // 解码文件ID
    let fileId = '';
    try {
        params.path = decodeURIComponent(params.path);
        fileId = params.path.split(',').join('/');
    } catch (e) {
        return new Response('Error: Decode Image ID Failed', { status: 400 });
    }

    // 读取安全配置，解析必要参数
    const securityConfig = await fetchSecurityConfig(env);
    context.securityConfig = securityConfig;

    const url = new URL(request.url);
    context.url = url;

    context.imageTransform = parseImageTransform(url, securityConfig.access);
    const imageTransformError = validateImageTransformRequest(request, context.imageTransform);
    if (imageTransformError) {
        return imageTransformError;
    }

    const Referer = request.headers.get('Referer')
    context.Referer = Referer;

    context.fileAccess = await buildFileAccessContext(context);

    // 只允许 publicBrowse.allowedDir 中的目录匿名访问；备份等私有目录必须管理员
    const visibilityResponse = await enforceFileVisibility(context, fileId);
    if (visibilityResponse) {
        return visibilityResponse;
    }

    // 检查引用域名是否被允许
    if (!isDomainAllowed(context)) {
        return await returnBlockImg(url);
    }

    // 从数据库中获取图片记录
    const db = getDatabase(env);
    const imgRecord = await db.getWithMetadata(fileId);
    if (!imgRecord) {
        // 记录不存在（如文件已删除）：禁止缓存，避免浏览器/CDN 残留错误响应
        return await return404(url);
    }

    // 如果metadata不存在，只可能是之前未设置KV，且存储在Telegraph上的图片
    if (!imgRecord.metadata) {
        imgRecord.metadata = {};
    }

    const fileName = imgRecord.metadata?.FileName || fileId;
    const encodedFileName = encodeURIComponent(fileName);
    const fileType = imgRecord.metadata?.FileType || null;

    // 检查文件可访问状态
    let accessRes = await returnWithCheck(context, imgRecord);
    if (accessRes.status !== 200) {
        return accessRes; // 如果不可访问，直接返回
    }

    const imageSourceValidation = validateImageTransformSource(context.imageTransform, env, fileType, fileName);
    if (imageSourceValidation?.response) {
        return imageSourceValidation.response;
    }
    if (imageSourceValidation?.fallbackToOriginal) {
        context.imageTransform = { requested: false };
    }

    // 未配置原生图片处理器时，通过同域名原图 URL 调用 Cloudflare
    // Image Transformations。Worker 和 Docker 仍使用原有处理器。
    const urlTransformResponse = await transformImageRequestViaUrl(context);
    if (urlTransformResponse) {
        return urlTransformResponse;
    }

    /* Cloudflare R2渠道 */
    if (imgRecord.metadata?.Channel === 'CloudflareR2') {
        const response = await handleR2File(context, fileId, encodedFileName, fileType);
        return await transformImageResponse(context, response);
    }

    /* S3渠道 */
    if (imgRecord.metadata?.Channel === "S3") {
        const response = await handleS3File(context, imgRecord.metadata, encodedFileName, fileType);
        return await transformImageResponse(context, response);
    }

    /* Discord 渠道 */
    if (imgRecord.metadata?.Channel === 'Discord') {
        // 检查是否为分片文件
        if (imgRecord.metadata?.IsChunked === true) {
            const response = await handleDiscordChunkedFile(context, imgRecord, encodedFileName, fileType);
            return await transformImageResponse(context, response);
        }
        const response = await handleDiscordFile(context, imgRecord.metadata, encodedFileName, fileType);
        return await transformImageResponse(context, response);
    }

    /* HuggingFace 渠道 */
    if (imgRecord.metadata?.Channel === 'HuggingFace') {
        const response = await handleHuggingFaceFile(context, imgRecord.metadata, encodedFileName, fileType);
        return await transformImageResponse(context, response);
    }

    /* WebDAV 渠道 */
    if (imgRecord.metadata?.Channel === 'WebDAV') {
        const response = await handleWebDAVFile(context, imgRecord.metadata, encodedFileName, fileType);
        return await transformImageResponse(context, response);
    }

    /* 外链渠道：只做 302，绝不在服务端 fetch，避免 SSRF */
    if (imgRecord.metadata?.Channel === 'External') {
        const externalLink = imgRecord.metadata?.ExternalLink;
        if (typeof externalLink !== 'string' || externalLink.length === 0) {
            return new Response('Error: Invalid external link', { status: 400 });
        }

        try {
            const target = new URL(externalLink);
            if (target.protocol !== 'http:' && target.protocol !== 'https:') {
                return new Response('Error: Invalid external link', { status: 400 });
            }
            if (target.username || target.password) {
                return new Response('Error: Invalid external link', { status: 400 });
            }
            return Response.redirect(target.toString(), 302);
        } catch {
            return new Response('Error: Invalid external link', { status: 400 });
        }
    }

    /* Telegram及Telegraph渠道 */

    // 构建目标 URL
    let targetUrl = '';

    if (isTgChannel(imgRecord)) {
        let TgFileID = ''; // Tg的file_id

        if (imgRecord.metadata?.Channel === 'Telegram') {
            // 只去掉最后一个扩展名：原来用 split('.')[0]，文件名主干带点时（my.photo.jpg）
            // 会把 file_id 截断成 "my"，取图必然失败。
            const lastDot = fileId.lastIndexOf('.');
            TgFileID = lastDot > 0 ? fileId.slice(0, lastDot) : fileId;
        } else if (imgRecord.metadata?.Channel === 'TelegramNew') {
            // 检查是否为分片文件
            if (imgRecord.metadata?.IsChunked === true) {
                const response = await handleTelegramChunkedFile(context, imgRecord, encodedFileName, fileType);
                return await transformImageResponse(context, response);
            }

            TgFileID = imgRecord.metadata?.TgFileId;

            if (TgFileID === null) {
                return new Response('Error: Failed to fetch image', { status: 500 });
            }
        }

        // 获取TG图片真实地址（支持代理域名）
        const tgCredentials = await resolveTelegramCredentials(db, env, imgRecord.metadata);
        const TgBotToken = tgCredentials.botToken;
        const TgProxyUrl = tgCredentials.proxyUrl || '';
        const tgApi = new TelegramAPI(TgBotToken, TgProxyUrl);
        const filePath = await tgApi.getFilePath(TgFileID);
        if (filePath === null) {
            return new Response('Error: Failed to fetch image path', { status: 500 });
        }
        // 使用代理域名或官方域名
        const fileDomain = TgProxyUrl ? `https://${TgProxyUrl}` : 'https://api.telegram.org';
        targetUrl = `${fileDomain}/file/bot${TgBotToken}/${filePath}`;
    } else {
        // 只转发路径，不转发查询串：原来的 `+ url.search` 会把 authCode 之类的凭据一起发给第三方。
        targetUrl = 'https://telegra.ph/' + url.pathname;
    }

    try {
        const response = await getFileContent(request, targetUrl);

        if (response === null) {
            return new Response('Error: Failed to fetch image', { status: 500 });
        } else if (response.status === 404) {
            return await return404(url);
        }

        const headers = new Headers(response.headers);
        setCommonHeaders(headers, encodedFileName, fileType, getFileCacheControl(context));

        const newRes = new Response(response.body, {
            status: response.status,
            statusText: response.statusText,
            headers,
        });

        return await transformImageResponse(context, newRes);
    } catch (error) {
        console.error('Telegram/Telegraph file fetch failed:', error);
        return new Response('Internal Server Error', { status: 500 });
    }
}

async function buildFileAccessContext(context) {
    const { request, env, url } = context;
    const fromAdmin = url.searchParams.get('from') === 'admin';
    const fileAccess = {
        isAdminPreview: fromAdmin,
        adminAuthResult: { authorized: false, authType: null },
        cacheControl: undefined,
    };

    if (fileAccess.isAdminPreview) {
        const result = await authenticate({
            env,
            request,
            requiredPermission: 'manage',
            authScope: AUTH_SCOPE.ADMIN,
        });
        fileAccess.adminAuthResult = await isAdminAuthorized(context, result, { allowTabless: true })
            ? result
            : { authorized: false, authType: null };
    }

    return fileAccess;
}

function getFileCacheControl(context) {
    return context.fileAccess?.cacheControl;
}

function getChunkedFileCacheControl(context) {
    return getFileCacheControl(context) === FILE_CACHE_CONTROL.NO_STORE
        ? FILE_CACHE_CONTROL.NO_STORE
        : FILE_CACHE_CONTROL.PRIVATE;
}


// 统一解析 Range 头。
// 支持 "bytes=a-b" 与后缀形式 "bytes=-N"（取最后 N 字节）；
// end 超界按 RFC 7233 截断到末尾，而不是直接 416。
// 返回 null = 没有 Range；{ invalid: true } = 该按 416 处理；否则 { start, end }。
function parseRangeHeader(rangeHeader, totalSize) {
    if (!rangeHeader) return null;

    const matched = /^bytes=(\d*)-(\d*)\s*$/.exec(String(rangeHeader).trim());
    if (!matched) return { invalid: true };

    const startRaw = matched[1];
    const endRaw = matched[2];
    if (startRaw === '' && endRaw === '') return { invalid: true };

    const size = Number(totalSize);
    if (!Number.isFinite(size) || size <= 0) return { invalid: true };

    // 后缀形式 bytes=-N
    if (startRaw === '') {
        const suffixLength = parseInt(endRaw, 10);
        if (!Number.isFinite(suffixLength) || suffixLength <= 0) return { invalid: true };
        return { start: Math.max(0, size - suffixLength), end: size - 1 };
    }

    const start = parseInt(startRaw, 10);
    if (!Number.isFinite(start)) return { invalid: true };

    let end = endRaw === '' ? size - 1 : parseInt(endRaw, 10);
    if (!Number.isFinite(end)) return { invalid: true };
    if (end > size - 1) end = size - 1;

    if (start >= size || start > end) return { invalid: true };
    return { start, end };
}

// 处理 Telegram 渠道分片文件读取
async function handleTelegramChunkedFile(context, imgRecord, encodedFileName, fileType) {
    const { env, request, url, Referer } = context;

    const metadata = imgRecord.metadata;
    const db = getDatabase(env);
    const tgCredentials = await resolveTelegramCredentials(db, env, metadata);
    const TgBotToken = tgCredentials.botToken;
    const TgProxyUrl = tgCredentials.proxyUrl || '';

    // 从KV的value中读取分片信息
    let chunks = [];
    try {
        if (imgRecord.value) {
            chunks = JSON.parse(imgRecord.value);
            // 确保分片按索引排序
            chunks.sort((a, b) => a.index - b.index);
        }
    } catch (parseError) {
        console.error('Failed to parse chunks data:', parseError);
        return new Response('Error: Invalid chunks data', { status: 500 });
    }

    if (chunks.length === 0) {
        return new Response('Error: No chunks found for this file', { status: 500 });
    }

    // 验证分片完整性
    const expectedChunks = metadata.TotalChunks || chunks.length;
    if (chunks.length !== expectedChunks) {
        return new Response(`Error: Missing chunks, expected ${expectedChunks}, got ${chunks.length}`, { status: 500 });
    }

    // 计算文件总大小
    const totalSize = chunks.reduce((total, chunk) => total + (chunk.size || 0), 0);

    // 构建响应头
    const headers = new Headers();
    setCommonHeaders(headers, encodedFileName, fileType, getChunkedFileCacheControl(context));
    headers.set('Content-Length', totalSize.toString());

    // 添加ETag支持
    // ETag 必须稳定：TimeStamp 缺失时退回「分片数 + 总长度」，不能再拿 Date.now() 兜底，
    // 否则每次请求都换 ETag，If-None-Match 永不命中、分片大文件每次全量回源。
    const etagSeed = metadata.TimeStamp || `${chunks.length}-${totalSize}`;
    const etag = `"${etagSeed}-${totalSize}"`;
    headers.set('ETag', etag);

    // 检查If-None-Match头（304缓存）
    const ifNoneMatch = request.headers.get('If-None-Match');
    if (ifNoneMatch && ifNoneMatch === etag) {
        return new Response(null, {
            status: 304,
            headers: {
                'ETag': etag,
                'Cache-Control': headers.get('Cache-Control'),
                'Accept-Ranges': 'bytes'
            }
        });
    }

    // 检查Range请求头
    const range = request.headers.get('Range');
    let rangeStart = 0;
    let rangeEnd = totalSize - 1;
    let isRangeRequest = false;

    if (range) {
        const parsedRange = parseRangeHeader(range, totalSize);
        if (parsedRange && parsedRange.invalid) {
            return new Response('Range Not Satisfiable', {
                status: 416,
                headers: { 'Content-Range': `bytes */${totalSize}` }
            });
        }
        if (parsedRange) {
            rangeStart = parsedRange.start;
            rangeEnd = parsedRange.end;
            isRangeRequest = true;
        }
    }

    // 处理HEAD请求
    if (request.method === 'HEAD') {
        return handleHeadRequest(headers, etag);
    }

    try {
        // 创建支持Range请求的流
        const stream = new ReadableStream({
            async start(controller) {
                try {
                    let currentPosition = 0;

                    for (let i = 0; i < chunks.length; i++) {
                        const chunk = chunks[i];
                        const chunkSize = chunk.size || 0;

                        // 如果当前分片完全在请求范围之前，跳过
                        if (currentPosition + chunkSize <= rangeStart) {
                            currentPosition += chunkSize;
                            continue;
                        }

                        // 如果当前分片完全在请求范围之后，结束
                        if (currentPosition > rangeEnd) {
                            break;
                        }

                        // 获取分片数据（支持代理域名）
                        const chunkData = await fetchTelegramChunkWithRetry(TgBotToken, chunk, TgProxyUrl, 3);
                        if (!chunkData) {
                            throw new Error(`Failed to fetch chunk ${chunk.index} after retries`);
                        }

                        // 计算在当前分片中的起始和结束位置
                        const chunkStart = Math.max(0, rangeStart - currentPosition);
                        const chunkEnd = Math.min(chunkSize, rangeEnd - currentPosition + 1);

                        // 如果需要部分分片数据
                        if (chunkStart > 0 || chunkEnd < chunkSize) {
                            const partialData = chunkData.slice(chunkStart, chunkEnd);
                            controller.enqueue(partialData);
                        } else {
                            controller.enqueue(chunkData);
                        }

                        currentPosition += chunkSize;
                    }

                    controller.close();
                } catch (error) {
                    controller.error(error);
                }
            }
        });

        // 设置Range相关头部
        if (isRangeRequest) {
            setRangeHeaders(headers, rangeStart, rangeEnd, totalSize);

            return new Response(stream, {
                status: 206, // Partial Content
                headers,
            });
        } else {
            headers.set('Cache-Control', getChunkedFileCacheControl(context)); // CDN 不缓存完整文件，避免 CDN 不支持 Range 请求

            return new Response(stream, {
                status: 200,
                headers,
            });
        }

    } catch (error) {
        console.error('Failed to reconstruct chunked file:', error);
        return new Response('Internal Server Error', { status: 500 });
    }
}

// 带重试机制的Telegram分片获取函数（支持代理域名）
async function fetchTelegramChunkWithRetry(botToken, chunk, proxyUrl = '', maxRetries = 3) {
    for (let attempt = 0; attempt < maxRetries; attempt++) {
        try {
            const tgApi = new TelegramAPI(botToken, proxyUrl);

            const response = await tgApi.getFileContent(chunk.fileId);

            if (!response.ok) {
                throw new Error(`HTTP ${response.status}: ${response.statusText}`);
            }

            // 验证分片大小是否匹配
            const chunkData = await response.arrayBuffer();
            const actualSize = chunkData.byteLength;

            // 如果有期望大小且不匹配，抛出错误
            if (chunk.size && actualSize !== chunk.size) {
                console.warn(`Chunk ${chunk.index} size mismatch: expected ${chunk.size}, got ${actualSize}`);
            }

            return new Uint8Array(chunkData);

        } catch (error) {
            console.warn(`Chunk ${chunk.index} fetch attempt ${attempt + 1} failed:`, error.message);

            if (attempt === maxRetries - 1) {
                return null; // 最后一次尝试也失败了
            }

            // 重试前等待一段时间
            await new Promise(resolve => setTimeout(resolve, 500 * (attempt + 1)));
        }
    }

    return null;
}

// 处理 Discord 渠道分片文件读取
async function handleDiscordChunkedFile(context, imgRecord, encodedFileName, fileType) {
    const { env, request, url, Referer } = context;

    const metadata = imgRecord.metadata;
    const db = getDatabase(env);
    const discordCredentials = await resolveDiscordCredentials(db, env, metadata);
    const botToken = discordCredentials.botToken;
    const channelId = discordCredentials.channelId;
    const proxyUrl = discordCredentials.proxyUrl;

    // 从KV的value中读取分片信息
    let chunks = [];
    try {
        if (imgRecord.value) {
            chunks = JSON.parse(imgRecord.value);
            // 确保分片按索引排序
            chunks.sort((a, b) => a.index - b.index);
        }
    } catch (parseError) {
        console.error('Failed to parse Discord chunks data:', parseError);
        return new Response('Error: Invalid chunks data', { status: 500 });
    }

    if (chunks.length === 0) {
        return new Response('Error: No chunks found for this file', { status: 500 });
    }

    // 验证分片完整性
    const expectedChunks = metadata.TotalChunks || chunks.length;
    if (chunks.length !== expectedChunks) {
        return new Response(`Error: Missing chunks, expected ${expectedChunks}, got ${chunks.length}`, { status: 500 });
    }

    // 计算文件总大小
    const totalSize = chunks.reduce((total, chunk) => total + (chunk.size || 0), 0);

    // 构建响应头
    const headers = new Headers();
    setCommonHeaders(headers, encodedFileName, fileType, getChunkedFileCacheControl(context));
    headers.set('Content-Length', totalSize.toString());

    // 添加ETag支持
    // ETag 必须稳定：TimeStamp 缺失时退回「分片数 + 总长度」，不能再拿 Date.now() 兜底，
    // 否则每次请求都换 ETag，If-None-Match 永不命中、分片大文件每次全量回源。
    const etagSeed = metadata.TimeStamp || `${chunks.length}-${totalSize}`;
    const etag = `"${etagSeed}-${totalSize}"`;
    headers.set('ETag', etag);

    // 检查If-None-Match头（304缓存）
    const ifNoneMatch = request.headers.get('If-None-Match');
    if (ifNoneMatch && ifNoneMatch === etag) {
        return new Response(null, {
            status: 304,
            headers: {
                'ETag': etag,
                'Cache-Control': headers.get('Cache-Control'),
                'Accept-Ranges': 'bytes'
            }
        });
    }

    // 检查Range请求头
    const range = request.headers.get('Range');
    let rangeStart = 0;
    let rangeEnd = totalSize - 1;
    let isRangeRequest = false;

    if (range) {
        const parsedRange = parseRangeHeader(range, totalSize);
        if (parsedRange && parsedRange.invalid) {
            return new Response('Range Not Satisfiable', {
                status: 416,
                headers: { 'Content-Range': `bytes */${totalSize}` }
            });
        }
        if (parsedRange) {
            rangeStart = parsedRange.start;
            rangeEnd = parsedRange.end;
            isRangeRequest = true;
        }
    }

    // 处理HEAD请求
    if (request.method === 'HEAD') {
        return handleHeadRequest(headers, etag);
    }

    try {
        // 创建支持Range请求的流
        const stream = new ReadableStream({
            async start(controller) {
                try {
                    let currentPosition = 0;

                    for (let i = 0; i < chunks.length; i++) {
                        const chunk = chunks[i];
                        const chunkSize = chunk.size || 0;

                        // 如果当前分片完全在请求范围之前，跳过
                        if (currentPosition + chunkSize <= rangeStart) {
                            currentPosition += chunkSize;
                            continue;
                        }

                        // 如果当前分片完全在请求范围之后，结束
                        if (currentPosition > rangeEnd) {
                            break;
                        }

                        // 获取分片数据（每次通过 API 获取新的附件 URL）
                        const chunkData = await fetchDiscordChunkWithRetry(botToken, channelId, chunk, proxyUrl, 3);
                        if (!chunkData) {
                            throw new Error(`Failed to fetch Discord chunk ${chunk.index} after retries`);
                        }

                        // 计算在当前分片中的起始和结束位置
                        const chunkStart = Math.max(0, rangeStart - currentPosition);
                        const chunkEnd = Math.min(chunkSize, rangeEnd - currentPosition + 1);

                        // 如果需要部分分片数据
                        if (chunkStart > 0 || chunkEnd < chunkSize) {
                            const partialData = chunkData.slice(chunkStart, chunkEnd);
                            controller.enqueue(partialData);
                        } else {
                            controller.enqueue(chunkData);
                        }

                        currentPosition += chunkSize;
                    }

                    controller.close();
                } catch (error) {
                    controller.error(error);
                }
            }
        });

        // 设置Range相关头部
        if (isRangeRequest) {
            setRangeHeaders(headers, rangeStart, rangeEnd, totalSize);

            return new Response(stream, {
                status: 206, // Partial Content
                headers,
            });
        } else {
            headers.set('Cache-Control', getChunkedFileCacheControl(context));

            return new Response(stream, {
                status: 200,
                headers,
            });
        }

    } catch (error) {
        console.error('Failed to reconstruct Discord chunked file:', error);
        return new Response('Internal Server Error', { status: 500 });
    }
}

// 带重试机制的Discord分片获取函数（每次通过 API 获取新的附件 URL）
async function fetchDiscordChunkWithRetry(botToken, channelId, chunk, proxyUrl, maxRetries = 3) {
    for (let attempt = 0; attempt < maxRetries; attempt++) {
        try {
            // 通过 Discord API 获取新的附件 URL（因为 URL 会在约24小时后过期）
            const discordAPI = new DiscordAPI(botToken);
            let fileUrl = await discordAPI.getFileURL(channelId, chunk.messageId);

            if (!fileUrl) {
                throw new Error('Failed to get attachment URL from Discord API');
            }

            // 如果配置了代理 URL，替换 Discord CDN 域名
            if (proxyUrl) {
                fileUrl = fileUrl.replace('https://cdn.discordapp.com', `https://${proxyUrl}`);
            }

            const response = await fetch(fileUrl);

            if (!response.ok) {
                throw new Error(`HTTP ${response.status}: ${response.statusText}`);
            }

            // 验证分片大小是否匹配
            const chunkData = await response.arrayBuffer();
            const actualSize = chunkData.byteLength;

            // 如果有期望大小且不匹配，记录警告
            if (chunk.size && actualSize !== chunk.size) {
                console.warn(`Discord chunk ${chunk.index} size mismatch: expected ${chunk.size}, got ${actualSize}`);
            }

            return new Uint8Array(chunkData);

        } catch (error) {
            console.warn(`Discord chunk ${chunk.index} fetch attempt ${attempt + 1} failed:`, error.message);

            if (attempt === maxRetries - 1) {
                return null; // 最后一次尝试也失败了
            }

            // 重试前等待一段时间
            await new Promise(resolve => setTimeout(resolve, 500 * (attempt + 1)));
        }
    }

    return null;
}

// 处理R2文件读取
async function handleR2File(context, fileId, encodedFileName, fileType) {
    const { env, request, url, Referer } = context;

    try {
        // 检查是否配置了R2
        if (typeof env.img_r2 == "undefined" || env.img_r2 == null || env.img_r2 == "") {
            return new Response('Error: Please configure R2 database', { status: 500 });
        }

        const R2DataBase = env.img_r2;

        // 检查Range请求头
        const range = request.headers.get('Range');
        let object;

        if (request.method === 'HEAD') {
            object = await R2DataBase.head(fileId);
        } else if (range) {
            // 先取对象大小：后缀 Range（bytes=-N）和「end 超界按 RFC 截断」都得靠它
            const head = await R2DataBase.head(fileId);
            const totalSizeForRange = head ? head.size : undefined;
            const parsedRange = totalSizeForRange !== undefined
                ? parseRangeHeader(range, totalSizeForRange)
                : null;

            if (parsedRange && parsedRange.invalid) {
                return new Response('Range Not Satisfiable', {
                    status: 416,
                    headers: { 'Content-Range': `bytes */${totalSizeForRange}` }
                });
            }

            if (parsedRange) {
                // 原实现直接算 end - start + 1，start > end 时长度是负数，R2 抛错又被外层吞成 500
                object = await R2DataBase.get(fileId, {
                    range: {
                        offset: parsedRange.start,
                        length: parsedRange.end - parsedRange.start + 1
                    }
                });
            } else {
                object = await R2DataBase.get(fileId);
            }
        } else {
            object = await R2DataBase.get(fileId);
        }

        if (object === null) {
            return new Response('Error: Failed to fetch file', { status: 500 });
        }

        const headers = new Headers();
        object.writeHttpMetadata(headers);
        setCommonHeaders(headers, encodedFileName, fileType, getFileCacheControl(context));
        headers.set('Content-Length', String(object.size));

        // 处理HEAD请求
        if (request.method === 'HEAD') {
            return handleHeadRequest(headers);
        }

        // 如果是Range请求，设置相应的状态码和头
        if (range && object.range) {
            headers.set('Content-Range', `bytes ${object.range.offset}-${object.range.offset + object.range.length - 1}/${object.size}`);
            headers.set('Content-Length', object.range.length.toString());

            return new Response(object.body, {
                status: 206, // Partial Content
                headers,
            });
        }

        // 正常请求
        return new Response(object.body, {
            status: 200,
            headers,
        });
    } catch (error) {
        console.error('Failed to fetch from R2:', error);
        return new Response('Internal Server Error', { status: 500 });
    }
}

// 处理S3文件读取
async function handleS3File(context, metadata, encodedFileName, fileType) {
    const { Referer, url, request } = context;

    // 检查是否配置了 CDN 文件完整路径
    const cdnFileUrl = await getS3CdnFileUrl(context.env, metadata);

    // 如果配置了 CDN 文件路径，通过 CDN 读取文件
    if (cdnFileUrl) {
        try {
            // 处理 HEAD 请求
            if (request.method === 'HEAD') {
                const headers = new Headers();
                setCommonHeaders(headers, encodedFileName, fileType, getFileCacheControl(context));
                return handleHeadRequest(headers);
            }

            // 构建请求头
            const fetchHeaders = {};

            // 支持 Range 请求
            const range = request.headers.get('Range');
            if (range) {
                fetchHeaders['Range'] = range;
            }

            // 通过 CDN 获取文件（直接使用完整路径，无需拼接）
            const response = await fetch(cdnFileUrl, {
                method: 'GET',
                headers: fetchHeaders
            });

            if (!response.ok && response.status !== 206) {
                // CDN 读取失败，回退到 S3 API
                console.warn(`CDN fetch failed (${response.status}), falling back to S3 API`);
                return await handleS3FileViaAPI(context, metadata, encodedFileName, fileType);
            }

            // 构建响应头
            const headers = new Headers();
            setCommonHeaders(headers, encodedFileName, fileType, getFileCacheControl(context));

            // 复制相关头部
            if (response.headers.get('Content-Length')) {
                headers.set('Content-Length', response.headers.get('Content-Length'));
            }
            if (response.headers.get('Content-Range')) {
                headers.set('Content-Range', response.headers.get('Content-Range'));
            }

            return new Response(response.body, {
                status: response.status,
                headers
            });

        } catch (error) {
            // CDN 读取出错，回退到 S3 API
            console.error(`CDN fetch error: ${error.message}, falling back to S3 API`);
            return await handleS3FileViaAPI(context, metadata, encodedFileName, fileType);
        }
    }

    // 没有配置 CDN 文件路径，使用 S3 API
    return await handleS3FileViaAPI(context, metadata, encodedFileName, fileType);
}

async function getS3CdnFileUrl(env, metadata) {
    try {
        const db = getDatabase(env);
        const s3Credentials = await resolveS3Credentials(db, env, metadata);
        return buildCdnFileUrl(s3Credentials.cdnDomain, s3Credentials.key);
    } catch (error) {
        console.warn('Failed to build S3 CDN file URL:', error.message);
        return '';
    }
}

// 通过 S3 API 读取文件
async function handleS3FileViaAPI(context, metadata, encodedFileName, fileType) {
    const { Referer, url, request, env } = context;
    const db = getDatabase(env);
    const s3Credentials = await resolveS3Credentials(db, env, metadata);

    const s3Client = new S3Client({
        region: s3Credentials.region || "auto",
        endpoint: s3Credentials.endpoint,
        credentials: {
            accessKeyId: s3Credentials.accessKeyId,
            secretAccessKey: s3Credentials.secretAccessKey
        },
        forcePathStyle: s3Credentials.pathStyle || false
    });

    const bucketName = s3Credentials.bucketName;
    const key = s3Credentials.key;

    try {
        // 检查Range请求头
        const range = request.headers.get('Range');
        const commandParams = {
            Bucket: bucketName,
            Key: key
        };

        if (range) {
            // 添加Range参数用于部分内容请求
            commandParams.Range = range;
        }

        const command = request.method === 'HEAD' ? new HeadObjectCommand(commandParams) : new GetObjectCommand(commandParams);
        const response = await s3Client.send(command);

        // 设置响应头
        const headers = new Headers();
        setCommonHeaders(headers, encodedFileName, fileType, getFileCacheControl(context));

        // 设置Content-Length和Content-Range头
        if (response.ContentLength != null) {
            headers.set('Content-Length', response.ContentLength.toString());
        }

        if (response.ContentRange) {
            headers.set('Content-Range', response.ContentRange);
        }

        // 处理HEAD请求
        if (request.method === 'HEAD') {
            return handleHeadRequest(headers);
        }

        // 返回响应，支持流式传输
        // 只有上游真的给了 Content-Range 才是部分内容；S3 对不合法 Range 会回 200 或 416，
        // 原来“带 Range 就回 206”会让客户端拿 206 + 完整 body 去按范围解析。
        const statusCode = range && response.ContentRange ? 206 : 200;
        return new Response(response.Body, {
            status: statusCode,
            headers
        });

    } catch (error) {
        const errorName = String(error?.name || error?.Code || error?.code || '');
        if (/NoSuchKey|NotFound|404/i.test(errorName)) {
            return new Response('Error: File not found', { status: 404 });
        }
        if (/InvalidRange|RequestedRangeNotSatisfiable|416/i.test(errorName)) {
            return new Response('Range Not Satisfiable', { status: 416 });
        }
        console.error('Failed to fetch from S3:', error);
        return new Response('Internal Server Error', { status: 500 });
    }
}


// 处理 Discord 文件读取
async function handleDiscordFile(context, metadata, encodedFileName, fileType) {
    const { env, request, url, Referer } = context;

    try {
        const db = getDatabase(env);
        const discordCredentials = await resolveDiscordCredentials(db, env, metadata);
        // 每次读取都通过 API 获取新的附件 URL（因为 Discord 附件 URL 会在约24小时后过期）
        let fileUrl = null;
        if (discordCredentials.messageId && discordCredentials.channelId && discordCredentials.botToken) {
            const discordAPI = new DiscordAPI(discordCredentials.botToken);
            fileUrl = await discordAPI.getFileURL(discordCredentials.channelId, discordCredentials.messageId);
        }

        if (!fileUrl) {
            return new Response('Error: Discord file URL not found', { status: 500 });
        }

        // 如果配置了代理 URL，替换 Discord CDN 域名
        if (discordCredentials.proxyUrl) {
            fileUrl = fileUrl.replace('https://cdn.discordapp.com', `https://${discordCredentials.proxyUrl}`);
        }

        // 处理 HEAD 请求
        if (request.method === 'HEAD') {
            const headers = new Headers();
            setCommonHeaders(headers, encodedFileName, fileType, getFileCacheControl(context));
            return handleHeadRequest(headers);
        }

        // 获取文件内容（支持 Range 请求）
        const fetchHeaders = {};
        const range = request.headers.get('Range');
        if (range) {
            fetchHeaders['Range'] = range;
        }

        const response = await fetch(fileUrl, {
            method: 'GET',
            headers: fetchHeaders
        });

        if (!response.ok && response.status !== 206) {
            return new Response(`Error: Failed to fetch from Discord - ${response.status}`, { status: response.status });
        }

        // 构建响应头
        const headers = new Headers();
        setCommonHeaders(headers, encodedFileName, fileType, getFileCacheControl(context));

        // 复制相关头部
        if (response.headers.get('Content-Length')) {
            headers.set('Content-Length', response.headers.get('Content-Length'));
        }
        if (response.headers.get('Content-Range')) {
            headers.set('Content-Range', response.headers.get('Content-Range'));
        }

        return new Response(response.body, {
            status: response.status,
            headers
        });

    } catch (error) {
        console.error('Failed to fetch from Discord:', error);
        return new Response('Internal Server Error', { status: 500 });
    }
}


// 处理 HuggingFace 文件读取
async function handleHuggingFaceFile(context, metadata, encodedFileName, fileType) {
    const { env, request, url, Referer } = context;

    try {
        const db = getDatabase(env);
        const hfCredentials = await resolveHuggingFaceCredentials(db, env, metadata);
        const hfRepo = hfCredentials.repo;
        const hfFilePath = hfCredentials.filePath;
        const hfToken = hfCredentials.token;
        const hfIsPrivate = hfCredentials.isPrivate || false;

        if (!hfRepo || !hfFilePath) {
            return new Response('Error: HuggingFace file info not found', { status: 500 });
        }

        // 构建文件 URL
        const fileUrl = `https://huggingface.co/datasets/${hfRepo}/resolve/main/${hfFilePath}`;
        const fileSize = HuggingFaceAPI.getMetadataFileSize(metadata);

        // 处理 HEAD 请求
        if (request.method === 'HEAD') {
            const headers = new Headers();
            setCommonHeaders(headers, encodedFileName, fileType, getFileCacheControl(context));
            if (fileSize) {
                headers.set('Content-Length', fileSize.toString());
            }
            return handleHeadRequest(headers);
        }

        // 构建请求头
        const fetchHeaders = {};

        // 私有仓库需要 Authorization
        if (hfIsPrivate && hfToken) {
            fetchHeaders['Authorization'] = `Bearer ${hfToken}`;
        }

        // 支持 Range 请求
        const range = request.headers.get('Range');
        if (range) {
            fetchHeaders['Range'] = range;
        }

        const response = await fetch(fileUrl, {
            method: 'GET',
            headers: fetchHeaders
        });

        if (!response.ok && response.status !== 206) {
            return new Response(`Error: Failed to fetch from HuggingFace - ${response.status}`, { status: response.status });
        }

        // 构建响应头
        const headers = new Headers();
        setCommonHeaders(headers, encodedFileName, fileType, getFileCacheControl(context));

        // 复制相关头部
        if (response.headers.get('Content-Length')) {
            headers.set('Content-Length', response.headers.get('Content-Length'));
        }
        if (response.headers.get('Content-Range')) {
            headers.set('Content-Range', response.headers.get('Content-Range'));
        }

        return new Response(response.body, {
            status: response.status,
            headers
        });

    } catch (error) {
        console.error('Failed to fetch from HuggingFace:', error);
        return new Response('Internal Server Error', { status: 500 });
    }
}


// 处理 WebDAV 文件读取
async function handleWebDAVFile(context, metadata, encodedFileName, fileType) {
    const { request, url, Referer } = context;

    try {
        const db = getDatabase(context.env);
        const webdavCredentials = await resolveWebDAVCredentials(db, context.env, metadata);
        const filePath = webdavCredentials.filePath;
        const publicUrl = getWebDAVPublicFileUrl(webdavCredentials, filePath);

        if (!filePath && !publicUrl) {
            return new Response('Error: WebDAV file info not found', { status: 500 });
        }

        const headers = new Headers();
        setCommonHeaders(headers, encodedFileName, fileType, getFileCacheControl(context));

        const fetchHeaders = {};
        const range = request.headers.get('Range');
        if (range) {
            fetchHeaders['Range'] = range;
        }

        let response;
        if (publicUrl) {
            response = await fetch(publicUrl, {
                method: request.method === 'HEAD' ? 'HEAD' : 'GET',
                headers: fetchHeaders,
            });

            if (!response.ok && response.status !== 206 && response.status !== 304 && webdavCredentials.baseUrl && filePath) {
                try {
                    const webdavAPI = new WebDAVAPI(webdavCredentials);
                    response = await webdavAPI.getFile(filePath, {
                        method: request.method === 'HEAD' ? 'HEAD' : 'GET',
                        headers: fetchHeaders,
                    });
                } catch (fallbackError) {
                    console.warn('WebDAV public URL fallback failed:', fallbackError.message);
                }
            }
        } else {
            if (!webdavCredentials.baseUrl || !filePath) {
                return new Response('Error: WebDAV channel config not found', { status: 500 });
            }

            const webdavAPI = new WebDAVAPI(webdavCredentials);
            response = await webdavAPI.getFile(filePath, {
                method: request.method === 'HEAD' ? 'HEAD' : 'GET',
                headers: fetchHeaders,
            });
        }

        if (!response.ok && response.status !== 206 && response.status !== 304) {
            return new Response(`Error: Failed to fetch from WebDAV - ${response.status}`, { status: response.status });
        }

        if (response.headers.get('Content-Length')) {
            headers.set('Content-Length', response.headers.get('Content-Length'));
        }
        if (response.headers.get('Content-Range')) {
            headers.set('Content-Range', response.headers.get('Content-Range'));
        }
        if (response.headers.get('ETag')) {
            headers.set('ETag', response.headers.get('ETag'));
        }
        if (response.status === 304) {
            return new Response(null, { status: 304, headers });
        }
        if (request.method === 'HEAD') {
            return handleHeadRequest(headers, response.headers.get('ETag'));
        }

        return new Response(response.body, {
            status: response.status,
            headers
        });

    } catch (error) {
        console.error('Failed to fetch from WebDAV:', error);
        return new Response('Internal Server Error', { status: 500 });
    }
}

function getWebDAVPublicFileUrl(webdavCredentials, filePath) {
    if (webdavCredentials.publicUrl && filePath) {
        try {
            return buildWebDAVUrl(webdavCredentials.publicUrl, filePath);
        } catch (error) {
            console.warn('Invalid WebDAV public URL config:', error.message);
        }
    }

    return '';
}
