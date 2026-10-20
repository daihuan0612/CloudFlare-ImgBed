/**
 * 会话管理工具
 * 使用数据库存储会话，通过 HttpOnly Cookie 传递会话 Token
 * 管理端和用户端使用独立的 Cookie（admin_session / user_session）
 */

import { generateSessionToken } from './passwordHash.js';
import { getDatabase } from '../databaseAdapter.js';
import { fetchSecurityConfig } from '../sysConfig.js';
import { normalizeSessionMaxAgeDays, sessionMaxAgeDaysToTtl } from './sessionConfig.js';

const SESSION_PREFIX = 'manage@session@';

// Cookie 名称映射
const COOKIE_NAMES = {
    admin: 'admin_session',
    user: 'user_session',
};

/**
 * 创建新会话
 * @param {Object} env - 环境变量
 * @param {string} authType - 认证类型 ('admin' | 'user')
 * @param {string} [username] - 用户名（管理员登录时使用）
 * @returns {Promise<{token: string, cookie: string}>}
 */
export async function createSession(env, authType, username = '') {
    // 读取安全策略配置
    const securityConfig = await fetchSecurityConfig(env);
    const accessConfig = securityConfig.access || {};
    const secure = accessConfig.sessionSecure ?? false;
    const rawMaxAgeDays = authType === 'admin'
        ? (accessConfig.adminSessionMaxAge ?? 14)
        : (accessConfig.userSessionMaxAge ?? 14);
    const maxAgeDays = normalizeSessionMaxAgeDays(rawMaxAgeDays);
    const maxAge = sessionMaxAgeDaysToTtl(maxAgeDays);

    const db = getDatabase(env);
    const token = generateSessionToken();
    // 管理端额外带一个“标签页令牌”：只存在当前标签页的 sessionStorage 里。
    // 关闭标签页后令牌消失，即使 admin_session Cookie 还在，管理 API 也不会再放行。
    const tabToken = authType === 'admin' ? generateSessionToken() : '';
    const sessionData = {
        authType,
        username,
        tabToken,
        createdAt: Date.now(),
        expiresAt: Date.now() + maxAge * 1000,
    };

    await db.put(`${SESSION_PREFIX}${token}`, JSON.stringify(sessionData), {
        expirationTtl: maxAge,
    });

    const cookieName = COOKIE_NAMES[authType] || 'session';
    // 管理端与用户端会话均为浏览器级（不设 Max-Age）：关闭浏览器即失效，需重新登录
    const cookie = buildSessionCookie(cookieName, token, maxAge, secure, false);
    // 标签页令牌用非 HttpOnly Cookie 交给前端守卫脚本读取，读取后立即删除。
    // 它不是登录凭据本身，单独拿到它也无法建立会话；真正的会话仍是 HttpOnly Cookie。
    const tabCookie = authType === 'admin'
        ? buildTabCookie('admin_tab', tabToken, 60, secure)
        : null;
    return { token, cookie, tabCookie };
}

/**
 * 验证会话（按 authType 读取对应的 Cookie）
 * @param {Object} env - 环境变量
 * @param {Request} request - 请求对象
 * @param {string} authType - 要验证的认证类型 ('admin' | 'user')
 * @returns {Promise<{valid: boolean, session?: Object}>}
 */
export async function validateSession(env, request, authType) {
    const cookieName = COOKIE_NAMES[authType] || 'session';
    const token = getCookieValue(request, cookieName);
    if (!token) {
        return { valid: false };
    }

    const db = getDatabase(env);
    const sessionStr = await db.get(`${SESSION_PREFIX}${token}`);
    if (!sessionStr) {
        return { valid: false };
    }

    try {
        const session = JSON.parse(sessionStr);
        // 验证 authType 匹配
        if (session.authType !== authType) {
            return { valid: false };
        }
        if (Date.now() > session.expiresAt) {
            await db.delete(`${SESSION_PREFIX}${token}`);
            return { valid: false };
        }
        return { valid: true, session };
    } catch {
        return { valid: false };
    }
}

/**
 * 校验管理端“标签页令牌”
 * 管理会话必须同时满足：HttpOnly 会话 Cookie 有效 + 当前标签页携带正确的 X-Admin-Tab。
 * 这样关闭标签页后 sessionStorage 清空，旧 Cookie 即使被浏览器保留也无法继续管理。
 * @param {Request} request - 请求对象
 * @param {Object} session - 会话数据
 * @returns {boolean}
 */
export function validateAdminTab(request, session) {
    const headerToken = request.headers.get('X-Admin-Tab') || '';
    return !!(headerToken && session?.tabToken && headerToken === session.tabToken);
}

/**
 * 判断请求是否真的是“当前标签页里的管理员会话”。
 * 只对浏览器管理 Cookie 生效；API Token / WebDAV 内部 Token 没有 admin_session Cookie，不会被这条拦住。
 * @param {Object} env
 * @param {Request} request
 * @returns {Promise<boolean>}
 */
export async function validateAdminRequest(env, request) {
    const cookieHeader = request.headers.get('Cookie') || '';
    if (!/(?:^|;\s*)admin_session=/.test(cookieHeader)) {
        return false;
    }
    const sessionResult = await validateSession(env, request, 'admin');
    return sessionResult.valid && validateAdminTab(request, sessionResult.session);
}

/**
 * 校验“读取文件用的管理员身份”（仅用于 /file 的 ?from=admin 预览）。
 *
 * 管理后台的缩略图、预览、下载走的是浏览器直接请求（<img>/<video>/window.open/<a download>），
 * 这些请求无法携带 X-Admin-Tab 自定义头，所以这里只要求有效的 admin_session Cookie；
 * 如果请求确实带了 tab 头，仍然要求它匹配。
 *
 * ⚠️ 只给文件读取用。管理 API、上传、WebDAV 必须继续用 validateAdminRequest。
 * @param {Object} env
 * @param {Request} request
 * @returns {Promise<boolean>}
 */
export async function validateAdminFileAccess(env, request) {
    const cookieHeader = request.headers.get('Cookie') || '';
    if (!/(?:^|;\s*)admin_session=/.test(cookieHeader)) {
        return false;
    }
    const sessionResult = await validateSession(env, request, 'admin');
    if (!sessionResult.valid) {
        return false;
    }
    const headerToken = request.headers.get('X-Admin-Tab') || '';
    if (headerToken) {
        return validateAdminTab(request, sessionResult.session);
    }
    return true;
}

/**
 * 验证任意有效会话（不限 authType，用于 sessionCheck 接口）
 * 管理会话必须额外通过标签页令牌校验；不通过时回退到用户会话。
 * @param {Object} env - 环境变量
 * @param {Request} request - 请求对象
 * @returns {Promise<{valid: boolean, session?: Object}>}
 */
export async function validateAnySession(env, request) {
    // 优先检查 admin，再检查 user
    const adminResult = await validateSession(env, request, 'admin');
    if (adminResult.valid && validateAdminTab(request, adminResult.session)) return adminResult;

    const userResult = await validateSession(env, request, 'user');
    if (userResult.valid) return userResult;

    return { valid: false };
}

/**
 * 销毁会话
 * @param {Object} env - 环境变量
 * @param {Request} request - 请求对象
 * @param {string} [authType] - 要销毁的认证类型，不传则销毁所有
 * @returns {Promise<string|string[]>} 清除 Cookie 的 Set-Cookie 头
 */
export async function destroySession(env, request, authType) {
    // 读取安全策略配置
    const securityConfig = await fetchSecurityConfig(env);
    const secure = securityConfig.access?.sessionSecure ?? false;

    const db = getDatabase(env);

    if (authType) {
        // 销毁指定类型的会话
        const cookieName = COOKIE_NAMES[authType] || 'session';
        const token = getCookieValue(request, cookieName);
        if (token) {
            await db.delete(`${SESSION_PREFIX}${token}`);
        }
        if (authType === 'admin') {
            return [
                buildSessionCookie(cookieName, '', 0, secure),
                buildTabCookie('admin_tab', '', 0, secure),
            ];
        }
        return buildSessionCookie(cookieName, '', 0, secure);
    } else {
        // 销毁所有类型的会话
        const cookies = [];
        for (const [type, cookieName] of Object.entries(COOKIE_NAMES)) {
            const token = getCookieValue(request, cookieName);
            if (token) {
                await db.delete(`${SESSION_PREFIX}${token}`);
            }
            cookies.push(buildSessionCookie(cookieName, '', 0, secure));
        }
        cookies.push(buildTabCookie('admin_tab', '', 0, secure));
        return cookies;
    }
}

/**
 * 按认证类型批量清除会话
 * @param {Object} env - 环境变量
 * @param {string} authType - 要清除的认证类型 ('admin' | 'user')
 * @returns {Promise<number>} 清除的会话数量
 */
export async function destroySessionsByAuthType(env, authType) {
    const db = getDatabase(env);
    let destroyed = 0;

    let cursor = undefined;
    let hasMore = true;

    while (hasMore) {
        const listOptions = { prefix: SESSION_PREFIX };
        if (cursor) {
            listOptions.cursor = cursor;
        }

        const result = await db.list(listOptions);
        const keys = result.keys || [];

        for (const key of keys) {
            try {
                const sessionStr = await db.get(key.name);
                if (sessionStr) {
                    const session = JSON.parse(sessionStr);
                    if (session.authType === authType) {
                        await db.delete(key.name);
                        destroyed++;
                    }
                }
            } catch {
                await db.delete(key.name);
                destroyed++;
            }
        }

        cursor = result.cursor;
        hasMore = !result.list_complete && cursor;
    }

    return destroyed;
}

/**
 * 从请求中提取指定 Cookie 的值
 * @param {Request} request - 请求对象
 * @param {string} name - Cookie 名称
 * @returns {string|null}
 */
function getCookieValue(request, name) {
    const cookieHeader = request.headers.get('Cookie');
    if (!cookieHeader) return null;

    const regex = new RegExp('(^|;\\s*)' + name + '=([^;]+)');
    const match = cookieHeader.match(regex);
    return match ? match[2] : null;
}

/**
 * 构建 Set-Cookie 头的值
 * @param {string} name - Cookie 名称
 * @param {string} token - 会话 Token
 * @param {number} maxAge - 最大存活时间（秒）
 * @param {boolean} secure - 是否添加 Secure 属性
 * @returns {string}
 */
function buildSessionCookie(name, token, maxAge, secure = false, includeMaxAge = true) {
    const parts = [
        `${name}=${token}`,
        `Path=/`,
        `HttpOnly`,
        `SameSite=Strict`,
    ];
    // 会话 cookie 不设 Max-Age（浏览器级）：关闭浏览器即失效，下次需重新登录。
    // 避免"在他人设备登录过一次后长期可用"；KV 会话 TTL 仅作兜底清理。
    if (includeMaxAge) {
        parts.push(`Max-Age=${maxAge}`);
    }
    if (secure) {
        parts.push('Secure');
    }
    return parts.join('; ');
}

/**
 * 构建“标签页令牌”Cookie。
 * 故意不加 HttpOnly：前端守卫脚本要读取它并转存到 sessionStorage，然后立即删除。
 * 它只是管理会话的额外绑定因子，不是会话本身。
 * @param {string} name - Cookie 名称
 * @param {string} token - 标签页令牌
 * @param {number|undefined} maxAge - 传 undefined 表示浏览器级 Cookie；传 0 表示清除
 * @param {boolean} secure - 是否添加 Secure
 * @returns {string}
 */
function buildTabCookie(name, token, maxAge, secure = false) {
    const parts = [
        `${name}=${token}`,
        `Path=/`,
        `SameSite=Strict`,
    ];
    if (maxAge !== undefined) {
        parts.push(`Max-Age=${maxAge}`);
    }
    if (secure) {
        parts.push('Secure');
    }
    return parts.join('; ');
}
