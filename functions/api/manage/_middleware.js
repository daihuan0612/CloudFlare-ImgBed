import { authenticate, AUTH_SCOPE } from "../../utils/auth/authCore.js";
import { validateAdminTab, validateSession } from "../../utils/auth/sessionManager.js";
import { fetchSecurityConfig } from "../../utils/sysConfig.js";

const DEFAULT_MANAGE_CACHE_CONTROL = 'private, no-store, max-age=0';

function withDefaultCacheControl(response) {
  if (response.headers.has('Cache-Control')) {
    return response;
  }

  const headers = new Headers(response.headers);
  headers.set('Cache-Control', DEFAULT_MANAGE_CACHE_CONTROL);

  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

async function errorHandling(context) {
  try {
    return withDefaultCacheControl(await context.next());
  } catch (err) {
    console.error('Manage API error:', err);
    return new Response('Internal Server Error', {
      status: 500,
      headers: {
        'Content-Type': 'text/plain;charset=UTF-8',
        'Cache-Control': DEFAULT_MANAGE_CACHE_CONTROL,
      },
    });
  }
}

function UnauthorizedException(reason) {
  return new Response(reason, {
    status: 401,
    statusText: 'Unauthorized',
    headers: {
      'Content-Type': 'text/plain;charset=UTF-8',
      'Cache-Control': 'no-store',
      'Content-Length': reason.length,
    },
  });
}

/**
 * 根据请求路径提取所需权限
 * @param {string} pathname - 请求路径
 * @returns {string} 需要的权限类型
 */
function extractRequiredPermission(pathname, action = '') {
  // list 接口里这几个 action 会改数据，不能只凭 list 权限执行
  if (['rebuild', 'merge-operations', 'delete-operations'].includes(action)) {
    return 'manage';
  }

  const pathParts = pathname.toLowerCase().split('/');

  if (pathParts.includes('delete')) {
    return 'delete';
  }

  if (pathParts.includes('list')) {
    return 'list';
  }

  // 其他 /api/manage 下的操作需要管理权限
  return 'manage';
}

// CORS 跨域响应头
const corsHeaders = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, DELETE, PUT, PATCH, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-Admin-Tab',
  'Access-Control-Max-Age': '86400',
};

async function authentication(context) {
  // OPTIONS 预检请求不需要鉴权，直接返回 CORS 响应
  if (context.request.method === 'OPTIONS') {
    return new Response(null, {
      status: 204,
      headers: corsHeaders
    });
  }

  // 配置读不出来时直接拒绝，避免 authCore 把空配置当成“未设置密码”而放行
  try {
    await fetchSecurityConfig(context.env, { throwOnError: true });
  } catch (err) {
    console.error('Manage API blocked: security config unavailable', err);
    return new Response('Security config unavailable', {
      status: 503,
      headers: {
        'Content-Type': 'text/plain;charset=UTF-8',
        'Cache-Control': 'no-store',
      },
    });
  }

  const url = new URL(context.request.url);
  const pathname = url.pathname;
  const requiredPermission = extractRequiredPermission(pathname, (url.searchParams.get('action') || '').toLowerCase());

  const result = await authenticate({
    env: context.env,
    request: context.request,
    requiredPermission,
    authScope: AUTH_SCOPE.ADMIN,
  });

  if (!result.authorized) {
    return UnauthorizedException('You need to login');
  }

  // 管理端 Cookie 必须同时带当前标签页的 X-Admin-Tab。
  // API Token / WebDAV 内部 Token 不依赖浏览器 Cookie，因此不受这条限制。
  const cookieHeader = context.request.headers.get('Cookie') || '';
  if (/(?:^|;\s*)admin_session=/.test(cookieHeader)) {
    const adminSession = await validateSession(context.env, context.request, 'admin');
    if (!adminSession.valid || !validateAdminTab(context.request, adminSession.session)) {
      return UnauthorizedException('Admin session requires tab verification');
    }
  }

  return context.next();
}

export const onRequest = [errorHandling, authentication];
