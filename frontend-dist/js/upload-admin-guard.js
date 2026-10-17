/*
 * 管理端标签页守卫。
 *
 * 只做两件事：
 * 1. 管理员登录后，服务端会额外下发一个短命的 admin_tab Cookie；
 *    本脚本把它转存到当前标签页的 sessionStorage，然后立刻删除 Cookie。
 * 2. 之后所有管理 API、会话检查、上传请求都带上 X-Admin-Tab 请求头。
 *
 * 关闭标签页时 sessionStorage 自动清空，旧的管理 Cookie 即使还在，
 * 管理 API / 备份目录 / 上传接口也不会再放行。
 *
 * 真正的权限边界在服务端；这里只负责传递标签页令牌。
 * 上传渠道的显示不在这里控制，非管理员即使选了渠道，服务端也会改回后台默认渠道。
 */
(function () {
    'use strict';

    var TAB_COOKIE = 'admin_tab';
    var TAB_STORAGE_KEY = 'admin_tab_token';

    function readCookie(name) {
        try {
            var pairs = document.cookie ? document.cookie.split(';') : [];
            for (var i = 0; i < pairs.length; i++) {
                var pair = pairs[i].trim();
                var index = pair.indexOf('=');
                if (index < 0) continue;
                if (pair.slice(0, index) === name) {
                    return decodeURIComponent(pair.slice(index + 1));
                }
            }
        } catch (e) {
            /* ignore */
        }
        return '';
    }

    function deleteTabCookie() {
        try {
            var base = TAB_COOKIE + '=; Max-Age=0; Path=/; SameSite=Strict';
            document.cookie = base;
            if (location.protocol === 'https:') {
                document.cookie = base + '; Secure';
            }
        } catch (e) {
            /* ignore */
        }
    }

    function storeTabToken(token) {
        if (!token) return false;
        try {
            if (sessionStorage.getItem(TAB_STORAGE_KEY) !== token) {
                sessionStorage.setItem(TAB_STORAGE_KEY, token);
                return true;
            }
        } catch (e) {
            /* ignore */
        }
        return false;
    }

    function captureTabCookie() {
        var token = readCookie(TAB_COOKIE);
        if (!token) return false;
        storeTabToken(token);
        deleteTabCookie();
        return true;
    }

    function getTabToken() {
        try {
            return sessionStorage.getItem(TAB_STORAGE_KEY) || '';
        } catch (e) {
            return '';
        }
    }

    // 请求发出前兜底：如果登录刚完成、轮询还没跑到，这里直接从 Cookie 取一次。
    function ensureTabToken() {
        var token = getTabToken();
        if (token) return token;
        var cookieToken = readCookie(TAB_COOKIE);
        if (cookieToken) {
            storeTabToken(cookieToken);
            deleteTabCookie();
            return cookieToken;
        }
        return '';
    }

    function isGuardedUrl(url) {
        try {
            var parsed = new URL(String(url || ''), location.origin);
            if (parsed.origin !== location.origin) return false;
            return parsed.pathname === '/api/auth/sessionCheck'
                || parsed.pathname === '/api/manage'
                || parsed.pathname.indexOf('/api/manage/') === 0
                || parsed.pathname === '/upload'
                || parsed.pathname.indexOf('/upload/') === 0;
        } catch (e) {
            return false;
        }
    }

    // 拦截 fetch
    if (typeof window.fetch === 'function') {
        var originalFetch = window.fetch;
        window.fetch = function (input, init) {
            try {
                var url = typeof input === 'string'
                    ? input
                    : ((input && input.url) || String(input));
                if (isGuardedUrl(url)) {
                    var token = ensureTabToken();
                    if (token) {
                        init = init || {};
                        var headers = new Headers(init.headers || (input && input.headers) || undefined);
                        headers.set('X-Admin-Tab', token);
                        init.headers = headers;
                    }
                }
            } catch (e) {
                /* 不影响原始请求 */
            }
            return originalFetch.call(this, input, init);
        };
    }

    // 拦截 XMLHttpRequest（axios 默认走这里）
    if (typeof XMLHttpRequest !== 'undefined' && XMLHttpRequest.prototype) {
        var originalOpen = XMLHttpRequest.prototype.open;
        var originalSend = XMLHttpRequest.prototype.send;

        XMLHttpRequest.prototype.open = function (method, url) {
            try {
                this.__adminGuardUrl = url;
            } catch (e) {
                /* ignore */
            }
            return originalOpen.apply(this, arguments);
        };

        XMLHttpRequest.prototype.send = function (body) {
            try {
                if (isGuardedUrl(this.__adminGuardUrl)) {
                    var token = ensureTabToken();
                    if (token) {
                        this.setRequestHeader('X-Admin-Tab', token);
                    }
                }
            } catch (e) {
                /* ignore */
            }
            return originalSend.apply(this, arguments);
        };
    }

    // 先同步抓一次 Cookie，保证在 app 发起 sessionCheck 之前 token 已就位
    captureTabCookie();

    // 登录可能是 SPA 内完成、不刷新页面，所以短时间内轮询一次 Cookie
    var fastPoll = setInterval(captureTabCookie, 500);
    setTimeout(function () {
        clearInterval(fastPoll);
        setInterval(captureTabCookie, 3000);
    }, 30000);
})();
