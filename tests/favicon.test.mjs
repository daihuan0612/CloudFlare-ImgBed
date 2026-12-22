import test from 'node:test';
import assert from 'node:assert/strict';

import { onRequest } from '../functions/_middleware.js';
import { getFaviconRedirectLocation, readSiteIcon } from '../functions/utils/siteIcon.js';

const PAGE_URL = 'https://pan.xpg.de5.net/';
const FAVICON_URL = PAGE_URL + 'favicon.ico';
const CUSTOM_ICON = PAGE_URL + 'file/logo/1768492569441_photo_2026-01-15_23-40-43.jpg';
const pageConfig = (value) => ({ config: [{ id: 'siteIcon', value }] });
const request = (url = FAVICON_URL, method = 'GET') => new Request(url, { method });

test('读取后台 siteIcon：JSON 数组、原样数组、单 URL 字符串都支持', () => {
    assert.equal(readSiteIcon(pageConfig(JSON.stringify([CUSTOM_ICON]))), CUSTOM_ICON);
    assert.equal(readSiteIcon(pageConfig([CUSTOM_ICON])), CUSTOM_ICON);
    assert.equal(readSiteIcon(pageConfig(CUSTOM_ICON)), CUSTOM_ICON);
    assert.equal(readSiteIcon(pageConfig('  ' + CUSTOM_ICON + '  ')), CUSTOM_ICON);
    assert.equal(readSiteIcon(pageConfig(JSON.stringify([CUSTOM_ICON]))), CUSTOM_ICON);
});

test('GET/HEAD 的 /favicon.ico 指向配置的自定义图标', () => {
    const config = pageConfig(JSON.stringify([CUSTOM_ICON]));
    assert.equal(getFaviconRedirectLocation(request(), config), CUSTOM_ICON);
    assert.equal(getFaviconRedirectLocation(request(FAVICON_URL + '?v=1'), config), CUSTOM_ICON);
    assert.equal(getFaviconRedirectLocation(request(FAVICON_URL, 'HEAD'), config), CUSTOM_ICON);
});

test('同源相对路径按当前请求域名解析，换域名不用改后台配置', () => {
    const config = pageConfig(['/file/logo/custom.jpg']);
    assert.equal(getFaviconRedirectLocation(request(), config), PAGE_URL + 'file/logo/custom.jpg');
    assert.equal(
        getFaviconRedirectLocation(request('https://cloudflare-imgbed-aq3.pages.dev/favicon.ico'), config),
        'https://cloudflare-imgbed-aq3.pages.dev/file/logo/custom.jpg'
    );
});

test('没有配置、非 http(s)、带凭据或自指 favicon 时不跳转，保留静态默认图', () => {
    assert.equal(getFaviconRedirectLocation(request(), { config: [] }), '');
    assert.equal(getFaviconRedirectLocation(request(), pageConfig('')), '');
    assert.equal(getFaviconRedirectLocation(request(), pageConfig('not a url')), '');
    assert.equal(getFaviconRedirectLocation(request(), pageConfig('/\\evil.example/icon.png')), '');
    assert.equal(getFaviconRedirectLocation(request(), pageConfig('//evil.example/icon.png')), '');
    assert.equal(getFaviconRedirectLocation(request(), pageConfig('javascript:alert(1)')), '');
    assert.equal(getFaviconRedirectLocation(request(), pageConfig('data:image/png;base64,AAAA')), '');
    assert.equal(getFaviconRedirectLocation(request(), pageConfig('https://u:p@example.com/icon.png')), '');
    assert.equal(getFaviconRedirectLocation(request(), pageConfig('/favicon.ico')), '');
    assert.equal(getFaviconRedirectLocation(request(), pageConfig(FAVICON_URL)), '');
    assert.equal(getFaviconRedirectLocation(request('https://pan.xpg.de5.net/favicon.ico', 'POST'), pageConfig(CUSTOM_ICON)), '');
    assert.equal(getFaviconRedirectLocation(request('https://pan.xpg.de5.net/other/favicon.ico'), pageConfig(CUSTOM_ICON)), '');
});

const fakeDatabase = (stored) => ({
    img_url: {
        get: async (key) => (key === 'manage@sysConfig@page' ? stored : null),
    },
});

test('中间件实际行为：命中自定义 siteIcon 时返回 302，不再读取静态 favicon', async () => {
    let nextCalled = false;
    const response = await onRequest({
        request: request(),
        env: fakeDatabase(JSON.stringify({ config: [{ id: 'siteIcon', value: JSON.stringify([CUSTOM_ICON]) }] })),
        next: async () => {
            nextCalled = true;
            return new Response('default-static-icon', { headers: { 'Content-Type': 'image/x-icon' } });
        },
    });
    assert.equal(nextCalled, false);
    assert.equal(response.status, 302);
    assert.equal(response.headers.get('location'), CUSTOM_ICON);
    assert.equal(response.headers.get('cache-control'), 'public, max-age=300');
    // 原来的静态 /favicon.ico 带 CORS 头，动态跳转保持同样可跨域读取，且仍走全局安全响应头。
    assert.equal(response.headers.get('access-control-allow-origin'), '*');
    assert.equal(response.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(response.headers.get('x-frame-options'), 'SAMEORIGIN');
    assert.equal(response.headers.get('permissions-policy'), 'camera=(), microphone=(), geolocation=()');
    assert.match(response.headers.get('strict-transport-security') || '', /max-age=31536000/);
    assert.equal(await response.text(), '');
});

test('中间件实际行为：后台没配图标时原样回退静态 favicon，保留全局安全头', async () => {
    let nextCalled = false;
    const response = await onRequest({
        request: request(),
        env: fakeDatabase(null),
        next: async () => {
            nextCalled = true;
            return new Response('default-static-icon', { headers: { 'Content-Type': 'image/x-icon' } });
        },
    });
    assert.equal(nextCalled, true);
    assert.equal(response.status, 200);
    assert.equal(await response.text(), 'default-static-icon');
    assert.equal(response.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(response.headers.get('x-frame-options'), 'SAMEORIGIN');
});

test('中间的普通页面响应仍按原逻辑加安全头，不被 favicon 分支影响', async () => {
    let nextCalled = false;
    const response = await onRequest({
        request: new Request(PAGE_URL),
        env: fakeDatabase(null),
        next: async () => {
            nextCalled = true;
            return new Response('<html></html>', { headers: { 'Content-Type': 'text/html; charset=utf-8' } });
        },
    });
    assert.equal(nextCalled, true);
    assert.equal(response.status, 200);
    assert.match(response.headers.get('content-security-policy') || '', /default-src 'self'/);
    assert.equal(response.headers.get('referrer-policy'), 'no-referrer');
});
