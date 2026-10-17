/**
 * URL 上传代理已禁用。
 *
 * 安全原因：该接口会把用户提供的 URL 交给服务端 fetch，属于 SSRF 入口；
 * 前端只有“粘贴链接上传”会用到它，本部署不使用该功能。
 * 如以后需要恢复，必须改成管理员专用 + 域名白名单 + 禁止重定向 + 响应大小限制。
 */
export async function onRequest() {
    return new Response(JSON.stringify({ error: 'URL upload is disabled' }), {
        status: 403,
        headers: {
            'Content-Type': 'application/json',
            'Cache-Control': 'no-store',
        },
    });
}
