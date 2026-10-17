import { getDatabase } from '../../../utils/databaseAdapter.js';
import { createApiToken, deleteApiToken } from '../apiTokens.js';

export async function onRequest(context) {
    // 其他设置相关，GET方法读取设置，POST方法保存设置
    const {
      request, // same as existing Worker API
      env, // same as existing Worker API
      params, // if filename includes [id] or [[path]]
      waitUntil, // same as ctx.waitUntil in existing Worker API
      next, // used for middleware or to fetch assets
      data, // arbitrary space for passing data between middlewares
    } = context;

    const db = getDatabase(env);

    // GET读取设置
    if (request.method === 'GET') {
        const settings = await getOthersConfig(db, env)

        // 敏感字段只返回“已设置”标记，不回传明文
        if (settings.cloudflareApiToken?.CF_API_KEY) {
            settings.cloudflareApiToken.CF_API_KEY = '';
            settings.cloudflareApiToken._hasApiKey = true;
        }
        if (settings.webDAV?.password) {
            settings.webDAV.password = '';
            settings.webDAV._hasPassword = true;
        }
        if (settings.webDAV?.internalToken) {
            settings.webDAV.internalToken = '';
            settings.webDAV._hasInternalToken = true;
        }

        return new Response(JSON.stringify(settings), {
            headers: {
                'content-type': 'application/json',
            },
        })
    }

    // POST保存设置
    if (request.method === 'POST') {
        const body = await request.json()
        const settings = body

        // WebDAV internal token 管理
        const webDAV = settings.webDAV || {};
        settings.webDAV = webDAV;
        const oldSettings = await getOthersConfig(db, env);
        const wasEnabled = oldSettings.webDAV?.enabled;
        const isEnabled = webDAV.enabled;

        // 兼容前端回传掩码字段：空值表示“不修改”，保留旧值
        if (!webDAV.password && oldSettings.webDAV?.password) {
            webDAV.password = oldSettings.webDAV.password;
        }
        if (!webDAV.internalToken && oldSettings.webDAV?.internalToken) {
            webDAV.internalToken = oldSettings.webDAV.internalToken;
            webDAV.internalTokenId = oldSettings.webDAV.internalTokenId;
        }
        delete webDAV._hasPassword;
        delete webDAV._hasInternalToken;

        if (settings.cloudflareApiToken) {
            if (!settings.cloudflareApiToken.CF_API_KEY && oldSettings.cloudflareApiToken?.CF_API_KEY) {
                settings.cloudflareApiToken.CF_API_KEY = oldSettings.cloudflareApiToken.CF_API_KEY;
            }
            delete settings.cloudflareApiToken._hasApiKey;
        }

        if (isEnabled && !webDAV.internalToken) {
            // 启用 WebDAV 且没有 token，创建一个 internal 类型的 API Token
            const tokenResult = await createApiToken(
                db,
                'WebDAV Internal Token',
                ['list', 'upload', 'delete'],
                'system',
                null,   // 不过期
                false,  // 不自动删除
                'internal'
            );
            settings.webDAV.internalToken = tokenResult.token;
            settings.webDAV.internalTokenId = tokenResult.id;
        } else if (!isEnabled && oldSettings.webDAV?.internalTokenId) {
            // 禁用 WebDAV，删除 internal token
            await deleteApiToken(db, oldSettings.webDAV.internalTokenId);
            settings.webDAV.internalToken = '';
            settings.webDAV.internalTokenId = '';
        }

        // 写入数据库
        await db.put('manage@sysConfig@others', JSON.stringify(settings))

        // 响应同样不回传明文密钥
        const responseSettings = JSON.parse(JSON.stringify(settings));
        if (responseSettings.cloudflareApiToken?.CF_API_KEY) {
            responseSettings.cloudflareApiToken.CF_API_KEY = '';
            responseSettings.cloudflareApiToken._hasApiKey = true;
        }
        if (responseSettings.webDAV?.password) {
            responseSettings.webDAV.password = '';
            responseSettings.webDAV._hasPassword = true;
        }
        if (responseSettings.webDAV?.internalToken) {
            responseSettings.webDAV.internalToken = '';
            responseSettings.webDAV._hasInternalToken = true;
        }

        return new Response(JSON.stringify(responseSettings), {
            headers: {
                'content-type': 'application/json',
            },
        })
    }

}

export async function getOthersConfig(db, env) {
    const settings = {}
    // 读取数据库中的设置
    const settingsStr = await db.get('manage@sysConfig@others')
    const settingsKV = settingsStr ? JSON.parse(settingsStr) : {}

    

    // CloudFlare API Token
    const kvCloudflareApiToken = settingsKV.cloudflareApiToken || {}
    settings.cloudflareApiToken = {
        CF_ZONE_ID: kvCloudflareApiToken.CF_ZONE_ID || env.CF_ZONE_ID,
        CF_EMAIL: kvCloudflareApiToken.CF_EMAIL || env.CF_EMAIL,
        CF_API_KEY: kvCloudflareApiToken.CF_API_KEY || env.CF_API_KEY,
        fixed: false,
    }

    // WebDAV
    const kvWebDAV = settingsKV.webDAV || {}
    settings.webDAV = {
        enabled: kvWebDAV.enabled ?? false,
        username: kvWebDAV.username || '',
        password: kvWebDAV.password || '',
        uploadChannel: kvWebDAV.uploadChannel || '',
        channelName: kvWebDAV.channelName || '',
        internalToken: kvWebDAV.internalToken || '',
        internalTokenId: kvWebDAV.internalTokenId || '',
        fixed: false,
    }

    // 公开浏览
    const kvPublicBrowse = settingsKV.publicBrowse || {}
    settings.publicBrowse = {
        enabled: kvPublicBrowse.enabled ?? false,
        allowedDir: kvPublicBrowse.allowedDir || '',
        fixed: false,
    }


    return settings;
}