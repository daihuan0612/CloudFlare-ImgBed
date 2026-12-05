/**
 * 数据库适配器
 * 提供统一的接口，可以在KV和D1之间切换
 */

import { D1Database } from './d1Database.js';

// Cloudflare KV 的 metadata 上限是 1024 字节。超过上限时 kv.put 会失败，
// 但上传渠道仍可能继续写索引，形成“列表有文件、打开 404”的幽灵记录。
// 这里只对 KV 适配器做兜底：优先丢弃非必要字段，保证核心文件记录能落库。
const KV_METADATA_MAX_BYTES = 1000;

function getMetadataByteLength(metadata) {
    try {
        return new TextEncoder().encode(JSON.stringify(metadata)).length;
    } catch {
        return Number.POSITIVE_INFINITY;
    }
}

function fitKvMetadata(metadata) {
    if (!metadata || typeof metadata !== 'object' || Array.isArray(metadata)) {
        return metadata;
    }

    const originalSize = getMetadataByteLength(metadata);
    const fitted = { ...metadata };

    // 只丢「纯展示」字段。Label / ListType / Directory / Channel / ChannelName / TgFileId
    // 属于安全与一致性语义，绝不能裁：
    //   - Label 没了，fileTools.returnWithCheck 就不再判 adult，被屏蔽的图会直接对外可见；
    //   - ChannelName 没了，索引里的渠道容量统计会失真。
    const optionalFields = [
        'UploadAddress',
        'UploadIP',
        'Tags',
        'Width',
        'Height',
        'FileSizeBytes',
    ];

    // 先丢非必要字段；FileName / FileType / ListType / Directory / Label / Channel 等保留。
    for (const field of optionalFields) {
        if (getMetadataByteLength(fitted) <= KV_METADATA_MAX_BYTES) break;
        delete fitted[field];
    }

    const protectedFields = new Set([
        'Label', 'ListType', 'Directory', 'Channel', 'ChannelName', 'FileType', 'FileName',
    ]);

    // 仍然超限时，缩短长字符串（主要防御异常长的文件名/地址），但保留前 128 字符。
    for (const key of Object.keys(fitted)) {
        if (getMetadataByteLength(fitted) <= KV_METADATA_MAX_BYTES) break;
        if (protectedFields.has(key)) continue;
        if (typeof fitted[key] === 'string' && fitted[key].length > 128) {
            fitted[key] = fitted[key].slice(0, 128);
        }
    }

    const fittedSize = getMetadataByteLength(fitted);
    if (fittedSize < originalSize) {
        console.warn(`KV metadata trimmed from ${originalSize} to ${fittedSize} bytes`);
    }

    return fitted;
}

/**
 * 创建数据库适配器
 * @param {Object} env - 环境变量
 * @returns {Object} 数据库适配器实例
 */
export function createDatabaseAdapter(env) {
    // 检查是否配置了数据库
    if (env.img_url && typeof env.img_url.get === 'function') {
        // 使用KV存储
        return new KVAdapter(env.img_url);
    } else if (env.img_d1 && typeof env.img_d1.prepare === 'function') {
        // 使用D1数据库
        return new D1Database(env.img_d1);
    } else {
        console.error('No database configured. Please configure either KV (env.img_url) or D1 (env.img_d1).');
        return null;
    }
}

/**
 * KV适配器类
 * 保持与原有KV接口的兼容性
 */
class KVAdapter {
    constructor(kv) {
        this.kv = kv;
    }

    // 直接代理到KV的方法
    async put(key, value, options) {
        options = options || {};
        if (options.metadata && typeof options.metadata === 'object') {
            options = {
                ...options,
                metadata: fitKvMetadata(options.metadata),
            };
        }
        return await this.kv.put(key, value, options);
    }

    async get(key, options) {
        options = options || {};
        return await this.kv.get(key, options);
    }

    async getWithMetadata(key, options) {
        options = options || {};
        return await this.kv.getWithMetadata(key, options);
    }

    async delete(key, options) {
        options = options || {};
        return await this.kv.delete(key, options);
    }

    async list(options) {
        options = options || {};
        return await this.kv.list(options);
    }

    // 为了兼容性，添加一些别名方法
    async putFile(fileId, value, options) {
        return await this.put(fileId, value, options);
    }

    async getFile(fileId, options) {
        const result = await this.getWithMetadata(fileId, options);
        return result;
    }

    async getFileWithMetadata(fileId, options) {
        return await this.getWithMetadata(fileId, options);
    }

    async deleteFile(fileId, options) {
        return await this.delete(fileId, options);
    }

    async listFiles(options) {
        return await this.list(options);
    }

    async putSetting(key, value, options) {
        return await this.put(key, value, options);
    }

    async getSetting(key, options) {
        return await this.get(key, options);
    }

    async deleteSetting(key, options) {
        return await this.delete(key, options);
    }

    async listSettings(options) {
        return await this.list(options);
    }

    async putIndexOperation(operationId, operation, options) {
        const key = 'manage@index@operation_' + operationId;
        return await this.put(key, JSON.stringify(operation), options);
    }

    async getIndexOperation(operationId, options) {
        const key = 'manage@index@operation_' + operationId;
        const result = await this.get(key, options);
        return result ? JSON.parse(result) : null;
    }

    async deleteIndexOperation(operationId, options) {
        const key = 'manage@index@operation_' + operationId;
        return await this.delete(key, options);
    }

    async listIndexOperations(options) {
        const listOptions = Object.assign({}, options, {
            prefix: 'manage@index@operation_'
        });
        const result = await this.list(listOptions);
        
        // 转换格式以匹配D1Database的返回格式
        const operations = [];
        for (const item of result.keys) {
            const operationData = await this.get(item.name);
            if (operationData) {
                const operation = JSON.parse(operationData);
                operations.push({
                    id: item.name.replace('manage@index@operation_', ''),
                    type: operation.type,
                    timestamp: operation.timestamp,
                    data: operation.data,
                    processed: false // KV中没有这个字段，默认为false
                });
            }
        }
        
        return operations;
    }
}

/**
 * 获取数据库实例的便捷函数
 * 这个函数可以在整个应用中使用，确保一致的数据库访问
 * @param {Object} env - 环境变量
 * @returns {Object} 数据库实例
 */
export function getDatabase(env) {
    var adapter = createDatabaseAdapter(env);
    if (!adapter) {
        throw new Error('Database not configured. Please configure D1 database (env.img_d1) or KV storage (env.img_url).');
    }
    return adapter;
}

/**
 * 检查数据库配置
 * @param {Object} env - 环境变量
 * @returns {Object} 配置信息
 */
export function checkDatabaseConfig(env) {
    var hasD1 = env.img_d1 && typeof env.img_d1.prepare === 'function';
    var hasKV = env.img_url && typeof env.img_url.get === 'function';

    return {
        hasD1: hasD1,
        hasKV: hasKV,
        usingD1: hasD1,
        usingKV: !hasD1 && hasKV,
        configured: hasD1 || hasKV
    };
}
