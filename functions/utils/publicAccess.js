// 明确不允许公开的目录。
// 即使 publicBrowse.allowedDir 配错（例如误填了 * 或把备份目录加进去），
// 这些目录也永远不会通过 /file 直链或公开列表暴露。
export const PROTECTED_PRIVATE_DIRS = ['导航站备份'];

// 目录名里带这些词的，按备份处理：以后新增“XX备份”目录不需要再改代码。
// 如果确实有普通目录叫“备份xxx”且需要外链，改名或把该目录从这条规则里排除。
const PROTECTED_PRIVATE_KEYWORDS = ['备份', 'backup'];

export function isProtectedPrivateDir(dir) {
    const normalized = String(dir || '').replace(/^\/+|\/+$/g, '');
    if (!normalized) return false;

    if (PROTECTED_PRIVATE_DIRS.some(name =>
        normalized === name || normalized.startsWith(name + '/')
    )) {
        return true;
    }

    return normalized.split('/').some(segment => {
        const lower = segment.toLowerCase();
        return PROTECTED_PRIVATE_KEYWORDS.some(keyword =>
            lower.includes(keyword.toLowerCase())
        );
    });
}
