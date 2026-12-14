// 上游证书校验使用的 CA 列表：Node 内置根证书 + 系统证书库。
//
// 为什么需要合并：不少站点只发送叶子证书，中间证书要靠系统库补齐；Node 的
// 内置根证书集不读取系统库，于是报 UNABLE_TO_VERIFY_LEAF_SIGNATURE，并提示
// `try running Node.js with --use-system-ca`。GUI 主进程可以用 Chromium 的
// `use-system-ca` 开关，但 forked 的代理子进程不保证继承该开关，因此这里显式
// 合并，作为唯一的校验来源。
//
// `tls.getCACertificates` 需要 Node >= 24.2；旧版本没有该 API 时回退为只使用
// 内置根证书（与改动前一致），不阻断启动。
const tls = require('node:tls')
const log = require('../../../utils/util.log.server')

let cache = null

function getTrustedCAs () {
  if (cache != null) {
    return cache
  }
  const list = [...tls.rootCertificates]
  if (typeof tls.getCACertificates === 'function') {
    try {
      for (const pem of tls.getCACertificates('system')) {
        if (!list.includes(pem)) {
          list.push(pem)
        }
      }
    } catch (e) {
      log.warn('读取系统证书库失败，仅使用 Node 内置根证书:', e.message)
    }
  }
  cache = list
  return cache
}

module.exports = { getTrustedCAs }

/**
 * 给 tls.connect 的选项补信任锚：显式 ca 原样保留，缺省才补「内置根 + 系统库」。
 * Node 的 Agent 合并会让 Agent 选项覆盖请求选项，所以只能在建连前按缺省补，
 * 不能把 ca 写进 Agent 的 options。
 */
function ensureTrustedCAs (options) {
  if (options && options.ca == null) {
    options.ca = getTrustedCAs()
  }
  return options
}

module.exports = { getTrustedCAs, ensureTrustedCAs }
