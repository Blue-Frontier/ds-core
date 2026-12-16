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
let defaultCAsInstalled = false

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

/**
 * 把合并后的信任锚设为进程默认 CA。
 *
 * 不能给每个连接单独传 ca：Node 只要看到 options.ca 就会为这条连接新建一个
 * SecureContext，200 多个根证书约 1.2 MB 原生内存。长连接/连接池里每条新连接都
 * 带一份，V8 又感知不到这些原生内存，进程常驻内存会被推高到 GB 级。
 * 设为默认后所有连接共用默认 SecureContext。
 *
 * Node < 24.2 没有 setDefaultCACertificates，也不支持读取系统证书库，保持原行为。
 */
function installDefaultTrustedCAs () {
  if (defaultCAsInstalled) {
    return true
  }
  if (typeof tls.setDefaultCACertificates !== 'function') {
    return false
  }
  try {
    tls.setDefaultCACertificates(getTrustedCAs())
    defaultCAsInstalled = true
    return true
  } catch (e) {
    log.warn('设置默认信任锚失败，回退为逐连接传入 ca:', e.message)
    return false
  }
}

/**
 * 确保 TLS 连接使用「内置根 + 系统库」：显式 ca 原样保留；缺省时优先装成
 * 进程默认 CA，只有当前 Node 不支持 setDefaultCACertificates 才退回逐连接 ca。
 * Node 的 Agent 合并会让 Agent 选项覆盖请求选项，所以不能把 ca 写进 Agent 的
 * options，也不能覆盖请求显式指定的 ca。
 */
function ensureTrustedCAs (options) {
  if (options && options.ca == null && !installDefaultTrustedCAs()) {
    options.ca = getTrustedCAs()
  }
  return options
}

module.exports = { getTrustedCAs, ensureTrustedCAs }
