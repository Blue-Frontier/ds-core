const HttpsAgentOrigin = require('agentkeepalive').HttpsAgent
const { ensureTrustedCAs } = require('./trusted-ca')

module.exports = class HttpsAgent extends HttpsAgentOrigin {
  // Hacky
  getName (option) {
    let name = HttpsAgentOrigin.prototype.getName.call(this, option)
    name += ':'
    if (option.customSocketId) {
      name += option.customSocketId
    }
    return name
  }

  /**
   * 上游校验的信任锚：请求/规则显式给了 ca 就用它；否则补一份「内置根 + 系统库」。
   *
   * 不能把 ca 写进 Agent 的 options：Node 的 Agent 合并顺序是「请求选项在前、
   * Agent 选项在后」，写死会把请求级的 ca 覆盖掉。只能在 createConnection 里
   * 按「缺省才补」处理。
   */
  createConnection (options, callback) {
    ensureTrustedCAs(options)
    return super.createConnection(options, callback)
  }
}
