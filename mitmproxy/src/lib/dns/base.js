const { LRUCache } = require('lru-cache')
const log = require('../../utils/util.log.server')
const matchUtil = require('../../utils/util.match')
const { isIPv6 } = require('./util.ip')
const svcbUtil = require('./util.svcb')
const { DynamicChoice } = require('../choice/index')
const os = require('node:os')

// 启动时检测系统是否有 IPv6 网络能力（遍历本机网卡），无则过滤所有 IPv6 DNS 结果
// 注意：忽略 fe80::/10 本地链路地址，它们不代表实际上游 IPv6 连通性
let ipv6Unavailable = (() => {
  const nets = os.networkInterfaces()
  for (const name of Object.keys(nets)) {
    for (const info of nets[name]) {
      if (!info.internal && info.family === 'IPv6' && !info.address.startsWith('fe80:')) {
        return false
      }
    }
  }
  log.info('未检测到可用的 IPv6 网络接口，将过滤所有 IPv6 DNS 解析结果')
  return true
})()

// 运行时兜底：累计 3 次 IPv6 ENETUNREACH 后，认为上游 IPv6 不可达
// （接口存在但无出站路由的场景，如手机热点；此时启动期检测发现不了问题，只能靠运行期累计）
let ipv6ErrCount = 0
function reportIPv6Error (ip) {
  if (!isIPv6(ip) || ipv6Unavailable) return
  ipv6ErrCount++
  if (ipv6ErrCount >= 3) {
    ipv6Unavailable = true
    log.warn(`IPv6 地址 ${ip} 多次不可达（ENETUNREACH），已自动禁用 IPv6 DNS 解析`)
  }
}

function mapToList (ipMap) {
  const ipList = []
  for (const key in ipMap) {
    const value = ipMap[key]
    // 真值即生效：true、非空字符串、对象（常用于顺带写 desc）都算启用；
    // false / null / 0 / 'false' / '0' 视为未启用
    if (value && value !== 'false' && value !== '0') {
      ipList.push(key)
    }
  }
  return ipList
}

const defaultCacheSize = 1024
// 过期答案仍可先返回并后台刷新的时间窗（24 小时）
const STALE_WINDOW = 24 * 60 * 60 * 1000

// 取 A/AAAA 应答中的最小 TTL（毫秒）。缺失、非数字或为 0 时返回 0，
// 按「无 TTL」处理：保持原先永不过期的缓存行为（TTL=0 的记录本身也不可缓存，
// 直接当作永不过期比每次丢弃更符合内核原有语义）
function minAnswerTtlMs (answers) {
  let min = null
  for (const item of answers) {
    const ttl = Number(item.ttl)
    if (!Number.isFinite(ttl) || ttl <= 0) {
      return 0
    }
    if (min == null || ttl < min) {
      min = ttl
    }
  }
  if (min == null) {
    return 0
  }
  return min * 1000
}

// ECH（Encrypted Client Hello）相关默认值
const defaultEchCacheSize = 512 // ECH配置缓存的最大条数
const defaultEchEmptyTtl = 10 * 60 * 1000 // DNS未下发ech参数时的缓存时间(ms)
const defaultEchMinTtl = 60 * 1000 // DNS未给出TTL时的默认缓存时间(ms)
const defaultEchMaxTtl = 60 * 60 * 1000 // 最大缓存时间(ms)
const ECH_QUERY_TIMEOUT = 8000 // 查询HTTPS记录的超时时间(ms)
const ECH_MAX_ALIAS_DEPTH = 3 // HTTPS记录中 AliasMode(priority=0) 的最大跟随层数

class IpCache extends DynamicChoice {
  constructor (hostname) {
    super(hostname)
    this.lookupCount = 0
    // TTL 为 0 表示没有 TTL（永不过期），fetchedAt 用于计算年龄
    this.ttl = 0
    this.fetchedAt = Date.now()
  }

  /**
   * 设置新的ipList
   *
   * @param newBackupList
   * @param ttl 本次答案的 TTL（毫秒）；不传时保留原 TTL（例如 doRank 内部重排）
   */
  setBackupList (newBackupList, ttl) {
    super.setBackupList(newBackupList)
    this.lookupCount++
    if (ttl !== undefined) {
      const value = Number(ttl)
      this.ttl = Number.isFinite(value) && value > 0 ? value : 0
      this.fetchedAt = Date.now()
    }
  }

  /**
   * 当前缓存条目的新鲜度：fresh（可用）/ stale（过期但在窗口内，可先返回再后台刷新）/ expired（超窗）
   */
  getCacheState (now = Date.now()) {
    if (!(this.ttl > 0)) {
      return 'fresh'
    }
    const age = now - this.fetchedAt
    if (age < this.ttl) {
      return 'fresh'
    }
    if (age < this.ttl + STALE_WINDOW) {
      return 'stale'
    }
    return 'expired'
  }
}

module.exports = class BaseDNS {
  constructor (dnsServer, dnsFamily, dnsName, dnsType, cacheSize, preSetIpList) {
    this.dnsName = dnsName
    this.dnsType = dnsType
    this.preSetIpList = preSetIpList

    this.cache = new LRUCache({
      maxSize: (cacheSize > 0 ? cacheSize : defaultCacheSize),
      sizeCalculation: () => {
        return 1
      },
    })
    // 后台刷新单飞表：hostname -> token；token 用于避免旧刷新误删新刷新的登记
    this.refreshing = new Map()
    // 清缓存时递增，在途查询/刷新若发现 generation 变化则丢弃结果，避免旧网络答案回写
    this.cacheGen = 0

    // ECH 相关（RFC 9848：通过DNS的HTTPS(65)记录中的 ech 参数来启用ECH）
    this.echConfig = null
    this.echCache = null
    this.echPendingMap = new Map()
    this.echStat = {
      query: 0,
      hit: 0,
      error: 0,
    }

    if (!dnsServer) {
      return
    }
    this.dnsServer = dnsServer
    this.dnsFamily = Number.parseInt(dnsFamily) || (isIPv6(dnsServer) ? 6 : 4)
    this.dnsFamily = this.dnsFamily === 6 ? 6 : 4 // 避免值错误
  }

  count (hostname, ip, isError = true) {
    const ipCache = this.cache.get(hostname)
    if (ipCache) {
      ipCache.doCount(ip, isError)
    }
  }

  /**
   * 初始化ECH支持，由 `dns/index.js` 在创建DNS实例后调用
   *
   * @param options.enabled 是否启用ECH（查询DNS的HTTPS记录）
   * @param options.cacheSize ECH配置缓存的最大条数
   * @param options.emptyTtl DNS未下发ech参数时的缓存时间(ms)
   * @param options.minTtl DNS未给出TTL时的默认缓存时间(ms)
   * @param options.maxTtl 最大缓存时间(ms)
   */
  initEch (options = {}) {
    this.echConfig = {
      enabled: options.enabled !== false,
      emptyTtl: options.emptyTtl > 0 ? options.emptyTtl : defaultEchEmptyTtl,
      minTtl: options.minTtl > 0 ? options.minTtl : defaultEchMinTtl,
      maxTtl: options.maxTtl > 0 ? options.maxTtl : defaultEchMaxTtl,
    }
    if (this.echCache == null) {
      this.echCache = new LRUCache({
        max: options.cacheSize > 0 ? options.cacheSize : defaultEchCacheSize,
      })
    }
  }

  /**
   * 该DNS服务是否支持获取ECH参数（需要支持 HTTPS(65) 记录的查询，且已启用ECH）
   */
  get echEnabled () {
    return this.echConfig != null && this.echConfig.enabled && typeof this._svcbQueryPromise === 'function'
  }

  /**
   * 获取该域名由DNS下发的 ECH 参数（RFC 9848）
   *
   * @returns {Promise<null|object>} 形如 `{ echConfigList, publicName, config, configs, ttl, dnsName, dnsType }`
   */
  async lookupEch (hostname, options = {}) {
    if (!this.echEnabled) {
      return null
    }

    const cached = this.echCache.get(hostname)
    if (cached !== undefined) {
      this.echStat.hit++
      if (cached === false) {
        log.debug(`[ECH][DNS-over-${this.dnsType} '${this.dnsName}'] 命中缓存（该域名未下发ech参数）: ${hostname}`)
        return null
      }
      log.debug(`[ECH][DNS-over-${this.dnsType} '${this.dnsName}'] 命中缓存: ${hostname} ➜ public_name: ${cached.publicName}`)
      return cached
    }

    // 同一个域名的并发查询合并为一次
    const pending = this.echPendingMap.get(hostname)
    if (pending != null) {
      return await pending
    }

    const promise = this._lookupEch(hostname, 0, options).finally(() => {
      this.echPendingMap.delete(hostname)
    })
    this.echPendingMap.set(hostname, promise)
    return await promise
  }

  async _lookupEch (hostname, depth, options = {}) {
    const start = Date.now()
    this.echStat.query++

    let response
    try {
      response = await this._doSvcbQuery(hostname, 'HTTPS', start)
    } catch (e) {
      this.echStat.error++
      log.warn(`[ECH][DNS-over-${this.dnsType} '${this.dnsName}'] 查询HTTPS记录失败: ${hostname}, error: ${e.message}`)
      return null
    }

    const parsed = this._parseEchResponse(hostname, response, start)

    // 处理 AliasMode（priority=0）：继续查询其指向的域名
    if (parsed != null && parsed.alias != null && depth < ECH_MAX_ALIAS_DEPTH) {
      log.info(`[ECH][DNS-over-${this.dnsType} '${this.dnsName}'] ${hostname} 的HTTPS记录为AliasMode，跟随查询: ${parsed.alias}`)
      return await this._lookupEch(parsed.alias, depth + 1, options)
    }

    if (parsed == null || parsed.echConfigList == null) {
      // 缓存「该域名未下发ech参数」，避免每次请求都查询一次
      this.echCache.set(hostname, false, { ttl: this.echConfig.emptyTtl })
      return null
    }

    const ttl = Math.min(Math.max((parsed.recordTtl || 0) * 1000, this.echConfig.minTtl), this.echConfig.maxTtl)
    const result = {
      echConfigList: parsed.echConfigList,
      configs: parsed.configs,
      config: parsed.config,
      publicName: parsed.config.publicName,
      priority: parsed.priority,
      target: parsed.target,
      ipv4hint: parsed.ipv4hint,
      ipv6hint: parsed.ipv6hint,
      alpn: parsed.alpn,
      ttl,
      expireAt: Date.now() + ttl,
      dnsName: this.dnsName,
      dnsType: this.dnsType,
    }

    this.echCache.set(hostname, result, { ttl })
    log.info(`[ECH][DNS-over-${this.dnsType} '${this.dnsName}'] 获取到该域名的ECH参数： ${hostname} ➜ public_name: ${result.publicName}, kem: ${result.config.kem}, ech: ${result.echConfigList.length} bytes, ttl: ${parsed.recordTtl}s`)

    return result
  }

  /**
   * 从 HTTPS(65) 记录的响应中解析出 ech 参数
   */
  _parseEchResponse (hostname, response, start) {
    const cost = Date.now() - (start == null ? Date.now() : start)

    if (response == null || response.answers == null || response.answers.length === 0) {
      log.info(`[ECH][DNS-over-${this.dnsType} '${this.dnsName}'] 该域名未下发HTTPS记录: ${hostname}, cost: ${cost} ms`)
      return null
    }

    const records = response.answers.filter(item => item.data != null && svcbUtil.isSvcType(item.type))
    if (records.length === 0) {
      log.info(`[ECH][DNS-over-${this.dnsType} '${this.dnsName}'] 该域名未下发HTTPS记录: ${hostname}, cost: ${cost} ms`)
      return null
    }

    // AliasMode：priority=0 且 target 不是根域名，需要继续查询target
    const aliasRecord = records.find(item => item.data.priority === 0 && item.data.target && item.data.target !== '.')
    if (aliasRecord != null) {
      return {
        alias: aliasRecord.data.target,
      }
    }

    // ServiceMode：按priority升序，取第一个下发了ech参数的记录（RFC 9460 §3.1）
    const serviceRecords = records
      .filter(item => item.data.priority > 0)
      .sort((a, b) => a.data.priority - b.data.priority)

    const record = serviceRecords.find(item => item.data.ech != null && item.data.ech.length > 0)
    if (record == null) {
      log.info(`[ECH][DNS-over-${this.dnsType} '${this.dnsName}'] 该域名的HTTPS记录未下发ech参数: ${hostname}, cost: ${cost} ms`)
      return null
    }

    const echConfigList = record.data.ech
    const config = svcbUtil.pickEchConfig(echConfigList)
    if (config == null) {
      log.warn(`[ECH][DNS-over-${this.dnsType} '${this.dnsName}'] 该域名的ECH参数无法使用: ${hostname}, ech: ${echConfigList.toString('base64')}`)
      return null
    }

    return {
      echConfigList,
      configs: svcbUtil.parseEchConfigList(echConfigList),
      config,
      priority: record.data.priority,
      target: record.data.target,
      ipv4hint: record.data.paramMap.ipv4hint,
      ipv6hint: record.data.paramMap.ipv6hint,
      alpn: record.data.paramMap.alpn,
      recordTtl: record.ttl,
      cost,
    }
  }

  /**
   * 查询 HTTPS(65) 记录，带超时控制
   */
  _doSvcbQuery (hostname, type = 'HTTPS', start) {
    if (start == null) {
      start = Date.now()
    }

    return new Promise((resolve, reject) => {
      let isOver = false
      const timeoutId = setTimeout(() => {
        if (!isOver) {
          isOver = true
          log.error(`[ECH][DNS-over-${this.dnsType} '${this.dnsName}'] DNS查询超时, hostname: ${hostname}, type: ${type}, dnsServer: ${this.dnsServer}${this.dnsServerPort ? `:${this.dnsServerPort}` : ''}, cost: ${Date.now() - start} ms`)
          reject(new Error('DNS查询超时'))
        }
      }, ECH_QUERY_TIMEOUT)

      try {
        this._svcbQueryPromise(hostname, type)
          .then((response) => {
            isOver = true
            clearTimeout(timeoutId)
            resolve(response)
          })
          .catch((e) => {
            isOver = true
            clearTimeout(timeoutId)
            reject(e)
          })
      } catch (e) {
        isOver = true
        clearTimeout(timeoutId)
        reject(e)
      }
    })
  }

  /**
   * 清空 IP 缓存（例如网络切换后旧答案不再可信时调用）。
   * 递增 generation 会让清空之前发起、尚未完成的查询与后台刷新结果在回写时被丢弃。
   */
  clearCache () {
    this.cache.clear()
    this.cacheGen++
    // 不清空 refreshing：在途刷新由自身的 generation 比对丢弃结果，再由 finally 按 token 清理
  }

  /**
   * 命中缓存时的返回逻辑（保留 ipChecker 语义）
   */
  _selectCached (hostname, ipCache, options) {
    const ip = ipCache.value
    if (ip == null) {
      log.info(`[DNS-over-${this.dnsType} '${this.dnsName}'] 未获取到IP地址缓存: ${hostname}`)
      return null
    }
    if (options.ipChecker) {
      if (options.ipChecker(ip)) {
        ipCache.doCount(ip, false)
        log.info(`[DNS-over-${this.dnsType} '${this.dnsName}'] 获取IP地址缓存: ${hostname} -> ${ip}（测试通过）`)
        return ip
      } else {
        log.info(`[DNS-over-${this.dnsType} '${this.dnsName}'] 获取IP地址缓存: ${hostname} -> ${ip}（测试不通过）-> ${hostname}`)
        return hostname
      }
    } else {
      log.info(`[DNS-over-${this.dnsType} '${this.dnsName}'] 获取IP地址缓存: ${hostname} -> ${ip}`)
      return ip
    }
  }

  /**
   * 把一次查询结果写入缓存并按 ipChecker 选出最终 IP。
   * 若查询期间缓存被清空（generation 变化），只把结果用于本次请求，不回写缓存。
   */
  _applyLookupResult (hostname, ipCache, result, options, gen, cost) {
    const ipList = result.ipList.slice()
    ipList.push(hostname) // 把原域名加入到统计里去

    let target = ipCache
    if (this.cacheGen === gen) {
      target.setBackupList(ipList, result.ttl)
    } else {
      // 查询期间发生过 clearCache：丢弃回写，避免旧网络结果污染新缓存
      log.info(`[DNS-over-${this.dnsType} '${this.dnsName}'] 查询期间缓存已重置，本次结果不回写: ${hostname}`)
      target = new IpCache(hostname)
      target.setBackupList(ipList, result.ttl)
    }

    const ip = target.value
    log.info(`[DNS-over-${this.dnsType} '${this.dnsName}'] ${hostname} ➜ ${ip} (${cost} ms), ipList: ${JSON.stringify(ipList)}, ttl: ${result.ttl} ms, ipCache:`, JSON.stringify(target))

    if (options.ipChecker) {
      if (ip != null && ip !== hostname && options.ipChecker(ip)) {
        return ip
      }

      for (const item of ipList) {
        if (item !== hostname && options.ipChecker(item)) {
          return item
        }
      }
    }

    return ip != null ? ip : hostname
  }

  /**
   * 后台刷新过期但仍在 stale 窗口内的缓存。同一 host 单飞；结果只写入仍属于同一 generation 的缓存。
   */
  _startRefresh (hostname, options) {
    if (this.refreshing.has(hostname)) {
      return false
    }
    const token = { gen: this.cacheGen }
    this.refreshing.set(hostname, token)

    const refreshOptions = {
      family: options.family,
      ignorePreSetIpList: options.ignorePreSetIpList,
    }
    const start = Date.now()
    this._queryIpList(hostname, refreshOptions).then((result) => {
      if (token.gen !== this.cacheGen) {
        log.info(`[DNS-over-${this.dnsType} '${this.dnsName}'] 后台刷新结果已过期（缓存曾重置），丢弃: ${hostname}`)
        return
      }
      if (result.failed) {
        log.warn(`[DNS-over-${this.dnsType} '${this.dnsName}'] 后台刷新失败，继续使用旧缓存: ${hostname}`)
        return
      }
      if (result.ipList.length === 0) {
        log.info(`[DNS-over-${this.dnsType} '${this.dnsName}'] 后台刷新没有返回地址，继续使用旧缓存: ${hostname}`)
        return
      }

      const ipList = result.ipList.slice()
      ipList.push(hostname)
      let target = this.cache.get(hostname)
      if (target == null) {
        target = new IpCache(hostname)
        this.cache.set(hostname, target)
      }
      target.setBackupList(ipList, result.ttl)
      log.info(`[DNS-over-${this.dnsType} '${this.dnsName}'] 后台刷新完成: ${hostname} -> ${target.value} (${Date.now() - start} ms), ttl: ${result.ttl} ms, ipList: ${JSON.stringify(ipList)}`)
    }).catch((error) => {
      log.warn(`[DNS-over-${this.dnsType} '${this.dnsName}'] 后台刷新异常，继续使用旧缓存: ${hostname}, error:`, error)
    }).finally(() => {
      if (this.refreshing.get(hostname) === token) {
        this.refreshing.delete(hostname)
      }
    })
    return true
  }

  async lookup (hostname, options = {}) {
    try {
      let ipCache = this.cache.get(hostname)
      // ECH域名：IP地址缓存退化成「域名兜底项」时（此前解析出的真实IP都被判定失败），先重置失败计数重新使用真实IP；
      // 缓存里从未解析出真实IP时，清除缓存重新解析一次。
      // 否则下游会把域名交给系统DNS解析（可能被投毒或阻断），表现为一直连接超时（ECH域名尤其致命：必须用真实IP才能完成ECH握手）
      if (ipCache != null && options.resetOnHostnameFallback === true && ipCache.value === hostname) {
        const reset = ipCache.resetChoice(hostname)
        log.info(`[DNS-over-${this.dnsType} '${this.dnsName}'] IP地址缓存已退化为域名兜底项${reset ? `，重置失败计数后重新使用真实IP: ${ipCache.value}` : '，缓存中没有真实IP，清除缓存重新解析'}: ${hostname}`)
        if (!reset) {
          this.cache.delete(hostname)
          ipCache = null
        }
      }

      if (ipCache != null && ipCache.value != null) {
        const state = ipCache.getCacheState()
        if (state === 'fresh') {
          return this._selectCached(hostname, ipCache, options)
        }
        if (state === 'stale') {
          // 过期但在 stale 窗口内：立即返回旧值，同时后台单飞刷新，避免首请求等待可能超时的查询
          this._startRefresh(hostname, options)
          return this._selectCached(hostname, ipCache, options)
        }
        // 超过 stale 窗口：同步查询；查询失败或没有新地址时退回旧缓存值，避免请求直接失败
        const gen = this.cacheGen
        const t = Date.now()
        const result = await this._queryIpList(hostname, options)
        if (result.failed || result.ipList.length === 0) {
          log.warn(`[DNS-over-${this.dnsType} '${this.dnsName}'] 缓存超过 stale 窗口且同步查询${result.failed ? '失败' : '没有返回地址'}，退回旧缓存: ${hostname} -> ${ipCache.value}`)
          return this._selectCached(hostname, ipCache, options)
        }
        return this._applyLookupResult(hostname, ipCache, result, options, gen, Date.now() - t)
      }

      if (ipCache == null) {
        ipCache = new IpCache(hostname)
        this.cache.set(hostname, ipCache)
        log.info(`[DNS-over-${this.dnsType} '${this.dnsName}'] 首次创建IP地址缓存区: ${hostname}`)
      } else {
        log.info(`[DNS-over-${this.dnsType} '${this.dnsName}'] 未获取到IP地址缓存: ${hostname}`)
      }

      const gen = this.cacheGen
      const t = Date.now()
      const result = await this._queryIpList(hostname, options)
      return this._applyLookupResult(hostname, ipCache, result, options, gen, Date.now() - t)
    } catch (error) {
      log.error(`[DNS-over-${this.dnsType} '${this.dnsName}'] cannot resolve hostname ${hostname}, error:`, error)
      return hostname
    }
  }

  /**
   * 执行一次解析（预设IP优先，否则走传输），返回规整后的 `{ ipList, ttl, failed }`。
   * ttl 单位为毫秒，0 表示无 TTL（永不过期）。
   */
  async _queryIpList (hostname, options = {}) {
    const result = await this._lookupWithMeta(hostname, options)
    let ipList = Array.isArray(result.ipList) ? result.ipList.slice() : []
    if (result.ipList != null && result.ipList.isPreSet === true) {
      ipList.isPreSet = true
    }
    // 本机无 IPv6 网络能力时过滤 IPv6 地址，避免 ENETUNREACH
    if (ipv6Unavailable) {
      ipList = ipList.filter(ip => !isIPv6(ip))
    }
    return {
      ipList,
      ttl: Number.isFinite(Number(result.ttl)) && Number(result.ttl) > 0 ? Number(result.ttl) : 0,
      failed: result.failed === true,
    }
  }

  /**
   * 保留给 SpeedTester 等调用方的兼容接口：只返回 IP 列表
   */
  async _lookupWithPreSetIpList (hostname, options = {}) {
    const result = await this._lookupWithMeta(hostname, options)
    return result.ipList
  }

  /**
   * 同 `_lookupWithPreSetIpList`，但额外返回 TTL 与是否查询失败
   */
  async _lookupWithMeta (hostname, options = {}) {
    // ECH域名强制忽略预设IP：预设IP往往是域名自身的源站IP，不支持ECH，会导致ECH握手失败
    if (this.preSetIpList && options.ignorePreSetIpList !== true) {
      // 获取当前域名的预设IP列表
      let hostnamePreSetIpList = matchUtil.matchHostname(this.preSetIpList, hostname, `matched preSetIpList(${this.dnsName})`)
      if (hostnamePreSetIpList && (hostnamePreSetIpList.length > 0 || hostnamePreSetIpList.length === undefined)) {
        if (hostnamePreSetIpList.length > 0) {
          hostnamePreSetIpList = hostnamePreSetIpList.slice() // 复制一份列表数据，避免配置数据被覆盖
        } else {
          hostnamePreSetIpList = mapToList(hostnamePreSetIpList)
        }

        if (hostnamePreSetIpList.length > 0) {
          hostnamePreSetIpList.isPreSet = true
          log.info(`[DNS-over-PreSet '${this.dnsName}'] 获取到该域名的预设IP列表： ${hostname} - ${JSON.stringify(hostnamePreSetIpList)}`)
          // 预设 IP 是配置而不是 DNS 应答，没有 TTL，保持永不过期
          return { ipList: hostnamePreSetIpList, ttl: 0, failed: false }
        }
      }
    }

    const result = await this._lookup(hostname, options)
    // 兼容子类（如 NAT64、PreSet）`_lookup` 仍返回 IP 数组的实现
    if (Array.isArray(result)) {
      return {
        ipList: result,
        ttl: Number(result.ttl) > 0 ? Number(result.ttl) : 0,
        failed: result.failed === true,
      }
    }
    const ttl = result != null ? Number(result.ttl) : 0
    return {
      ipList: result == null || result.ipList == null ? [] : result.ipList,
      ttl: Number.isFinite(ttl) && ttl > 0 ? ttl : 0,
      failed: result != null && result.failed === true,
    }
  }

  async _lookup (hostname, options = {}) {
    const start = Date.now()

    options.family = Number.parseInt(options.family) === 6 ? 6 : 4
    const type = options.family === 6 ? 'AAAA' : 'A'

    let response
    try {
      // 执行DNS查询
      log.debug(`[DNS-over-${this.dnsType} '${this.dnsName}'] query start: ${hostname}`)
      response = await this._doDnsQuery(hostname, type, start)
    } catch {
      // 异常日志在 _doDnsQuery已经打印过，这里就不再打印了
      return { ipList: [], ttl: 0, failed: true }
    }

    try {
      const cost = Date.now() - start
      log.debug(`[DNS-over-${this.dnsType} '${this.dnsName}'] query end: ${hostname}, cost: ${cost} ms, response:`, response)

      if (response == null || response.answers == null || response.answers.length == null || response.answers.length === 0) {
        log.warn(`[DNS-over-${this.dnsType} '${this.dnsName}'] 没有该域名的IPv${options.family}地址: ${hostname}, cost: ${cost} ms, response:`, response)
        return { ipList: [], ttl: 0 }
      }

      const records = response.answers.filter(item => item.type === type)
      const ret = records.map(item => item.data)
      // 从 A/AAAA 应答记录里取最小 TTL（底层 dns-packet / dns-over-http 解码后 answer.ttl 为秒）
      const ttl = minAnswerTtlMs(records)
      if (ret.length === 0) {
        log.info(`[DNS-over-${this.dnsType} '${this.dnsName}'] 没有该域名的IPv${options.family}地址: ${hostname}, cost: ${cost} ms`)
      } else {
        log.info(`[DNS-over-${this.dnsType} '${this.dnsName}'] 获取到该域名的IPv${options.family}地址： ${hostname} - ${JSON.stringify(ret)}, ttl: ${ttl} ms, cost: ${cost} ms`)
      }

      return { ipList: ret, ttl }
    } catch (e) {
      log.error(`[DNS-over-${this.dnsType} '${this.dnsName}'] 解读响应失败，response:`, response, ', error:', e)
      return { ipList: [], ttl: 0, failed: true }
    }
  }

  _doDnsQuery (hostname, type = 'A', start) {
    if (start == null) {
      start = Date.now()
    }

    return new Promise((resolve, reject) => {
      // 设置超时任务
      let isOver = false
      const timeout = 8000
      const timeoutId = setTimeout(() => {
        if (!isOver) {
          isOver = true
          log.error(`[DNS-over-${this.dnsType} '${this.dnsName}'] DNS查询超时, hostname: ${hostname}, sni: ${this.dnsServerName || '无'}, type: ${type}${this.dnsServer ? `, dnsServer: ${this.dnsServer}` : ''}${this.dnsServerPort ? `:${this.dnsServerPort}` : ''}, cost: ${Date.now() - start} ms`)
          reject(new Error('DNS查询超时'))
        }
      }, timeout)

      try {
        this._dnsQueryPromise(hostname, type)
          .then((response) => {
            isOver = true
            clearTimeout(timeoutId)
            resolve(response)
          })
          .catch((e) => {
            isOver = true
            clearTimeout(timeoutId)
            if (e.message === 'DNS查询超时') {
              log.error(`[DNS-over-${this.dnsType} '${this.dnsName}'] DNS查询超时. hostname: ${hostname}, sni: ${this.dnsServerName || '无'}, type: ${type}${this.dnsServer ? `, dnsServer: ${this.dnsServer}` : ''}${this.dnsServerPort ? `:${this.dnsServerPort}` : ''}, cost: ${Date.now() - start} ms`)
            } else {
              log.error(`[DNS-over-${this.dnsType} '${this.dnsName}'] DNS查询错误, hostname: ${hostname}, sni: ${this.dnsServerName || '无'}, type: ${type}${this.dnsServer ? `, dnsServer: ${this.dnsServer}` : ''}${this.dnsServerPort ? `:${this.dnsServerPort}` : ''}, cost: ${Date.now() - start} ms, error:`, e)
            }
            reject(e)
          })
      } catch (e) {
        isOver = true
        clearTimeout(timeoutId)
        log.error(`[DNS-over-${this.dnsType} '${this.dnsName}'] DNS查询异常, hostname: ${hostname}, type: ${type}${this.dnsServer ? `, dnsServer: ${this.dnsServer}` : ''}${this.dnsServerPort ? `:${this.dnsServerPort}` : ''}, cost: ${Date.now() - start} ms, error:`, e)
        reject(e)
      }
    })
  }
}

// reportIPv6Error 必须挂在类导出上：在 `module.exports = class BaseDNS` 之前 module.exports 还是 {}，
// 那时挂的属性会随类替换一起丢弃，导致 `require('.../base').reportIPv6Error` 为 undefined（issue #742）
module.exports.reportIPv6Error = reportIPv6Error
