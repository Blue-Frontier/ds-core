const URL = require('node:url')
const tunnelAgent = require('tunnel-agent')
const log = require('../../../utils/util.log.server')
const matchUtil = require('../../../utils/util.match')
const Agent = require('./ProxyHttpAgent')
const HttpsAgent = require('./ProxyHttpsAgent')
const { TransportRaceHttpsAgent, normalizeTransportRace, transportRaceCacheKey } = require('./transportRace')

// 匹配形如 `[::1]` 或 `[::1]:443` 的 IPv6 地址（带或不带端口）
const IPv6_HOST_RE = /^(\[[^\]]+\])(?::(\d+))?$/

const util = exports

const httpsAgentCache = {}
const httpAgentCache = {}

let socketId = 0

let httpsOverHttpAgent, httpOverHttpsAgent, httpsOverHttpsAgent

function normalizeTlsVersion (tlsVersion) {
  if (tlsVersion === 'TLSv1.2' || tlsVersion === '1.2' || tlsVersion === 'tls1.2') {
    return 'TLSv1.2'
  }
  if (tlsVersion === 'TLSv1.3' || tlsVersion === '1.3' || tlsVersion === 'tls1.3') {
    return 'TLSv1.3'
  }
  return ''
}

function getTimeoutConfig (hostname, serverSetting) {
  const timeoutMapping = serverSetting.timeoutMapping

  const timeoutConfig = matchUtil.matchHostname(timeoutMapping, hostname, 'get timeoutConfig') || {}

  // 按域名指定 TLS 版本（优先级高于 allowTls12）
  // 支持两种配置：
  //   1. "TLSv1.2"                              -> 启用
  //   2. { enabled: true/false, version: "..." } -> 可远程下发后由用户自行启用
  const tlsVersionMapping = matchUtil.domainMapRegexply(serverSetting.tlsVersionMapping)
  const tlsVersionConf = matchUtil.matchHostname(tlsVersionMapping, hostname, 'get tlsVersion')
  let tlsVersion = ''
  if (typeof tlsVersionConf === 'string') {
    tlsVersion = normalizeTlsVersion(tlsVersionConf)
  } else if (tlsVersionConf && typeof tlsVersionConf === 'object' && tlsVersionConf.enabled !== false) {
    tlsVersion = normalizeTlsVersion(tlsVersionConf.version || tlsVersionConf.value)
  }

  return {
    timeout: timeoutConfig.timeout || serverSetting.defaultTimeout || 60000,
    // 空闲 keep-alive 过长容易复用到半死连接；太短又会掐断 git 大包慢传
    keepAliveTimeout: timeoutConfig.keepAliveTimeout || serverSetting.defaultKeepAliveTimeout || 15000,
    // 空闲 socket 回收时间：默认 5s（与 ECH 专用 5s 对齐，避免死连接在池里躺太久被中间设备静默掐断后还被复用），
    // 可按域名通过 timeoutMapping.freeSocketTimeout 调长（极少数真有慢空闲的场景）
    freeSocketTimeout: timeoutConfig.freeSocketTimeout || 5000,
    allowTls12: serverSetting.allowTls12 === true,
    tlsVersion,
  }
}

function createHttpsAgent (timeoutConfig, verifySsl, transportRaceConfig) {
  verifySsl = !!verifySsl
  const allowTls12 = timeoutConfig.allowTls12 === true
  // 按域名指定 TLS 版本时，强制只使用该版本；否则跟随全局 allowTls12 开关
  const minVersion = timeoutConfig.tlsVersion || (allowTls12 ? 'TLSv1.2' : 'TLSv1.3')
  const maxVersion = timeoutConfig.tlsVersion || 'TLSv1.3'
  const race = normalizeTransportRace(transportRaceConfig)
  const raceKey = transportRaceCacheKey(race)
  const key = `${timeoutConfig.timeout}-${timeoutConfig.keepAliveTimeout}-${minVersion}-${maxVersion}-${verifySsl ? 'verify' : 'noverify'}${raceKey ? `-${raceKey}` : ''}`
  if (!httpsAgentCache[key]) {
    // 默认证书校验交给 Node；不要显式传 checkServerIdentity: undefined，Node 会报 ERR_INVALID_ARG_TYPE
    const agentOptions = {
      keepAlive: true,
      timeout: timeoutConfig.timeout,
      keepAliveTimeout: timeoutConfig.keepAliveTimeout,
      freeSocketTimeout: timeoutConfig.freeSocketTimeout,
      rejectUnauthorized: verifySsl,
      minVersion,
      maxVersion,
    }
    // 默认关闭竞速：仍然构造原来的 HttpsAgent，确保与历史行为完全一致
    const createAgentInstance = (options) => {
      if (race.enabled) {
        return new TransportRaceHttpsAgent(options, race)
      }
      return new HttpsAgent(options)
    }
    const agent = createAgentInstance(agentOptions)

    agent.unVerifySslAgent = createAgentInstance({
      ...agentOptions,
      rejectUnauthorized: false,
    })

    // 反向引用：请求目标被改写到别处时（overwall），需要把校验策略恢复成默认
    agent.unVerifySslAgent.verifySslAgent = agent

    httpsAgentCache[key] = agent
    log.info('创建 HttpsAgent 成功, timeoutConfig:', timeoutConfig, ', verifySsl:', verifySsl)
  }
  return httpsAgentCache[key]
}

function createHttpAgent (timeoutConfig) {
  const key = `${timeoutConfig.timeout}-${timeoutConfig.keepAliveTimeout}`
  if (!httpAgentCache[key]) {
    httpAgentCache[key] = new Agent({
      keepAlive: true,
      timeout: timeoutConfig.timeout,
      keepAliveTimeout: timeoutConfig.keepAliveTimeout,
      freeSocketTimeout: timeoutConfig.freeSocketTimeout,
    })
    log.info('创建 HttpAgent 成功, timeoutConfig:', timeoutConfig)
  }
  return httpAgentCache[key]
}

function createAgent (protocol, timeoutConfig, verifySsl, transportRaceConfig) {
  return protocol === 'https:'
    ? createHttpsAgent(timeoutConfig, verifySsl, transportRaceConfig)
    : createHttpAgent(timeoutConfig)
}

util.createHttpsAgent = createHttpsAgent

util.parseHostnameAndPort = (host, defaultPort) => {
  let arr = host.match(IPv6_HOST_RE) // 尝试解析IPv6
  if (arr) {
    arr = arr.slice(1)
    if (arr[1]) {
      arr[1] = Number.parseInt(arr[1], 10)
    }
  } else {
    arr = host.split(':')
    if (arr.length > 1) {
      arr[1] = Number.parseInt(arr[1], 10)
    }
  }

  if (defaultPort > 0 && (arr.length === 1 || arr[1] === undefined)) {
    arr[1] = defaultPort
  } else if (arr.length === 2 && arr[1] === undefined) {
    arr.pop()
  }

  return arr
}

util.getOptionsFromRequest = (req, ssl, externalProxy = null, serverSetting, compatibleConfig = null) => {
  // eslint-disable-next-line node/no-deprecated-api
  const urlObj = URL.parse(req.url)

  // 修复：当 ssl=true（请求来自HTTPS代理端口）但请求URL是绝对HTTP路径时，
  // 说明这是HTTP请求被错误发送到了HTTPS代理端口。
  // 例：GET http://example.com/path HTTP/1.1 被发送到HTTPS代理端口。
  // 此时应修正协议为HTTP，避免将HTTP请求以HTTPS方式转发到目标服务器。
  const isHttpAbsUrl = !!(urlObj.protocol === 'http:' && urlObj.hostname)
  const actualSsl = ssl && !isHttpAbsUrl
  const defaultPort = actualSsl ? 443 : 80
  const protocol = actualSsl ? 'https:' : 'http:'
  // 过滤 HTTP/2 伪头（:method, :path, :authority, :scheme），
  // 它们在上游 HTTP/1.1 请求中不合法
  const headers = Object.fromEntries(
    Object.entries(req.headers).filter(([key]) => !key.startsWith(':')),
  )
  let externalProxyUrl = null

  if (externalProxy) {
    if (typeof externalProxy === 'string') {
      externalProxyUrl = externalProxy
    } else if (typeof externalProxy === 'function') {
      try {
        externalProxyUrl = externalProxy(req, ssl)
      } catch (e) {
        log.error('externalProxy error:', e)
      }
    }
  }

  // 解析host和port
  const arr = util.parseHostnameAndPort(req.headers.host)
  const hostname = arr[0]
  const port = arr[1] || defaultPort

  delete headers['proxy-connection']
  let agent
  let tlsVersionOptions = null
  if (!externalProxyUrl) {
    const timeoutConfig = getTimeoutConfig(hostname, serverSetting)
    // keepAlive；Connection 头大小写不敏感，且可能是逗号分隔 token 列表
    const connectionHeader = String(headers.connection || '').toLowerCase()
    const wantsClose = connectionHeader.split(',').map(t => t.trim()).includes('close')
    if (!wantsClose) {
      // log.info(`get timeoutConfig '${hostname}':`, timeoutConfig)
      agent = createAgent(protocol, timeoutConfig, serverSetting.verifySsl, serverSetting.transportRace)
      headers.connection = 'keep-alive'
    } else {
      // Connection: close 时不走 Agent，需把 TLS 版本映射写到直连请求 options
      agent = false
      if (protocol === 'https:' && timeoutConfig.tlsVersion) {
        tlsVersionOptions = {
          minVersion: timeoutConfig.tlsVersion,
          maxVersion: timeoutConfig.tlsVersion,
        }
      }
    }
  } else {
    agent = util.getTunnelAgent(protocol === 'https:', externalProxyUrl)
  }

  // 初始化options
  const options = {
    protocol,
    method: req.method,
    url: req.url,
    hostname,
    port,
    path: urlObj.path,
    headers,
    agent,
    compatibleConfig,
    // 增大响应头大小限制（默认 16KB），
    // 解决 issue #575 中 Google Cloud Console 等站点响应头过大导致的 HPE_HEADER_OVERFLOW 错误
    maxHeaderSize: 65536,
    ...tlsVersionOptions,
  }

  if (protocol === 'http:' && externalProxyUrl) {
    // eslint-disable-next-line node/no-deprecated-api
    const externalUrlObj = URL.parse(externalProxyUrl)
    if (externalUrlObj.protocol === 'http:') {
      options.hostname = externalUrlObj.hostname
      options.port = externalUrlObj.port
      options.path = `http://${externalUrlObj.host}${externalUrlObj.path}`
    }
  }

  // mark a socketId for Agent to bind socket for NTLM
  if (req.socket.customSocketId) {
    options.customSocketId = req.socket.customSocketId
  } else if (headers.authorization) {
    options.customSocketId = req.socket.customSocketId = socketId++
  }

  return options
}

util.getTunnelAgent = (requestIsSSL, externalProxyUrl) => {
  // eslint-disable-next-line node/no-deprecated-api
  const urlObj = URL.parse(externalProxyUrl)
  const protocol = urlObj.protocol || 'http:'
  let port = urlObj.port
  if (!port) {
    port = protocol === 'http:' ? 80 : 443
  }
  const hostname = urlObj.hostname || 'localhost'

  if (requestIsSSL) {
    if (protocol === 'http:') {
      if (!httpsOverHttpAgent) {
        httpsOverHttpAgent = tunnelAgent.httpsOverHttp({
          proxy: {
            host: hostname,
            port,
          },
        })
      }
      return httpsOverHttpAgent
    } else {
      if (!httpsOverHttpsAgent) {
        httpsOverHttpsAgent = tunnelAgent.httpsOverHttps({
          proxy: {
            host: hostname,
            port,
          },
        })
      }
      return httpsOverHttpsAgent
    }
  } else {
    if (protocol === 'http:') {
      // if (!httpOverHttpAgent) {
      //     httpOverHttpAgent = tunnelAgent.httpOverHttp({
      //         proxy: {
      //             host: hostname,
      //             port: port
      //         }
      //     })
      // }
      return false
    } else {
      if (!httpOverHttpsAgent) {
        httpOverHttpsAgent = tunnelAgent.httpOverHttps({
          proxy: {
            host: hostname,
            port,
          },
        })
      }
      return httpOverHttpsAgent
    }
  }
}
