const tls = require('node:tls')
const net = require('node:net')
const log = require('../../../utils/util.log.server')
const { INIT_SOCKET } = require('agentkeepalive/lib/constants')
const ProxyHttpsAgent = require('./ProxyHttpsAgent')
const { ensureTrustedCAs } = require('./trusted-ca')

/**
 * 传输策略竞速（Node 桌面内核版）
 *
 * 默认关闭。开启后对 HTTPS 上游并发尝试 direct（真实域名 SNI）与 sni（规则里的伪装名），
 * 取第一个通过证书校验并完成 TLS 握手的连接，其余候选立即销毁。
 *
 * 为什么放在 Agent 层：Node 的 TLS 握手藏在 https.Agent.createConnection 里，
 * 请求处理层拿不到“每次握手的 socket”，所以只能在 Agent 内自己为每个候选 tls.connect，
 * 再把赢家交给 Node 的 Agent 连接池，保持 keep-alive 与 socket 归属不变。
 *
 * ECH 的取舍：EchHttpsAgent 内部封装了纯 JS TLS1.3 + ECH、retry_configs、域名/IP 负缓存
 * 与回退原生 TLS 等一整套状态，无法在不破坏这些逻辑的前提下作为普通候选并入这里的竞速。
 * 因此 ECH 域名继续走 EchHttpsAgent 现有的「ECH 优先，失败回退原生 TLS」路径；
 * 本 Agent 只竞速 direct + sni。这符合“正确、默认关闭优先于勉强全量”的约束。
 */

const DEFAULT_STRATEGIES = ['ech', 'sni', 'direct']
const VALID_STRATEGIES = new Set(DEFAULT_STRATEGIES)
const DEFAULT_MEMORY_SECONDS = 300
const DEFAULT_HANDSHAKE_TIMEOUT = 15 * 1000
// 记忆表不会按 host 无限增长：超过上限时顺手清掉过期项（记过过期时间的 host 才有意义）
const MAX_MEMORY_ENTRIES = 1024

function normalizeHost (host) {
  if (typeof host !== 'string') {
    return ''
  }
  return host.trim().toLowerCase().replace(/\.$/, '')
}

/**
 * 把 server.setting.transportRace 归一成内部状态。
 * 支持 `true`（等价于 { enabled: true }）与完整对象两种写法；其余一律视为关闭。
 */
function normalizeTransportRace (raw) {
  const disabled = {
    enabled: false,
    strategies: DEFAULT_STRATEGIES.slice(),
    memorySeconds: DEFAULT_MEMORY_SECONDS,
  }
  if (raw === true) {
    return {
      enabled: true,
      strategies: DEFAULT_STRATEGIES.slice(),
      memorySeconds: DEFAULT_MEMORY_SECONDS,
    }
  }
  if (raw == null || typeof raw !== 'object' || raw.enabled !== true) {
    return disabled
  }

  const strategies = []
  if (Array.isArray(raw.strategies)) {
    for (const item of raw.strategies) {
      if (typeof item !== 'string') {
        continue
      }
      const name = item.trim().toLowerCase()
      if (VALID_STRATEGIES.has(name) && !strategies.includes(name)) {
        strategies.push(name)
      }
    }
  }
  // 与 Go 内核一致：省略 / 空 / 全是不认识的名字 => 全部策略
  if (strategies.length === 0) {
    strategies.push(...DEFAULT_STRATEGIES)
  }

  const memorySeconds = Number(raw.memorySeconds)
  return {
    enabled: true,
    strategies,
    memorySeconds: Number.isFinite(memorySeconds) && memorySeconds > 0 ? memorySeconds : DEFAULT_MEMORY_SECONDS,
  }
}

/**
 * createHttpsAgent 的缓存键片段：关闭时返回空串，保证老缓存键与行为完全不变。
 */
function transportRaceCacheKey (race) {
  if (!race || !race.enabled) {
    return ''
  }
  return `race-${race.strategies.join(',')}-${Math.round(race.memorySeconds * 1000)}`
}

function realHostFromOptions (options) {
  // 请求真正要连的主机名（不是伪装 SNI）；createRequestHandler 会同时写入 host/hostname
  const host = options.hostname || options.host || ''
  if (net.isIP(host)) {
    return host
  }
  // 去掉可能存在的 IPv6 方括号
  return host.replace(/^\[|\]$/g, '')
}

/**
 * 根据当前请求与配置列出可用候选。
 *
 * direct 永远可用；sni 仅在规则确实把 servername 改成了与真实域名不同的值
 * （包括空串=显式禁用 SNI）时可用。ech 不在这里生成，原因见文件头注释。
 */
function buildCandidates (options, race) {
  if (!race || !race.enabled) {
    return null
  }
  const realHost = realHostFromOptions(options)
  if (!realHost) {
    return null
  }
  const normalizedRealHost = normalizeHost(realHost)
  const sni = options.servername
  const hasSniRule = typeof sni === 'string' && normalizeHost(sni) !== normalizedRealHost

  const candidates = []
  for (const strategy of race.strategies) {
    if (strategy === 'direct') {
      candidates.push({ strategy: 'direct', servername: realHost })
    } else if (strategy === 'sni' && hasSniRule) {
      candidates.push({ strategy: 'sni', servername: sni })
    }
  }
  return { realHost, candidates }
}

class TransportRaceHttpsAgent extends ProxyHttpsAgent {
  constructor (options, race) {
    super(options)
    this.transportRace = race
    // host -> { strategy, until }；两个校验版本各自一份，避免免校验 agent 的结果污染校验版
    this.raceMemory = new Map()
  }

  _memoryKey (host) {
    return normalizeHost(host)
  }

  rememberedStrategy (host) {
    const key = this._memoryKey(host)
    const entry = this.raceMemory.get(key)
    if (entry == null) {
      return null
    }
    if (Date.now() >= entry.until) {
      this.raceMemory.delete(key)
      return null
    }
    return entry.strategy
  }

  rememberWinner (host, strategy) {
    if (!host || !strategy) {
      return
    }
    const memoryMs = Math.round(this.transportRace.memorySeconds * 1000)
    if (this.raceMemory.size >= MAX_MEMORY_ENTRIES) {
      const now = Date.now()
      for (const [key, entry] of this.raceMemory) {
        if (entry.until <= now) {
          this.raceMemory.delete(key)
        }
      }
    }
    this.raceMemory.set(this._memoryKey(host), {
      strategy,
      until: Date.now() + memoryMs,
    })
  }

  forgetWinner (host) {
    this.raceMemory.delete(this._memoryKey(host))
  }

  _handshakeTimeout (options) {
    const fromOptions = Number(options.timeout)
    if (Number.isFinite(fromOptions) && fromOptions > 0) {
      // options.timeout 是连接池的空闲超时，可能很长；竞速握手本身要有更紧的上限
      return Math.min(fromOptions, DEFAULT_HANDSHAKE_TIMEOUT)
    }
    return DEFAULT_HANDSHAKE_TIMEOUT
  }

  _tlsOptionsFor (options, candidate) {
    // 与 https.Agent 的正常合并一致：agent.options 里的 TLS 版本/证书校验策略优先；
    // 每个候选只替换 servername，其余 verifyHost/checkServerIdentity/rejectUnauthorized 语义原样保留。
    // 信任锚与普通 Agent 一致：显式 ca 优先，缺省补系统库（trusted-ca.js）。
    return ensureTrustedCAs({
      ...this.options,
      ...options,
      servername: candidate.servername,
    })
  }

  /**
   * 启动单个候选的 TCP+TLS 握手。
   * 只有 secureConnect 且证书校验通过（或显式 rejectUnauthorized:false）才算成功。
   */
  _startCandidate (options, candidate, onSuccess, onError) {
    const tlsOptions = this._tlsOptionsFor(options, candidate)
    const entry = {
      candidate,
      socket: null,
      settled: false,
    }

    let socket
    let onSecure = null
    let onErrorFn = null
    const fail = (err) => {
      if (entry.settled) {
        return
      }
      entry.settled = true
      if (socket) {
        socket.removeListener('secureConnect', onSecure)
        socket.removeListener('error', onErrorFn)
        if (!socket.destroyed) {
          // destroy 前后都可能异步抛 error，挂空监听防止未捕获异常
          socket.on('error', () => {})
          socket.destroy()
        }
      }
      onError(err)
    }
    onSecure = () => {
      if (entry.settled) {
        return
      }
      // 防御：绝不把未通过证书校验的连接当成赢家（即使 Node 未来版本先发 secureConnect）
      if (tlsOptions.rejectUnauthorized !== false && socket.authorized === false) {
        const err = new Error(`TLS 证书校验失败: ${socket.authorizationError || 'unauthorized'}`)
        err.code = 'ERR_TLS_CERT_ALTNAME_INVALID'
        fail(err)
        return
      }
      entry.settled = true
      // 交给 Node Agent 之前摘掉竞速期间自己的监听：_initSocket 会挂 agentkeepalive 的监听，
      // 随后的 callback 也会同步挂上 Agent/请求的监听，中间没有异步窗口。
      socket.removeListener('secureConnect', onSecure)
      socket.removeListener('error', onErrorFn)
      onSuccess(socket)
    }
    onErrorFn = err => fail(err)

    try {
      socket = tls.connect(tlsOptions)
    } catch (err) {
      entry.settled = true
      // 不能在调用方还没拿到 entry 时同步回调，统一放到下一拍
      process.nextTick(() => onError(err))
      return entry
    }
    entry.socket = socket
    socket.once('secureConnect', onSecure)
    socket.on('error', onErrorFn)
    return entry
  }

  _abortEntry (entry) {
    if (entry.settled) {
      return
    }
    entry.settled = true
    const socket = entry.socket
    if (!socket) {
      return
    }
    socket.removeAllListeners('secureConnect')
    socket.removeAllListeners('error')
    // 毁灭中的 socket 仍可能异步抛 error，挂一个空监听避免未捕获异常
    socket.on('error', () => {})
    socket.destroy()
  }

  _initSocket (socket, options) {
    // 覆写了 createConnection，agentkeepalive 不会自动调用 INIT_SOCKET；
    // 不补的话空闲连接不会按 freeSocketTimeout 回收，复用半死连接会挂起
    const initSocket = this[INIT_SOCKET]
    if (typeof initSocket === 'function') {
      initSocket.call(this, socket, options)
    }
  }

  _connectSingle (options, candidate, callback) {
    let finished = false
    let timer = null
    let entry = null
    const finish = (err, socket) => {
      if (finished) {
        if (socket && !socket.destroyed) {
          socket.destroy()
        }
        return
      }
      finished = true
      if (timer) {
        clearTimeout(timer)
        timer = null
      }
      if (err) {
        callback(err)
        return
      }
      this._initSocket(socket, options)
      callback(null, socket)
    }

    timer = setTimeout(() => {
      timer = null
      if (entry) {
        this._abortEntry(entry)
      }
      finish(new Error(`TLS 握手超时(${this._handshakeTimeout(options)}ms)`))
    }, this._handshakeTimeout(options))
    if (typeof timer.unref === 'function') {
      timer.unref()
    }

    entry = this._startCandidate(options, candidate, socket => finish(null, socket), err => finish(err))
  }

  _race (options, host, candidates, callback) {
    const started = Date.now()
    const maxFailures = candidates.length
    let finished = false
    let timer = null
    const entries = []
    let failed = 0
    const errors = []

    const finishError = (err) => {
      if (finished) {
        return
      }
      finished = true
      if (timer) {
        clearTimeout(timer)
        timer = null
      }
      for (const entry of entries) {
        this._abortEntry(entry)
      }
      if (err) {
        callback(err)
        return
      }
      if (errors.length === 1) {
        callback(errors[0].err)
        return
      }
      const last = errors.length > 0 ? errors[errors.length - 1].err : null
      const fallback = new Error(`传输竞速全部失败: ${errors.map(item => `${item.strategy}: ${item.err.message}`).join('; ')}`)
      fallback.code = last && last.code
      fallback.raceErrors = errors
      callback(fallback)
    }

    const finishWinner = (entry, socket) => {
      if (finished) {
        if (!socket.destroyed) {
          socket.destroy()
        }
        return
      }
      finished = true
      if (timer) {
        clearTimeout(timer)
        timer = null
      }
      for (const other of entries) {
        if (other !== entry) {
          this._abortEntry(other)
        }
      }
      this._initSocket(socket, options)
      this.rememberWinner(host, entry.candidate.strategy)
      const cost = Date.now() - started
      log.debug(`[transportRace] ${host} 竞速胜出: ${entry.candidate.strategy}, 耗时 ${cost} ms, 候选: ${candidates.map(item => item.strategy).join('/')}`)
      callback(null, socket)
    }

    timer = setTimeout(() => {
      timer = null
      if (!finished) {
        const err = new Error(`TLS 握手超时(${this._handshakeTimeout(options)}ms)`)
        err.code = 'ETIMEDOUT'
        finishError(err)
      }
    }, this._handshakeTimeout(options))
    if (typeof timer.unref === 'function') {
      timer.unref()
    }

    for (const candidate of candidates) {
      const entry = this._startCandidate(
        options,
        candidate,
        socket => finishWinner(entry, socket),
        (err) => {
          if (finished) {
            return
          }
          failed++
          errors.push({ strategy: candidate.strategy, err })
          if (failed === maxFailures) {
            finishError(null)
          }
        },
      )
      entries.push(entry)
    }
  }

  createConnection (options, callback) {
    const race = this.transportRace
    if (!race || !race.enabled) {
      // 默认关闭：完全交回原实现，行为与历史一致
      return super.createConnection(options, callback)
    }

    const built = buildCandidates(options, race)
    if (!built || built.candidates.length === 0) {
      // 配置把策略全过滤掉了：退回历史单策略路径（与 Go 内核一致），而不是让请求直接失败
      return super.createConnection(options, callback)
    }
    const { realHost, candidates } = built
    const remembered = this.rememberedStrategy(realHost)
    if (remembered && candidates.some(item => item.strategy === remembered)) {
      const candidate = candidates.find(item => item.strategy === remembered)
      this._connectSingle(options, candidate, (err, socket) => {
        if (!err) {
          callback(null, socket)
          return
        }
        // 记住的策略失效了：当场遗忘并在同一个请求里重新竞速，避免后续请求都先撞一次失败
        this.forgetWinner(realHost)
        log.debug(`[transportRace] ${realHost} 记忆策略 ${remembered} 失败，遗忘后重试: ${err.message}`)
        this._race(options, realHost, candidates, callback)
      })
      return undefined
    }

    if (candidates.length === 1) {
      this._connectSingle(options, candidates[0], (err, socket) => {
        if (err) {
          callback(err)
          return
        }
        this.rememberWinner(realHost, candidates[0].strategy)
        callback(null, socket)
      })
      return undefined
    }

    this._race(options, realHost, candidates, callback)
    return undefined
  }
}

module.exports = {
  TransportRaceHttpsAgent,
  normalizeTransportRace,
  transportRaceCacheKey,
  DEFAULT_STRATEGIES,
  DEFAULT_MEMORY_SECONDS,
}
