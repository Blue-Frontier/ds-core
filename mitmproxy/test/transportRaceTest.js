// 传输策略竞速测试：用本地自签证书起假 TLS 服务器，验证默认关闭、策略选择、
// 慢候选淘汰、赢家记忆与证书校验语义
/* eslint-disable no-undef -- describe/it/before 来自 mocha 运行器 */
const assert = require('node:assert')
const https = require('node:https')
const tls = require('node:tls')
const forge = require('node-forge')
const util = require('../src/lib/proxy/common/util')
const { applyTlsVerifyPolicy } = require('../src/lib/proxy/mitmproxy/tlsVerify')
const {
  TransportRaceHttpsAgent,
  normalizeTransportRace,
} = require('../src/lib/proxy/common/transportRace')
const tlsUtils = require('../src/lib/proxy/tls/tlsUtils')

const REAL_HOST = 'race.example.test'
const SNI_HOST = 'sni.example.test'
const WILD_CARD_HOST = '*.example.test'

function wait (ms) {
  return new Promise(resolve => setTimeout(resolve, ms))
}

function createServerCert (ca, cn, sans, serverKeys) {
  const pki = forge.pki
  const cert = pki.createCertificate()
  cert.publicKey = serverKeys.publicKey
  cert.serialNumber = `${Date.now()}${Math.floor(Math.random() * 1000)}`
  cert.validity.notBefore = new Date(Date.now() - 60 * 1000)
  cert.validity.notAfter = new Date(Date.now() + 24 * 3600 * 1000)
  const attrs = [
    { name: 'commonName', value: cn },
    { name: 'countryName', value: 'CN' },
  ]
  cert.setSubject(attrs)
  cert.setIssuer(ca.cert.subject.attributes)
  cert.setExtensions([
    { name: 'basicConstraints', critical: true, cA: false },
    {
      name: 'subjectAltName',
      altNames: sans.map(value => ({ type: 2, value })),
    },
    { name: 'extKeyUsage', serverAuth: true },
  ])
  cert.sign(ca.key, forge.md.sha256.create())
  const keyPem = pki.privateKeyToPem(serverKeys.privateKey)
  const certPem = pki.certificateToPem(cert)
  return {
    keyPem,
    certPem,
    secureContext: tls.createSecureContext({ key: keyPem, cert: certPem }),
  }
}

function createTlsServer (goodKeyPem, goodCertPem, goodCtx) {
  const behavior = new Map()
  const observed = []
  const sockets = new Set()
  const server = https.createServer({
    key: goodKeyPem,
    cert: goodCertPem,
    SNICallback (servername, callback) {
      observed.push(servername)
      const item = behavior.get(servername)
      if (item == null) {
        callback(null, goodCtx)
        return
      }
      const act = () => {
        if (item.fail) {
          callback(new Error('tls rejected by test server'))
          return
        }
        callback(null, item.ctx || goodCtx)
      }
      if (item.delay > 0) {
        setTimeout(act, item.delay)
      } else {
        act()
      }
    },
  }, (req, res) => {
    res.writeHead(200, { 'Content-Type': 'text/plain' })
    res.end('ok')
  })
  // 大于 Node Agent 的 keep-alive 缓冲时间，避免服务端 Keep-Alive: timeout=1 触发不可复用
  server.keepAliveTimeout = 5000
  server.on('connection', (socket) => {
    sockets.add(socket)
    socket.on('close', () => sockets.delete(socket))
  })
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      resolve({
        port: server.address().port,
        observed,
        sockets,
        behavior,
        set (servername, item) {
          if (item == null) {
            behavior.delete(servername)
          } else {
            behavior.set(servername, item)
          }
        },
        close () {
          for (const socket of sockets) {
            socket.destroy()
          }
          return new Promise(done => server.close(() => done()))
        },
      })
    })
  })
}

function createRaceAgent (race, { rejectUnauthorized = true, keepAlive = false } = {}) {
  return new TransportRaceHttpsAgent({
    keepAlive,
    timeout: 4000,
    freeSocketTimeout: 500,
    rejectUnauthorized,
    minVersion: 'TLSv1.3',
    maxVersion: 'TLSv1.3',
  }, normalizeTransportRace(race))
}

function requestThroughAgent (agent, { port, hostname = REAL_HOST, sni, verifyHost, ca, applyTlsPolicy = true }) {
  return new Promise((resolve, reject) => {
    const options = {
      protocol: 'https:',
      hostname,
      host: hostname,
      port,
      path: '/',
      method: 'GET',
      headers: { host: `${hostname}:${port}` },
      servername: sni === undefined ? hostname : sni,
      agent,
      ca,
      lookup (host, lookupOptions, callback) {
        if (typeof lookupOptions === 'function') {
          callback = lookupOptions
          callback(null, '127.0.0.1', 4)
          return
        }
        if (lookupOptions && lookupOptions.all) {
          callback(null, [{ address: '127.0.0.1', family: 4 }])
          return
        }
        callback(null, '127.0.0.1', 4)
      },
    }
    if (verifyHost != null) {
      options.verifyHost = verifyHost
    }
    // 与真实请求路径一致：由规则决定 servername / verifyHost / checkServerIdentity
    if (applyTlsPolicy) {
      applyTlsVerifyPolicy(options, null)
    }
    const req = https.request(options, (res) => {
      let body = ''
      res.on('data', (chunk) => {
        body += chunk
      })
      res.on('end', () => resolve({ statusCode: res.statusCode, body }))
    })
    req.on('error', reject)
    req.end()
  })
}

describe('transportRace 传输策略竞速', function () {
  this.timeout(20000)

  let ca
  let caPem
  let serverKeys
  let good
  let bad

  before(() => {
    ca = tlsUtils.createCA('transportRace test CA')
    caPem = forge.pki.certificateToPem(ca.cert)
    serverKeys = forge.pki.rsa.generateKeyPair(2048)
    good = createServerCert(ca, REAL_HOST, [REAL_HOST, SNI_HOST, WILD_CARD_HOST], serverKeys)
    bad = createServerCert(ca, 'wrong.example.test', ['wrong.example.test'], serverKeys)
  })

  it('配置归一：支持 true 与对象，默认全部策略、记忆 300 秒', () => {
    const asTrue = normalizeTransportRace(true)
    assert.strictEqual(asTrue.enabled, true)
    assert.deepStrictEqual(asTrue.strategies, ['ech', 'sni', 'direct'])
    assert.strictEqual(asTrue.memorySeconds, 300)

    const custom = normalizeTransportRace({
      enabled: true,
      strategies: ['SNI', 'bogus', 'direct', 'sni'],
      memorySeconds: 7,
    })
    assert.deepStrictEqual(custom.strategies, ['sni', 'direct'])
    assert.strictEqual(custom.memorySeconds, 7)

    assert.strictEqual(normalizeTransportRace({ enabled: false }).enabled, false)
    assert.strictEqual(normalizeTransportRace(undefined).enabled, false)
    assert.deepStrictEqual(normalizeTransportRace({ enabled: true, strategies: [] }).strategies, ['ech', 'sni', 'direct'])
  })

  it('默认关闭：仍走原 HttpsAgent 单策略路径，不并发竞速', async () => {
    const server = await createTlsServer(good.keyPem, good.certPem, good.secureContext)
    try {
      const timeoutConfig = {
        timeout: 4101,
        keepAliveTimeout: 4101,
        freeSocketTimeout: 1000,
        allowTls12: false,
        tlsVersion: '',
      }
      const agent = util.createHttpsAgent(timeoutConfig, true, undefined)
      assert.ok(!(agent instanceof TransportRaceHttpsAgent), '关闭时不应使用竞速 Agent')
      const disabledAgent = util.createHttpsAgent(timeoutConfig, true, { enabled: false })
      assert.strictEqual(disabledAgent, agent, '显式 enabled:false 与不配置走同一个缓存 Agent')

      const res = await requestThroughAgent(agent, {
        port: server.port,
        sni: SNI_HOST,
        ca: caPem,
      })
      assert.strictEqual(res.statusCode, 200)
      assert.strictEqual(res.body, 'ok')
      assert.deepStrictEqual(server.observed, [SNI_HOST], '只按规则里的伪装 SNI 发起一次连接')
    } finally {
      await server.close()
    }
  })

  it('开启后：能完成握手与证书校验的策略胜出', async () => {
    const server = await createTlsServer(good.keyPem, good.certPem, good.secureContext)
    const agent = createRaceAgent({ enabled: true, strategies: ['direct', 'sni'] })
    try {
      // direct 拿到错误域名的证书（证书校验失败），sni 的证书有效
      server.set(REAL_HOST, { ctx: bad.secureContext })
      const res = await requestThroughAgent(agent, {
        port: server.port,
        sni: SNI_HOST,
        ca: caPem,
      })
      assert.strictEqual(res.statusCode, 200)
      assert.strictEqual(res.body, 'ok')
      assert.strictEqual(agent.rememberedStrategy(REAL_HOST), 'sni', '应选择证书校验能通过的 sni')
      assert.ok(server.observed.includes(REAL_HOST), 'direct 也必须被实际尝试过')
      assert.ok(server.observed.includes(SNI_HOST), 'sni 也必须被实际尝试过')
    } finally {
      agent.destroy()
      await server.close()
    }
  })

  it('开启后：慢候选被快候选胜出，输掉的 socket 被销毁', async () => {
    const server = await createTlsServer(good.keyPem, good.certPem, good.secureContext)
    const agent = createRaceAgent({ enabled: true, strategies: ['direct', 'sni'] })
    try {
      server.set(SNI_HOST, { delay: 500, ctx: good.secureContext })
      const started = Date.now()
      const res = await requestThroughAgent(agent, {
        port: server.port,
        sni: SNI_HOST,
        ca: caPem,
      })
      const cost = Date.now() - started
      assert.strictEqual(res.statusCode, 200)
      assert.ok(cost < 400, `应被快的 direct 提前结束（实际 ${cost}ms）`)
      assert.strictEqual(agent.rememberedStrategy(REAL_HOST), 'direct')
      await wait(150)
      assert.ok(server.sockets.size <= 1, `输家连接应被销毁，剩余服务端连接数: ${server.sockets.size}`)
    } finally {
      agent.destroy()
      await server.close()
    }
  })

  it('赢家记忆生效；记忆策略失败时遗忘并在当次请求重试', async () => {
    const server = await createTlsServer(good.keyPem, good.certPem, good.secureContext)
    const agent = createRaceAgent({
      enabled: true,
      strategies: ['direct', 'sni'],
      memorySeconds: 30,
    })
    try {
      // 第一次：direct 证书失败，sni 有效 -> 记住 sni
      server.set(REAL_HOST, { ctx: bad.secureContext })
      const first = await requestThroughAgent(agent, {
        port: server.port,
        sni: SNI_HOST,
        ca: caPem,
      })
      assert.strictEqual(first.statusCode, 200)
      assert.strictEqual(agent.rememberedStrategy(REAL_HOST), 'sni')

      // 第二次：两个策略都可用但 direct 更快，记忆期内仍只走 sni
      server.observed.length = 0
      server.set(REAL_HOST, { ctx: good.secureContext })
      server.set(SNI_HOST, { delay: 80, ctx: good.secureContext })
      const second = await requestThroughAgent(agent, {
        port: server.port,
        sni: SNI_HOST,
        ca: caPem,
      })
      assert.strictEqual(second.statusCode, 200)
      assert.deepStrictEqual(server.observed, [SNI_HOST], '记忆期内直接使用赢家策略，不再并发竞速')

      // 第三次：记忆的 sni 证书突然失效 -> 当次请求遗忘并重试，direct 胜出
      server.observed.length = 0
      server.set(SNI_HOST, { ctx: bad.secureContext })
      const third = await requestThroughAgent(agent, {
        port: server.port,
        sni: SNI_HOST,
        ca: caPem,
      })
      assert.strictEqual(third.statusCode, 200)
      assert.strictEqual(agent.rememberedStrategy(REAL_HOST), 'direct', '失败后重新竞速并记住新赢家')
      assert.ok(server.observed.filter(item => item === SNI_HOST).length >= 2, '先尝试记忆策略，再在重试中重新竞速')
      assert.ok(server.observed.includes(REAL_HOST))
    } finally {
      agent.destroy()
      await server.close()
    }
  })

  it('记忆过期后不再沿用旧赢家', async () => {
    const agent = createRaceAgent({
      enabled: true,
      strategies: ['direct', 'sni'],
      memorySeconds: 0.05,
    })
    try {
      agent.rememberWinner(REAL_HOST, 'sni')
      assert.strictEqual(agent.rememberedStrategy(REAL_HOST), 'sni')
      await wait(90)
      assert.strictEqual(agent.rememberedStrategy(REAL_HOST), null)
    } finally {
      agent.destroy()
    }
  })

  it('unVerifySsl 关闭时证书失败候选不会被误选；显式免校验才接受', async () => {
    const server = await createTlsServer(good.keyPem, good.certPem, good.secureContext)
    const verifyAgent = createRaceAgent({ enabled: true, strategies: ['direct', 'sni'] }, { rejectUnauthorized: true })
    try {
      // direct 证书错误但立即可失败，sni 证书正确但慢；不能因为 direct 先到就选它
      server.set(REAL_HOST, { ctx: bad.secureContext })
      server.set(SNI_HOST, { delay: 100, ctx: good.secureContext })
      const res = await requestThroughAgent(verifyAgent, {
        port: server.port,
        sni: SNI_HOST,
        ca: caPem,
      })
      assert.strictEqual(res.statusCode, 200)
      assert.strictEqual(verifyAgent.rememberedStrategy(REAL_HOST), 'sni')

      // 两个候选证书都不对：校验版 Agent 必须整体失败，且不能记住任何策略
      const verifyAgent2 = createRaceAgent({ enabled: true, strategies: ['direct', 'sni'] }, { rejectUnauthorized: true })
      try {
        server.set(REAL_HOST, { ctx: bad.secureContext })
        server.set(SNI_HOST, { delay: 0, ctx: bad.secureContext })
        await assert.rejects(
          requestThroughAgent(verifyAgent2, { port: server.port, sni: SNI_HOST, ca: caPem }),
          err => /CERT|ALTNAME|UNABLE|SELF_SIGNED/i.test(String(err.code || err.message)),
        )
        assert.strictEqual(verifyAgent2.rememberedStrategy(REAL_HOST), null)
      } finally {
        verifyAgent2.destroy()
      }

      // 只有显式 rejectUnauthorized:false（unVerifySsl）才关闭校验
      const unVerifyAgent = createRaceAgent(
        { enabled: true, strategies: ['direct', 'sni'] },
        { rejectUnauthorized: false },
      )
      try {
        server.observed.length = 0
        server.set(REAL_HOST, { ctx: bad.secureContext })
        server.set(SNI_HOST, { delay: 100, ctx: bad.secureContext })
        const unverified = await requestThroughAgent(unVerifyAgent, {
          port: server.port,
          sni: SNI_HOST,
          ca: caPem,
        })
        assert.strictEqual(unverified.statusCode, 200)
        assert.strictEqual(unVerifyAgent.rememberedStrategy(REAL_HOST), 'direct')
      } finally {
        unVerifyAgent.destroy()
      }
    } finally {
      verifyAgent.destroy()
      await server.close()
    }
  })

  it('keep-alive：赢家 socket 正确交给连接池并可复用', async () => {
    const server = await createTlsServer(good.keyPem, good.certPem, good.secureContext)
    const agent = createRaceAgent(
      { enabled: true, strategies: ['direct', 'sni'] },
      { keepAlive: true },
    )
    try {
      server.set(SNI_HOST, { delay: 100, ctx: good.secureContext })
      const first = await requestThroughAgent(agent, {
        port: server.port,
        sni: SNI_HOST,
        ca: caPem,
        applyTlsPolicy: false,
      })
      assert.strictEqual(first.statusCode, 200)
      assert.strictEqual(agent.rememberedStrategy(REAL_HOST), 'direct')

      server.observed.length = 0
      const second = await requestThroughAgent(agent, {
        port: server.port,
        sni: SNI_HOST,
        ca: caPem,
        // Node 对 per-request checkServerIdentity 会禁用连接复用（现有 sni/verifyHost 路径同样如此），
        // 这里验证竞速本身把赢家正确交回 Agent 连接池，因此走标准的 SNI 证书校验
        applyTlsPolicy: false,
      })
      assert.strictEqual(second.statusCode, 200)
      assert.strictEqual(second.body, 'ok')
      assert.strictEqual(server.observed.length, 0, '第二次请求复用连接池里的赢家连接，不再新建握手')
    } finally {
      agent.destroy()
      await server.close()
    }
  })
})
