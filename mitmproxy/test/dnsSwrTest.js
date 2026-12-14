// DNS TTL 过期与 stale-while-revalidate 测试：全部使用本机 fake UDP DNS，不依赖公网
/* eslint-disable no-undef -- describe/it/before/after/beforeEach 来自 mocha 运行器 */
const assert = require('node:assert')
const dgram = require('node:dgram')
const dnsPacket = require('dns-packet')
const DNSOverUDP = require('../src/lib/dns/udp')
const BaseDNS = require('../src/lib/dns/base')
const matchUtil = require('../src/utils/util.match')

const STALE_WINDOW = 24 * 60 * 60 * 1000

function sleep (ms) {
  return new Promise(resolve => setTimeout(resolve, ms))
}

async function waitFor (predicate, timeout = 2000) {
  const deadline = Date.now() + timeout
  while (Date.now() < deadline) {
    if (predicate()) {
      return
    }
    await sleep(5)
  }
  throw new Error('waitFor timeout')
}

function createDeferred () {
  let resolve
  let reject
  const promise = new Promise((res, rej) => {
    resolve = res
    reject = rej
  })
  return { promise, resolve, reject }
}

function createFakeDnsServer () {
  const socket = dgram.createSocket('udp4')
  const queries = []
  let handler = null

  socket.on('message', (msg, rinfo) => {
    let query
    try {
      query = dnsPacket.decode(msg)
    } catch {
      return
    }
    queries.push(query)
    const behavior = handler ? handler(query, queries.length) : null
    Promise.resolve(behavior).then((result) => {
      if (result == null || result.drop === true) {
        return
      }
      const question = query.questions[0]
      const answers = (result.answers || []).map(item => ({
        type: question.type,
        name: question.name,
        ttl: item.ttl,
        data: item.data,
      }))
      const response = dnsPacket.encode({
        id: query.id,
        type: 'response',
        flags: dnsPacket.RECURSION_AVAILABLE,
        questions: query.questions,
        answers,
      })
      socket.send(response, rinfo.port, rinfo.address)
    }).catch(() => {})
  })

  return {
    socket,
    queries,
    setHandler (fn) {
      handler = fn
    },
    answer (answers) {
      handler = () => ({ answers })
    },
    async listen () {
      await new Promise((resolve, reject) => {
        socket.once('error', reject)
        socket.bind(0, '127.0.0.1', resolve)
      })
      return socket.address().port
    },
    close () {
      return new Promise((resolve) => {
        socket.close(resolve)
      })
    },
  }
}

describe('DNS 缓存 TTL 与 stale-while-revalidate', function () {
  this.timeout(10000)

  let server
  let port
  let dns

  before(async () => {
    server = createFakeDnsServer()
    port = await server.listen()
  })

  after(async () => {
    await server.close()
  })

  beforeEach(() => {
    server.queries.length = 0
    server.setHandler(null)
    dns = new DNSOverUDP('fake', 100, null, '127.0.0.1', port, 4)
  })

  it('取 A 应答中的最小 TTL 并记录在缓存条目上', async () => {
    server.answer([
      { data: '1.1.1.1', ttl: 300 },
      { data: '1.2.3.4', ttl: 60 },
    ])
    const ip = await dns.lookup('ttl.test')
    assert.strictEqual(ip, '1.1.1.1')
    const entry = dns.cache.get('ttl.test')
    assert.strictEqual(entry.ttl, 60 * 1000)
    assert.ok(entry.fetchedAt <= Date.now())
    assert.strictEqual(entry.getCacheState(), 'fresh')
    assert.strictEqual(server.queries.length, 1)
  })

  it('TTL 未过期时直接命中缓存，不再查询', async () => {
    server.answer([{ data: '1.1.1.1', ttl: 60 }])
    assert.strictEqual(await dns.lookup('fresh.test'), '1.1.1.1')
    assert.strictEqual(server.queries.length, 1)

    server.answer([{ data: '2.2.2.2', ttl: 60 }])
    assert.strictEqual(await dns.lookup('fresh.test'), '1.1.1.1')
    assert.strictEqual(server.queries.length, 1)
  })

  it('TTL 过期但在 stale 窗口内：立即返回旧值并后台单飞刷新', async () => {
    server.answer([{ data: '1.1.1.1', ttl: 60 }])
    assert.strictEqual(await dns.lookup('stale.test'), '1.1.1.1')
    const entry = dns.cache.get('stale.test')
    entry.fetchedAt = Date.now() - 61 * 1000

    const deferred = createDeferred()
    server.setHandler(() => deferred.promise)

    // 后台刷新还挂着时，本次请求必须立即返回旧值
    const started = Date.now()
    const ip = await dns.lookup('stale.test')
    assert.strictEqual(ip, '1.1.1.1')
    assert.ok(Date.now() - started < 1000)
    await waitFor(() => server.queries.length === 2)

    // 同一 host 的重复 stale 命中合并为一次后台查询
    assert.strictEqual(await dns.lookup('stale.test'), '1.1.1.1')
    assert.strictEqual(await dns.lookup('stale.test'), '1.1.1.1')
    assert.strictEqual(server.queries.length, 2)
    assert.strictEqual(dns.refreshing.has('stale.test'), true)

    deferred.resolve({ answers: [{ data: '2.2.2.2', ttl: 60 }] })
    await waitFor(() => !dns.refreshing.has('stale.test'))

    assert.strictEqual(dns.cache.get('stale.test').value, '2.2.2.2')
    assert.strictEqual(await dns.lookup('stale.test'), '2.2.2.2')
    assert.strictEqual(server.queries.length, 2)
  })

  it('超过 stale 窗口：同步查询并更新缓存', async () => {
    server.answer([{ data: '1.1.1.1', ttl: 60 }])
    assert.strictEqual(await dns.lookup('expired.test'), '1.1.1.1')
    const entry = dns.cache.get('expired.test')
    entry.fetchedAt = Date.now() - entry.ttl - STALE_WINDOW - 1000
    assert.strictEqual(entry.getCacheState(), 'expired')

    server.answer([{ data: '3.3.3.3', ttl: 120 }])
    assert.strictEqual(await dns.lookup('expired.test'), '3.3.3.3')
    assert.strictEqual(server.queries.length, 2)
    const updated = dns.cache.get('expired.test')
    assert.strictEqual(updated.value, '3.3.3.3')
    assert.strictEqual(updated.ttl, 120 * 1000)
  })

  it('超过 stale 窗口且查询失败：退回旧缓存值并记录日志', async () => {
    server.answer([{ data: '1.1.1.1', ttl: 60 }])
    assert.strictEqual(await dns.lookup('fallback.test'), '1.1.1.1')
    const entry = dns.cache.get('fallback.test')
    entry.fetchedAt = Date.now() - entry.ttl - STALE_WINDOW - 1000

    dns._doDnsQuery = () => Promise.reject(new Error('fake dns down'))
    assert.strictEqual(await dns.lookup('fallback.test'), '1.1.1.1')
    assert.strictEqual(dns.cache.get('fallback.test').value, '1.1.1.1')
    assert.strictEqual(server.queries.length, 1)
  })

  it('TTL 为 0 时永不过期', async () => {
    server.answer([{ data: '1.1.1.1', ttl: 0 }])
    assert.strictEqual(await dns.lookup('zero-ttl.test'), '1.1.1.1')
    const entry = dns.cache.get('zero-ttl.test')
    assert.strictEqual(entry.ttl, 0)
    entry.fetchedAt = Date.now() - 30 * 24 * 60 * 60 * 1000

    server.answer([{ data: '9.9.9.9', ttl: 60 }])
    assert.strictEqual(await dns.lookup('zero-ttl.test'), '1.1.1.1')
    assert.strictEqual(server.queries.length, 1)
  })

  it('TTL 缺失（旧式数组返回值）时保持永不过期', async () => {
    class ArrayLookupDns extends BaseDNS {
      constructor () {
        super('127.0.0.1', 4, 'array', 'Fake', 10, null)
        this.queryCount = 0
      }

      async _lookup () {
        this.queryCount++
        return ['10.0.0.1']
      }
    }
    const arrayDns = new ArrayLookupDns()
    assert.strictEqual(await arrayDns.lookup('no-ttl.test'), '10.0.0.1')
    const entry = arrayDns.cache.get('no-ttl.test')
    assert.strictEqual(entry.ttl, 0)
    entry.fetchedAt = Date.now() - 30 * 24 * 60 * 60 * 1000
    assert.strictEqual(await arrayDns.lookup('no-ttl.test'), '10.0.0.1')
    assert.strictEqual(arrayDns.queryCount, 1)
  })

  it('clearCache 后，清空前发起的后台刷新结果被丢弃', async () => {
    server.answer([{ data: '1.1.1.1', ttl: 60 }])
    assert.strictEqual(await dns.lookup('gen.test'), '1.1.1.1')
    dns.cache.get('gen.test').fetchedAt = Date.now() - 61 * 1000

    const deferred = createDeferred()
    server.setHandler(() => deferred.promise)
    assert.strictEqual(await dns.lookup('gen.test'), '1.1.1.1')
    await waitFor(() => server.queries.length === 2)

    dns.clearCache()
    deferred.resolve({ answers: [{ data: '4.4.4.4', ttl: 60 }] })
    await waitFor(() => !dns.refreshing.has('gen.test'))

    assert.strictEqual(dns.cache.get('gen.test'), undefined)
    server.answer([{ data: '5.5.5.5', ttl: 60 }])
    assert.strictEqual(await dns.lookup('gen.test'), '5.5.5.5')
    assert.strictEqual(server.queries.length, 3)
  })

  it('保留预设 IP 优先语义', async () => {
    const preSetIpList = matchUtil.domainMapRegexply({
      'preset.test': ['9.9.9.9'],
    })
    const presetDns = new DNSOverUDP('fake', 100, preSetIpList, '127.0.0.1', port, 4)
    server.answer([{ data: '1.1.1.1', ttl: 60 }])
    assert.strictEqual(await presetDns.lookup('preset.test'), '9.9.9.9')
    assert.strictEqual(server.queries.length, 0)
    assert.strictEqual(presetDns.cache.get('preset.test').ttl, 0)
  })

  it('保留 ipChecker 语义：缓存值未通过检查时返回域名', async () => {
    server.answer([{ data: '1.1.1.1', ttl: 60 }])
    assert.strictEqual(await dns.lookup('checker.test'), '1.1.1.1')
    const ip = await dns.lookup('checker.test', { ipChecker: () => false })
    assert.strictEqual(ip, 'checker.test')
    assert.strictEqual(server.queries.length, 1)
  })
})
