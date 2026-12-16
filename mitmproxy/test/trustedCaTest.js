/* eslint-disable no-undef -- describe/it 来自 mocha 运行器 */
const assert = require('node:assert')
const tls = require('node:tls')
const { getTrustedCAs, ensureTrustedCAs } = require('../src/lib/proxy/common/trusted-ca')

describe('upstream trusted CA list', () => {
  it('包含全部 Node 内置根证书', () => {
    const cas = getTrustedCAs()
    assert.ok(Array.isArray(cas))
    for (const pem of tls.rootCertificates) {
      assert.ok(cas.includes(pem), '内置根证书缺失')
    }
  })

  it('多次调用返回同一份缓存的列表', () => {
    assert.strictEqual(getTrustedCAs(), getTrustedCAs())
  })

  it('Node 支持系统证书库时不比内置根少且无重复', function () {
    if (typeof tls.getCACertificates !== 'function') {
      return this.skip()
    }
    const cas = getTrustedCAs()
    assert.ok(cas.length >= tls.rootCertificates.length)
    assert.strictEqual(new Set(cas).size, cas.length, 'CA 列表不应有重复')
  })

  it('支持时装入进程默认 CA，不把大列表塞进每个连接选项', function () {
    if (typeof tls.setDefaultCACertificates !== 'function') {
      return this.skip()
    }
    const options = { servername: 'example.com' }
    ensureTrustedCAs(options)
    assert.strictEqual(options.ca, undefined)
    const defaultCAs = tls.getCACertificates('default')
    assert.ok(defaultCAs.length > 0)
    if (typeof tls.getCACertificates('bundled') === 'function') {
      assert.ok(defaultCAs.length >= tls.getCACertificates('bundled').length)
    }
  })

  it('显式 ca 原样保留，不被系统列表覆盖', () => {
    const explicit = ['-----BEGIN CERTIFICATE-----\nexplicit\n-----END CERTIFICATE-----']
    const options = { ca: explicit }
    ensureTrustedCAs(options)
    assert.strictEqual(options.ca, explicit)
  })
})
