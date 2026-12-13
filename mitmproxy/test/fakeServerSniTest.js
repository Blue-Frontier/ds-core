// 回归测试：fakeServer 的证书必须覆盖 TLS SNI，而不只是 CONNECT host。
//
// 症状：gh 拉取 GitHub Actions 日志时，CONNECT/缓存的 host 是
// actions.githubusercontent.com，TLS SNI 是
// results-receiver.actions.githubusercontent.com。旧实现只给
// `*.githubusercontent.com` 签 SAN，通配符不匹配两级子域，客户端报
// ERR_TLS_CERT_ALTNAME_INVALID。
/* eslint-disable no-undef -- describe/it/before 来自 mocha 运行器 */
const assert = require('node:assert')
const tls = require('node:tls')
const forge = require('node-forge')
const tlsUtils = require('../src/lib/proxy/tls/tlsUtils')
const FakeServersCenter = require('../src/lib/proxy/tls/FakeServersCenter')

function connectWithSni (port, servername, caPem) {
  return new Promise((resolve, reject) => {
    const socket = tls.connect({
      host: '127.0.0.1',
      port,
      servername,
      ca: caPem,
      rejectUnauthorized: true,
      ALPNProtocols: ['h2'],
    }, () => {
      socket.end()
      resolve()
    })
    socket.on('error', reject)
  })
}

describe('fakeServer 多级子域 SNI 证书', function () {
  this.timeout(60000)

  let caCert
  let caKey
  let caPem
  let center

  before(() => {
    const ca = tlsUtils.createCA('fakeServer SNI test CA')
    caCert = ca.cert
    caKey = ca.key
    caPem = forge.pki.certificateToPem(caCert)
    center = new FakeServersCenter({
      caCert,
      caKey,
      requestHandler: () => {},
      upgradeHandler: () => {},
    })
  })

  it('SNI 与 CONNECT host 不同时仍能通过证书校验', async () => {
    const connectHost = 'actions.githubusercontent.com'
    const sni = 'results-receiver.actions.githubusercontent.com'
    const serverObj = await center.getServerPromise(connectHost, 443, true)
    try {
      await connectWithSni(serverObj.port, sni, caPem)
    } finally {
      serverObj.server.close()
    }
  })

  it('SNI 与 CONNECT host 相同时保持可用', async () => {
    const host = 'github.com'
    const serverObj = await center.getServerPromise(host, 443, true)
    try {
      await connectWithSni(serverObj.port, host, caPem)
    } finally {
      serverObj.server.close()
    }
  })
})
