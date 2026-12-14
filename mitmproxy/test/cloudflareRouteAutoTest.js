const { expect } = require('chai')
const https = require('node:https')
const { EventEmitter } = require('node:events')
const cloudflareRoute = require('../src/lib/cloudflareRoute')

describe('cloudflareRoute auto preferred endpoint', () => {
  let originalRequest

  beforeEach(() => {
    originalRequest = https.request
    cloudflareRoute.stop()
    cloudflareRoute.enabled = true
    cloudflareRoute.preferredEndpoint = 'auto'
    cloudflareRoute.preferredReady = false
    cloudflareRoute.autoColos = ['HKG']
    cloudflareRoute.autoPreferred = null
    cloudflareRoute.preferredIpv4 = null
    cloudflareRoute.preferredIpv6 = null
    https.request = (options, callback) => {
      const req = new EventEmitter()
      req.end = () => {
        const res = new EventEmitter()
        res.statusCode = 200
        const colo = options.host === '104.16.0.1' ? 'HKG' : 'SIN'
        res.headers = { 'cf-ray': `test-${colo}` }
        callback(res)
        res.emit('data', Buffer.from(`colo=${colo}\n`))
        res.emit('end')
      }
      req.destroy = () => {}
      return req
    }
  })

  afterEach(() => {
    https.request = originalRequest
    cloudflareRoute.stop()
  })

  it('selects an IP in the requested colo', async () => {
    const ips = await cloudflareRoute.refreshAutoPreferredIp()
    expect(ips).to.deep.equal(['104.16.0.1'])
    expect(cloudflareRoute.preferredIpv4).to.equal('104.16.0.1')
    expect(cloudflareRoute.autoPreferred.colo).to.equal('HKG')
  })

  it('falls back to all candidates when the requested colo is absent', async () => {
    cloudflareRoute.autoColos = ['NRT']
    const ips = await cloudflareRoute.refreshAutoPreferredIp()
    expect(ips.length).to.equal(1)
    expect(cloudflareRoute.preferredIpv4).to.be.a('string')
  })
})
