const tlsUtils = require('./tlsUtils')
const { LRUCache } = require('lru-cache')
const log = require('../../../utils/util.log.server')

const DEFAULT_MAX_LENGTH = 256

module.exports = class CertAndKeyContainer {
  constructor ({
    maxLength = DEFAULT_MAX_LENGTH,
    caCert,
    caKey,
  }) {
    // 缓存键：`${dnsName}|${hostname}`。
    // 不能只用 dnsName：同一个 `*.base` 下的不同主机需要各自的 SAN，
    // 复用一张只含通配符的证书会让多级子域的 SNI 校验失败。
    this.cache = new LRUCache({
      maxSize: maxLength > 0 ? maxLength : DEFAULT_MAX_LENGTH,
      sizeCalculation: () => {
        return 1
      },
      dispose: (_evictCertPromiseObj, evictKey) => {
        log.info(`旧证书缓存被移除：${evictKey}`)
      },
    })
    this.caCert = caCert
    this.caKey = caKey
  }

  addCertPromise (certPromiseObj) {
    // 添加缓存
    this.cache.set(certPromiseObj.cacheKey, certPromiseObj)
  }

  getCertPromise (hostname, port, dnsName, mappingHostNames) {
    const cacheKey = `${dnsName}|${hostname}`
    // 获取缓存
    const cached = this.cache.get(cacheKey)
    if (cached) {
      log.debug(`Load fakeCertPromise from cache, hostname: ${hostname}:${port}, certPromiseObj: {"mappingHostNames":${JSON.stringify(cached.mappingHostNames)}}`)
      return cached.promise
    }

    log.info(`【CreateFakeCertificate】dnsName: ${dnsName}, hostname: ${hostname}:${port}`)
    const promise = tlsUtils.createFakeCertificateByDomain(this.caKey, this.caCert, dnsName, mappingHostNames)

    this.addCertPromise({
      cacheKey,
      dnsName,
      mappingHostNames,
      promise,
    })

    return promise
  }
}
