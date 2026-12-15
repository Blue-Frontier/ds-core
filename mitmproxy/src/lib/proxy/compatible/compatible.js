/**
 * 自动兼容程序自适应生成配置
 * 此脚本会针对各种兼容性问题，为对应域名生成相应的兼容性配置，并将自适应配置写入到 `~/.dev-sidecar/automaticCompatibleConfig.json` 文件中。
 * 当然，也有可能会生成错误的配置，导致无法兼容，这时候可以通过 `config.server.compatible` 配置项，来覆盖这里生成的配置，达到主动适配的效果。
 *
 * @author WangLiang
 */
const fs = require('node:fs')
const jsonApi = require('../../../json')
const log = require('../../../utils/util.log.server')
const matchUtil = require('../../../utils/util.match')
const configLoader = require('@blue-frontier/dev-sidecar/src/config/local-config-loader')

const defaultConfig = {
  // connect阶段所需的兼容性配置
  connect: {
    // 参考配置
    // 'xxx.xxx.xxx.xxx:443': {
    //   ssl: false
    // }
  },
  // request阶段所需的兼容性配置
  request: {
    // 参考配置
    // 'xxx.xxx.xxx.xxx:443': {
    //   rejectUnauthorized: false
    // }
  },
}

const config = _loadFromFile(defaultConfig)

function _getConnectConfig (hostname, port) {
  const connectConfig = config.connect[`${hostname}:${port}`]
  log.debug(`getConnectConfig: ${hostname}:${port}, ${jsonApi.stringify2(connectConfig)}`)
  return connectConfig
}
function _getRequestConfig (hostname, port) {
  const requestConfig = config.request[`${hostname}:${port}`]
  log.debug(`getRequestConfig: ${hostname}:${port}, ${jsonApi.stringify2(requestConfig)}`)
  return requestConfig
}

// region 本地配置文件所需函数

function _loadFromFile (defaultConfig) {
  const configPath = configLoader.getAutomaticCompatibleConfigPath()
  let config
  if (!fs.existsSync(configPath)) {
    config = defaultConfig
    log.info(`本地未保存过 ${configPath} 文件，使用默认配置`)
  } else {
    const file = fs.readFileSync(configPath)
    log.info('读取 automaticCompatibleConfig.json 成功:', configPath)
    const fileStr = file.toString()
    try {
      config = jsonApi.parse(fileStr)
      if (config.connect == null) {
        config.connect = defaultConfig.connect
      }
      if (config.request == null) {
        config.request = defaultConfig.request
      }
      // 历史版本在 TLS 证书出错时会自动写入 rejectUnauthorized:false 并持久化，
      // 链路上的攻击者用一张自签名证书就能让它长期关闭该校验。这里一律清理并忽略，
      // 手工兼容配置（config.server.compatible）不受影响。
      let cleaned = false
      for (const [key, item] of Object.entries(config.request || {})) {
        if (item && item.rejectUnauthorized === false) {
          delete item.rejectUnauthorized
          if (Object.keys(item).length === 0) {
            delete config.request[key]
          }
          cleaned = true
        }
      }
      if (cleaned) {
        try {
          fs.writeFileSync(configPath, jsonApi.stringify(config))
          log.warn(`自动兼容程序：已从 ${configPath} 清理自动降级的 rejectUnauthorized=false 条目`)
        } catch (e) {
          log.error('清理 automaticCompatibleConfig.json 中的 rejectUnauthorized=false 失败:', configPath, ', error:', e)
        }
      }
    } catch (e) {
      log.error('解析 automaticCompatibleConfig.json 失败:', configPath, ', error:', e)
      return defaultConfig
    }
  }

  return config
}

function _saveConfigToFile () {
  const filePath = configLoader.getAutomaticCompatibleConfigPath()
  try {
    fs.writeFileSync(filePath, jsonApi.stringify(config))
    log.info('保存 automaticCompatibleConfig.json 成功:', filePath)
  } catch (e) {
    log.error('保存 automaticCompatibleConfig.json 失败:', filePath, ', error:', e)
  }
}

// endregion

module.exports = {
  /**
   * 获取 connect 阶段所需的兼容性配置
   *
   * @param hostname 域名
   * @param port     端口
   * @param manualCompatibleConfig 手动兼容性配置
   * @returns connect阶段所需的兼容性配置
   */
  getConnectCompatibleConfig (hostname, port, manualCompatibleConfig = null) {
    let connectCompatibleConfig = manualCompatibleConfig == null ? null : matchUtil.matchHostname(manualCompatibleConfig.connect, `${hostname}:${port}`, 'getConnectCompatibleConfig')
    if (connectCompatibleConfig == null) {
      connectCompatibleConfig = _getConnectConfig(hostname, port)
    }
    return connectCompatibleConfig
  },

  setConnectSsl (hostname, port, ssl, autoSave = true) {
    const connectCompatibleConfig = this.getConnectCompatibleConfig(hostname, port)
    if (connectCompatibleConfig) {
      connectCompatibleConfig.ssl = ssl
    } else {
      config.connect[`${hostname}:${port}`] = { ssl }
    }

    // 配置保存到文件
    if (autoSave) {
      _saveConfigToFile()
    }

    log.info(`【自动兼容程序】${hostname}:${port}: 设置 connect.ssl = ${ssl}`)
  },

  // --------------------------------------------------------------------------------------------------------------------------

  /**
   * 获取 request 阶段所需的兼容性配置
   *
   * @param rOptions
   * @param manualCompatibleConfig
   */
  getRequestCompatibleConfig (rOptions, manualCompatibleConfig = null) {
    let requestCompatibleConfig = manualCompatibleConfig == null ? null : matchUtil.matchHostname(manualCompatibleConfig.request, `${rOptions.hostname}:${rOptions.port}`, 'getRequestCompatibleConfig')
    if (requestCompatibleConfig == null) {
      requestCompatibleConfig = _getRequestConfig(rOptions.hostname, rOptions.port)
      // 防御：即使自动兼容文件在启动后被改写，也绝不自动放宽证书校验。
      // 需要显式豁免时使用手动的 config.server.compatible。
      if (requestCompatibleConfig && requestCompatibleConfig.rejectUnauthorized === false) {
        const { rejectUnauthorized: _ignored, ...rest } = requestCompatibleConfig
        requestCompatibleConfig = Object.keys(rest).length > 0 ? rest : null
      }
    }
    return requestCompatibleConfig
  },
}
