/* eslint-disable no-undef -- describe/it/beforeEach/afterEach 来自 mocha 运行器 */
const assert = require('node:assert')
const fs = require('node:fs')
const os = require('node:os')
const path = require('node:path')
const matchUtil = require('../src/utils/util.match')

describe('automatic compatible config hardening', () => {
  const modulePath = require.resolve('../src/lib/proxy/compatible/compatible.js')
  let tmpHome
  let savedUserProfile
  let savedHome
  let compatiblePath

  function loadFresh () {
    delete require.cache[modulePath]
    return require(modulePath)
  }

  beforeEach(() => {
    savedUserProfile = process.env.USERPROFILE
    savedHome = process.env.HOME
    tmpHome = fs.mkdtempSync(path.join(os.tmpdir(), 'ds-compat-test-'))
    process.env.USERPROFILE = tmpHome
    process.env.HOME = tmpHome
    compatiblePath = path.join(tmpHome, '.dev-sidecar', 'automaticCompatibleConfig.json')
    fs.mkdirSync(path.dirname(compatiblePath), { recursive: true })
  })

  afterEach(() => {
    if (savedUserProfile === undefined) {
      delete process.env.USERPROFILE
    } else {
      process.env.USERPROFILE = savedUserProfile
    }
    if (savedHome === undefined) {
      delete process.env.HOME
    } else {
      process.env.HOME = savedHome
    }
    fs.rmSync(tmpHome, { recursive: true, force: true })
  })

  it('加载时忽略并清理历史 rejectUnauthorized=false 条目，保留其他兼容配置', () => {
    fs.writeFileSync(compatiblePath, JSON.stringify({
      connect: { 'mtalk.google.com:5228': { ssl: false } },
      request: {
        'evil.example:443': { rejectUnauthorized: false },
        'mixed.example:443': { rejectUnauthorized: false, foo: 'bar' },
        'keep.example:443': { rejectUnauthorized: true },
      },
    }))
    const compatible = loadFresh()
    assert.strictEqual(compatible.getRequestCompatibleConfig({ hostname: 'evil.example', port: 443 }) ?? null, null)
    assert.deepStrictEqual(compatible.getRequestCompatibleConfig({ hostname: 'mixed.example', port: 443 }), { foo: 'bar' })
    assert.deepStrictEqual(compatible.getRequestCompatibleConfig({ hostname: 'keep.example', port: 443 }), { rejectUnauthorized: true })

    const saved = JSON.parse(fs.readFileSync(compatiblePath, 'utf8'))
    assert.strictEqual(saved.request['evil.example:443'], undefined)
    assert.deepStrictEqual(saved.request['mixed.example:443'], { foo: 'bar' })
    assert.deepStrictEqual(saved.connect['mtalk.google.com:5228'], { ssl: false })
  })

  it('不再暴露自动写入 rejectUnauthorized 的接口', () => {
    const compatible = loadFresh()
    assert.strictEqual(typeof compatible.setRequestRejectUnauthorized, 'undefined')
  })

  it('手工兼容配置仍可显式关闭校验（仅限用户配置）', () => {
    const compatible = loadFresh()
    const manual = { request: matchUtil.domainMapRegexply({ 'manual.example:443': { rejectUnauthorized: false } }) }
    assert.deepStrictEqual(
      compatible.getRequestCompatibleConfig({ hostname: 'manual.example', port: 443 }, manual),
      { rejectUnauthorized: false },
    )
  })
})
