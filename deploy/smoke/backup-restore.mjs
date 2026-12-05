import assert from 'node:assert/strict'
import { createHmac } from 'node:crypto'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { ok, waitFor } from './admin.mjs'
import { artifact, fixture } from './fixture.mjs'
import { objectStore } from './object-store.mjs'

const args = process.argv.slice(2)
const usage = 'node deploy/smoke/backup-restore.mjs <服务端> <客户端> [sqlite|postgres|mysql] [数据库连接文件]'
if (args.includes('--help')) {
  console.log(usage)
  process.exit(0)
}
assert(args.length >= 2 && args.length <= 4, usage)
const [server, client] = await Promise.all(args.slice(0, 2).map(file => artifact(resolve(file))))
const database = args[2] ?? 'sqlite'
assert(['sqlite', 'postgres', 'mysql'].includes(database), '数据库类型无效')
assert.equal(Boolean(args[3]), database !== 'sqlite', '外部数据库必须提供隔离空库的连接文件')
const scratch = resolve('.ignore')
mkdirSync(scratch, { recursive: true })
const work = mkdtempSync(join(scratch, 'backup-restore-smoke-'))
const report = { database, sha256: server.sha256, cases: [], passed: false }
let run
let store

function totp(secret, offset = 0) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'
  const key = []
  let pending = 0
  let count = 0
  for (const digit of secret) {
    const value = alphabet.indexOf(digit)
    assert(value >= 0, '动态码密钥编码无效')
    pending = (pending << 5) | value
    count += 5
    if (count >= 8) {
      count -= 8
      key.push((pending >> count) & 255)
    }
  }
  const state = Buffer.alloc(8)
  state.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30_000) + offset))
  const mac = createHmac('sha1', Buffer.from(key)).update(state).digest()
  return String((mac.readUInt32BE(mac.at(-1) & 15) & 0x7fffffff) % 1_000_000).padStart(6, '0')
}

function passed(description) {
  report.cases.push(description)
  console.log('PASS ' + description)
}

try {
  run = await fixture(work, { server, client })
  await run.startServer({ database, ...(args[3] && { database_url: readFileSync(resolve(args[3]), 'utf8').trim() }) })
  const { session, password } = run
  store = await objectStore()
  ok(await session.credential('/system/backup/settings', {
    section: 'storage', storage: 's3', s3: store.settings,
  }), '配置临时 S3 归档')
  const before = ok(await session.request('/clients', 'POST', { label: '备份前设备' }), '创建被备份设备')
  const enrollment = ok(await session.credential('/two-factor/setup', { password }), '准备双因素绑定')
  const activation = ok(await session.credential('/two-factor/enable', {
    setup_id: enrollment.setup_id, code: totp(enrollment.secret, -1),
  }), '启用双因素认证')
  const created = await session.request('/system/backup/records', 'POST', {})
  assert.equal(created.status, 202, '启动完整备份')
  const id = created.data.id
  const snapshot = () => session.request('/system/backup').catch(() => null)
  await waitFor(async () => {
    const row = (await snapshot())?.data?.records?.find(record => record.id === id)
    assert.notEqual(row?.status, 'failed', '完整备份失败')
    return row?.status === 'completed'
  }, '等待完整备份', 150_000)
  assert.equal(store.count, 1, '归档必须存储在 S3')
  const bytes = await session.archive(`/system/backup/records/${id}/download`)
  const archive = join(work, 'backup.tar.gz')
  writeFileSync(archive, bytes, { mode: 0o600 })
  const entries = execFileSync('tar', ['-tzf', archive], { encoding: 'utf8', timeout: 15_000 }).trim().split(/\r?\n/)
  assert.deepEqual(entries.sort(), ['database.sql', 'manifest.json'])
  passed('S3 全库归档内容与管理下载')

  const after = ok(await session.request('/clients', 'POST', { label: '备份后设备' }), '创建对照设备')
  const restore = `/system/backup/records/${id}/restore`
  assert.equal((await session.credential(restore, { password })).status, 403, '启用双因素后密码不足以确认恢复')
  assert.equal((await session.credential(restore, { code: totp(enrollment.secret) })).status, 202, '接受当前动态码确认')
  await waitFor(async () => (await session.request('/me').catch(() => null))?.status === 401,
    '旧管理会话应在覆盖恢复后撤销', 250_000)
  await session.login(password, { recovery_code: activation.recovery_codes[0] })
  assert.equal(ok(await snapshot(), '读取恢复结果').restore.status, 'completed', '覆盖恢复完成')
  const devices = ok(await session.request('/clients/options'), '读取恢复后的设备')
  assert(devices.some(row => row.id === before.id), '保留备份前的设备')
  assert(!devices.some(row => row.id === after.id), '清除备份后的设备')
  assert.equal(store.count, 1, '覆盖恢复须保留 S3 源对象')
  passed('双因素确认、覆盖恢复与旧会话撤销')
  report.passed = true
} catch (error) {
  console.error(error.message)
  process.exitCode = 1
} finally {
  try {
    await Promise.all([run?.close(), store?.close()])
  } finally {
    writeFileSync(join(work, 'report.json'), JSON.stringify(report, null, 2) + '\n', { mode: 0o600 })
    console.log('验收报告 ' + join(work, 'report.json'))
  }
}
