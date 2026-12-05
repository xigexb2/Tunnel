import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { once } from 'node:events'
import { lstatSync, mkdirSync, mkdtempSync, readdirSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import { createConnection } from 'node:net'
import { join, resolve } from 'node:path'
import { ok, waitFor } from './admin.mjs'
import { artifact, fixture } from './fixture.mjs'
import { allocatePorts, echoDatagram, echoTargets, listen, loopback } from './network.mjs'

assert.equal(process.argv.length, 4, 'node deploy/smoke/online-backup.mjs <服务端> <客户端>')
const [server, client] = await Promise.all(process.argv.slice(2).map(path => artifact(resolve(path))))
const database = process.env.TUNNEL_SMOKE_DATABASE ?? 'sqlite'
const databaseUrl = process.env.TUNNEL_SMOKE_DATABASE_URL
assert(['sqlite', 'postgres', 'mysql'].includes(database), '数据库必须是 sqlite、postgres 或 mysql')
assert.equal(Boolean(databaseUrl), database !== 'sqlite', '外部数据库需要提供独立空库连接串')
const scratch = resolve(import.meta.dirname, '../../.ignore')
mkdirSync(scratch, { recursive: true, mode: 0o700 })
assert(lstatSync(scratch).isDirectory() && !lstatSync(scratch).isSymbolicLink(),
  '验收工作区必须是仓库内的普通目录')
const work = mkdtempSync(join(scratch, 'online-backup-'))
const staging = join(work, 'backups')
const report = { database, passed: false, cases: [], artifacts: [
  { role: 'server', sha256: server.sha256 }, { role: 'client', sha256: client.sha256 },
] }
let step = '启动隔离网关'
const destinations = await echoTargets()
const run = await fixture(work, { server, client, startupTimeout: 120_000 })
const { session } = run
const [metricsPort] = await allocatePorts(1)
const metricsToken = randomBytes(32).toString('base64url')
const metricsTokenFile = join(work, 'metrics-token')
writeFileSync(metricsTokenFile, metricsToken, { mode: 0o600 })
let socket
let pending
let rejectUpload = false

// 真实网关签名并上传，测试进程通过延迟响应控制上传完成时点。
const objectStore = createServer(async (request, response) => {
  const path = new URL(request.url, 'http://127.0.0.1')
  if (request.method === 'POST' && path.pathname === '/smoke-archive' && path.searchParams.has('delete')) {
    request.resume()
    response.writeHead(200, { 'content-type': 'application/xml' })
      .end('<DeleteResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"/>')
    return
  }
  if (request.method === 'DELETE' && path.pathname.startsWith('/smoke-archive/online/')) {
    request.resume()
    response.writeHead(204).end()
    return
  }
  if (request.method !== 'PUT' || !path.pathname.startsWith('/smoke-archive/online/')) {
    request.resume()
    response.writeHead(404).end()
    return
  }
  for await (const chunk of request) void chunk
  if (rejectUpload) {
    response.writeHead(403, { 'content-type': 'application/xml' }).end('<Error><Code>AccessDenied</Code></Error>')
    return
  }
  pending = response
})

async function setUpMapping(provider) {
  const [port] = await allocatePorts(1)
  const group = ok(await session.request('/port-resources/groups', 'POST', {
    name: '在线备份烟测', enabled: true, scope: 'global',
  }), '创建原生映射端口组')
  ok(await session.request('/port-resources/entries', 'POST', { group_id: group.id, ports: [port] }), '安装测试端口')
  for (const kind of ['tcp', 'udp']) {
    ok(await session.request('/mappings', 'POST', {
      enabled: true, label: `备份期间 ${kind}`, path: `/online-backup-${kind}`, kind, provider, port,
      target: destinations[kind], relay_protocol: 'tcp',
    }), '创建在线备份业务映射')
  }
  await waitFor(async () => ok(await session.request('/mappings'), '读取映射状态')
    .filter(row => row.path.startsWith('/online-backup-') && row.listening).length === 2, '等待 TCP 和 UDP 映射生效')
  return port
}

async function sendOnExistingSocket() {
  const payload = randomBytes(512)
  const echoed = new Promise((resolve, reject) => {
    const chunks = []
    let size = 0
    const timer = setTimeout(() => finish(new Error('等待已有 TCP 连接回包超时')), 8000)
    function finish(error) {
      clearTimeout(timer)
      socket.off('data', receive)
      socket.off('error', finish)
      socket.off('close', closed)
      if (error) reject(error)
      else resolve(Buffer.concat(chunks))
    }
    function closed() { finish(new Error('备份期间已有 TCP 连接被关闭')) }
    function receive(chunk) {
      chunks.push(chunk)
      size += chunk.length
      if (size >= payload.length) finish()
    }
    socket.once('error', finish)
    socket.once('close', closed)
    socket.on('data', receive)
  })
  socket.write(payload)
  assert.deepEqual(await echoed, payload)
}

async function waitStatus(id, expected) {
  return waitFor(async () => {
    const info = ok(await session.request('/system/backup'), '访问备份期间管理接口')
    const record = info.records.find(item => item.id === id)
    assert(record, '备份记录不可丢失')
    if (record.status === 'running' && expected !== 'running') return false
    assert.equal(record.status, expected, record.error)
    return record
  }, '等待备份状态 ' + expected, 120_000)
}

async function createBackup() {
  const response = await session.request('/system/backup/records', 'POST', {})
  assert.equal(response.status, 202)
  return response.data.id
}

async function waitUpload(id) {
  await waitFor(async () => {
    await waitStatus(id, 'running')
    return pending
  }, '等待 S3 接收在线归档', 120_000)
}

async function checkMetric(name, predicate) {
  const pattern = new RegExp(`^xigexb_tunnel_${name} (\\d+)$`, 'm')
  await waitFor(async () => {
    const response = await fetch('http://' + loopback(metricsPort) + '/metrics', {
      headers: { Authorization: 'Bearer ' + metricsToken }, signal: AbortSignal.timeout(5000),
    })
    assert.equal(response.status, 200, '抓取已认证的备份指标')
    const match = (await response.text()).match(pattern)
    return match && predicate(Number(match[1]))
  }, '等待备份指标 ' + name, 20_000)
}

try {
  const endpoint = 'http://' + loopback(await listen(objectStore))
  const settings = { database, metrics: loopback(metricsPort), metrics_token_file: metricsTokenFile,
    ...(databaseUrl && { database_url: databaseUrl }) }
  const environment = { TUNNEL_BACKUP_DIR: staging }
  await run.startServer(settings, environment)
  assert.equal((await session.request('/system/backup/records', 'POST', {})).status, 400,
    '未配置 S3 时拒绝创建备份')
  report.cases.push({ name: '未配置 S3 时拒绝手动备份', status: 'passed' })
  step = '创建 TCP 和 UDP 映射'
  const provider = await run.startClient('online-backup-client', { localKey: true })
  const port = await setUpMapping(provider)
  socket = createConnection({ host: '127.0.0.1', port })
  socket.on('error', () => {})
  await once(socket, 'connect', { signal: AbortSignal.timeout(8000) })
  await sendOnExistingSocket()
  await echoDatagram(port)
  ok(await session.credential('/system/backup/settings', {
    section: 'storage', storage: 's3', s3: { endpoint, region: 'us-east-1', bucket: 'smoke-archive',
      prefix: 'online', access_key_id: 'online-fixture', secret_access_key: 'online-fixture-secret', path_style: true },
  }), '保存隔离 S3 配置')

  step = '暂停上传期间保留已有连接、业务写入和指标'
  const firstId = await createBackup()
  await waitUpload(firstId)
  await checkMetric('backup_catalog_available', value => value === 1)
  await checkMetric('backup_running', value => value === 1)
  await run.waitClients()
  await sendOnExistingSocket()
  await echoDatagram(port)
  ok(await session.request('/clients', 'POST', { label: '归档上传期间登记设备' }), '备份期间业务数据库仍可写')
  assert.equal((await session.request('/system/backup/records', 'POST', {})).status, 409)
  report.cases.push({ name: step, status: 'passed' })
  step = '上传成功后清理本地暂存文件并记录指标'
  pending.writeHead(200, { etag: '"online-fixture"' }).end()
  pending = undefined
  const completed = await waitStatus(firstId, 'completed')
  assert(completed.size > 0, '数据库归档不能为空')
  assert.deepEqual(readdirSync(staging), ['catalog.lock'], '上传成功后仅保留暂存目录锁')
  await checkMetric('backup_last_success_timestamp_seconds', value => value === completed.created_at)
  await checkMetric('backup_last_attempt_duration_seconds', value => value >= 0)
  report.cases.push({ name: step, status: 'passed' })
  step = '上传失败后清理暂存文件并保持业务连通'
  rejectUpload = true
  const secondId = await createBackup()
  await waitStatus(secondId, 'failed')
  assert.deepEqual(readdirSync(staging), ['catalog.lock'], '上传失败后清理所有备份暂存文件')
  await checkMetric('backup_last_attempt_failed', value => value === 1)
  await sendOnExistingSocket()
  await echoDatagram(port)
  assert.equal((await waitStatus(firstId, 'completed')).size, completed.size)
  report.cases.push({ name: step, status: 'passed' })
  step = '中断后重启清理暂存文件并恢复控制连接'
  rejectUpload = false
  const interruptedId = await createBackup()
  await waitUpload(interruptedId)
  assert(readdirSync(staging).includes('export-' + interruptedId), '正在上传时归档位于本任务的私有暂存目录')
  await run.stopServer()
  pending.destroy()
  pending = undefined
  await run.startServer(settings, environment)
  await waitStatus(interruptedId, 'failed')
  await run.waitClients()
  assert.deepEqual(readdirSync(staging), ['catalog.lock'], '重启回收已中断任务的暂存文件')
  assert.equal((await waitStatus(firstId, 'completed')).size, completed.size)
  report.cases.push({ name: step, status: 'passed' })
  report.passed = true
  console.log(`PASS ${database} 在线备份 ${server.sha256.slice(0, 12)}，暂停及拒绝 S3 上传均保留已有 TCP 会话、UDP 回包和控制连接`)
  console.log('验收记录 ' + work)
} finally {
  if (!report.passed) report.cases.push({ name: step, status: 'failed' })
  writeFileSync(join(work, 'report.json'), JSON.stringify(report, null, 2) + '\n', { mode: 0o600 })
  socket?.destroy()
  pending?.destroy()
  objectStore.closeAllConnections()
  objectStore.close()
  destinations.close()
  await run.close()
}
