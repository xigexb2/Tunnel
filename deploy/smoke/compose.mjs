import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { chownSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs'
import { basename, join, resolve } from 'node:path'
import { admin, ok, waitFor } from './admin.mjs'
import { createAuthorities } from './identity.mjs'
import { allocatePorts, echo, echoDatagram, echoTargets, host, loopback } from './network.mjs'

const args = process.argv.slice(2)
const usage = 'node deploy/smoke/compose.mjs <服务端镜像> <客户端镜像> <上一版服务端镜像> <上一版客户端镜像>'
if (args.includes('--help')) {
  console.log(usage)
  process.exit(0)
}
assert.equal(args.length, 4, usage)
assert.equal(process.platform, 'linux', 'Compose 验收需要 Linux 宿主机网络')
assert.equal(process.getuid(), 0, '需要为容器 UID 10001 设置隔离目录归属')

const compose = process.env.TUNNEL_SMOKE_COMPOSE ?? 'docker'
const composeArgs = compose === 'docker' ? ['compose'] : []
const images = args.map(tag => ({ tag, id: docker(['image', 'inspect', '--format', '{{.Id}}', tag]).trim() }))
assert.notEqual(images[0].id, images[2].id, '当前与上一版服务端必须是不同镜像')
const scratch = resolve('.ignore')
mkdirSync(scratch, { recursive: true })
const work = mkdtempSync(join(scratch, 'compose-smoke-'))
const report = { images, cases: [], passed: false }
const [web, control, relay, gateway, kcp, publicPort] = await allocatePorts(6)
const targets = await echoTargets()
let current

function command(program, args, options = {}) {
  return execFileSync(program, args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], timeout: 120_000, ...options })
}

function docker(args) {
  return command('docker', args)
}

function fixtureDirectory(path) {
  mkdirSync(path, { mode: 0o700 })
  chownSync(path, 10001, 10001)
  return path
}

function writeOwned(file, contents) {
  writeFileSync(file, contents, { mode: 0o600 })
  chownSync(file, 10001, 10001)
}

function composeRun(run, args) {
  return command(compose, [...composeArgs, '--project-name', run.project, '--file', run.file, ...args],
    { env: { ...process.env, TUNNEL_INIT_ADMIN_PASSWORD: run.password } })
}

function configure(label, server, client) {
  const directory = fixtureDirectory(join(work, label))
  const project = `${basename(work)}-${label}`.toLowerCase()
  const pki = fixtureDirectory(join(directory, 'pki'))
  const state = fixtureDirectory(join(directory, 'server-data'))
  const backups = fixtureDirectory(join(directory, 'backups'))
  const identity = fixtureDirectory(join(directory, 'client-data'))
  const fixturePath = `${directory}:${directory}`
  const signer = args => docker(['run', '--rm', '--network', 'none', '--pull', 'never',
    '--user', '0:0', '-v', fixturePath, server.tag, ...args])
  const authorities = createAuthorities(pki, signer)
  chownSync(authorities.certPath, 10001, 10001)
  for (const name of ['root.pem', 'issuer.pem', 'issuer.key']) {
    chownSync(join(authorities.certPath, name), 10001, 10001)
  }
  const password = `Smoke!9-${randomBytes(18).toString('base64url')}`
  const serverFile = join(directory, 'server.yml')
  const clientFile = join(directory, 'client.yml')
  // 上一版单独使用外部导入模式，当前镜像直接从默认挂载目录读取签发材料。
  const external = {}
  if (label === 'previous') {
    const token = 'transport-token'
    writeOwned(join(authorities.certPath, token), randomBytes(32).toString('base64url'))
    external.pki = '/app/cert'
    external.transport_token_file = '/app/cert/' + token
  }
  writeOwned(serverFile, JSON.stringify({
    host, database: 'sqlite', data_path: state, ...external,
    admin: loopback(web), control: loopback(control), relay: loopback(relay), gateway: loopback(gateway),
    kcp_relay: loopback(kcp), native_bind: host, log_path: fixtureDirectory(join(directory, 'server-logs')),
  }))
  const settings = (image, file, path, target) => ({
    image: image.tag, network_mode: 'host', pull_policy: 'never',
    user: '10001:10001', cap_drop: ['ALL'], security_opt: ['no-new-privileges:true'],
    volumes: [`${file}:/app/app.yml:ro`, `${path}:${path}:rw`, `${target}:ro`],
  })
  const serverService = settings(server, serverFile, state, `${authorities.certPath}:/app/cert`)
  serverService.volumes.push(`${backups}:${backups}:rw`, `${join(directory, 'server-logs')}:${join(directory, 'server-logs')}:rw`)
  serverService.environment = { TUNNEL_INIT_ADMIN_PASSWORD: null, TUNNEL_BACKUP_DIR: backups }
  const clientService = settings(client, clientFile, identity, `${authorities.root}:/app/cert/root.pem`)
  const clientLog = fixtureDirectory(join(directory, 'client-logs'))
  clientService.volumes.push(`${clientLog}:${clientLog}:rw`)
  const file = join(directory, 'compose.json')
  writeOwned(file, JSON.stringify({ services: { server: serverService, client: clientService } }))
  return { project, file, password, clientFile, clientLog, identity, state }
}

async function ready(run) {
  current = run
  composeRun(run, ['up', '-d', '--pull', 'never', 'server'])
  const session = admin('http://' + loopback(web))
  await waitFor(async () => (await session.request('/openapi.json').catch(() => null))?.status === 200,
    'Compose 服务端未就绪')
  await session.login(run.password)
  return session
}

async function provision(run, session, label) {
  const { id } = ok(await session.request('/clients', 'POST', { label }), '创建隔离客户端')
  const { client_key } = ok(await session.request(`/clients/${id}/key`, 'POST', {}), '签发隔离登记凭据')
  writeOwned(run.clientFile, JSON.stringify({
    endpoint: 'tls://' + loopback(control), web_endpoint: 'https://' + loopback(web),
    relay_endpoint: 'tls://' + loopback(relay), root: '/app/cert/root.pem', client_key,
    data_path: run.identity, log_path: run.clientLog,
  }))
  const { id: group } = ok(await session.request('/port-resources/groups', 'POST', {
    name: 'Compose smoke', enabled: true, scope: 'global',
  }), '登记隔离映射端口组')
  ok(await session.request('/port-resources/entries', 'POST', { group_id: group, ports: [publicPort] }),
    '登记隔离映射端口')
  for (const kind of ['tcp', 'udp']) {
    ok(await session.request('/mappings', 'POST', {
      path: '/compose-smoke-' + kind, label, kind, provider: id, port: publicPort,
      target: targets[kind], enabled: true, relay_protocol: 'tcp',
    }), '创建隔离映射')
  }
  return id
}

async function verify(run, session, id, name) {
  composeRun(run, ['up', '-d', '--pull', 'never', 'client'])
  await waitFor(async () => ok(await session.request('/clients/options'), '读取隔离在线状态')
    .some(client => client.id === id && client.online), '隔离客户端未上线')
  await waitFor(async () => {
    try {
      await echo(publicPort)
      await echoDatagram(publicPort)
      return true
    } catch {
      return false
    }
  }, 'Compose TCP/UDP 映射没有完成回包')
  report.cases.push(name)
  console.log('PASS ' + name)
}

function down() {
  if (!current) return
  composeRun(current, ['down', '--timeout', '10', '--remove-orphans'])
  current = undefined
}

try {
  const old = configure('previous', images[2], images[3])
  const previous = await ready(old)
  const previousDevice = await provision(old, previous, '回退前设备')
  await verify(old, previous, previousDevice, '上一版隔离环境可提供业务')
  down()
  const oldDatabase = readFileSync(join(old.state, 'state.db'))

  const candidate = configure('candidate', images[0], images[1])
  const latest = await ready(candidate)
  const candidateDevice = await provision(candidate, latest, '全新安装设备')
  await verify(candidate, latest, candidateDevice, '当前镜像空库安装、HTTP/3 领证和 TCP/UDP 转发')
  down()
  await verify(candidate, await ready(candidate), candidateDevice, '当前镜像重启后保留数据库、设备和映射')
  down()
  assert(readFileSync(join(old.state, 'state.db')).equals(oldDatabase), '全新安装时上一版数据库不应改变')

  const rollback = await ready(old)
  await verify(old, rollback, previousDevice, '恢复上一版镜像、配置和数据库后原设备与映射可用')
  report.passed = true
} catch (error) {
  // 子命令异常可能带环境或凭据，只记录步骤类型。
  console.error(error.status === undefined ? error.message : `Compose 子命令失败，退出码 ${error.status}`)
  process.exitCode = 1
} finally {
  try {
    down()
  } finally {
    targets.close()
    writeFileSync(join(work, 'report.json'), JSON.stringify(report, null, 2) + '\n', { mode: 0o600 })
    console.log('验收报告 ' + join(work, 'report.json'))
  }
}
