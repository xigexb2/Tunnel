import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { chownSync, mkdirSync, mkdtempSync, readFileSync, statSync, writeFileSync } from 'node:fs'
import { basename, join, resolve } from 'node:path'
import { admin, ok, waitFor } from './admin.mjs'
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
  const state = fixtureDirectory(join(directory, 'server-data'))
  const identity = fixtureDirectory(join(directory, 'client-data'))
  const cert = join(directory, 'cert')
  const password = `Smoke!9-${randomBytes(18).toString('base64url')}`
  const serverFile = join(directory, 'server.yml')
  const clientFile = join(directory, 'client.yml')
  // 在隔离目录使用待验镜像生成材料，旧镜像仅接收离线签发的中间 CA。
  const external = {}
  if (label === 'previous') {
    const signer = (...args) => docker(['run', '--rm', '--network', 'none', '--pull', 'never',
      '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges:true',
      '-v', `${directory}:/fixture`, images[0].tag, ...args])
    signer('init-ca', '--tunnel-cert-path', '/fixture/offline')
    signer('init-pki', '--pki', '/fixture/cert', '--offline-root', '/fixture/offline')
    writeOwned(join(cert, 'transport-token'), randomBytes(32).toString('base64url'))
    external.pki = '/app/cert'
    external.transport_token_file = '/app/cert/transport-token'
  } else {
    fixtureDirectory(cert)
  }
  writeOwned(serverFile, JSON.stringify({
    host, database: 'sqlite', ...external,
    admin: loopback(web), control: loopback(control), relay: loopback(relay), gateway: loopback(gateway),
    kcp_relay: loopback(kcp), native_bind: host,
  }))
  // 复用镜像默认目录，SQLite 的备份暂存目录位于 /app/data 的同级目录。
  const settings = (image, file, path, target, logs) => ({
    image: image.tag, network_mode: 'host', pull_policy: 'never',
    cap_drop: ['ALL'], security_opt: ['no-new-privileges:true'],
    volumes: [`${file}:/app/app.yml:ro`, `${path}:/app/data:rw`, `${target}:ro`,
      `${fixtureDirectory(join(directory, logs))}:/app/logs:rw`],
  })
  const serverService = settings(server, serverFile, state, `${cert}:/app/cert`, 'server-logs')
  serverService.environment = { TUNNEL_INIT_ADMIN_PASSWORD: null }
  const clientService = settings(client, clientFile, identity, `${cert}/root.pem:/app/cert/root.pem`, 'client-logs')
  const services = { server: serverService, client: clientService }
  if (label === 'candidate') {
    services['init-ca'] = {
      image: server.tag, profiles: ['init'], network_mode: 'none', pull_policy: 'never',
      cap_drop: ['ALL'], security_opt: ['no-new-privileges:true'],
      command: ['init-ca'], volumes: [`${cert}:/app/cert:rw`],
    }
  }
  const file = join(directory, 'compose.json')
  writeOwned(file, JSON.stringify({ services }))
  const run = { project, file, password, clientFile, state }
  if (label === 'candidate') {
    composeRun(run, ['run', '--rm', '--no-deps', 'init-ca'])
    for (const name of ['root.pem', 'root.key']) {
      const material = statSync(join(cert, name))
      assert(material.isFile() && material.size > 0 && material.uid === 10001, '镜像默认用户创建根 CA')
      if (name === 'root.key') assert.equal(material.mode & 0o077, 0, '根私钥仅属主可读写')
    }
  }
  return run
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
    tunnel_server_endpoint: 'tls://' + loopback(control), tunnel_server_web_endpoint: 'https://' + loopback(web),
    tunnel_server_relay_endpoint: 'tls://' + loopback(relay), root: '/app/cert/root.pem', client_key,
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
