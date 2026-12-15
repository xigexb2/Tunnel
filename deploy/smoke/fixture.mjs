import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { createHash, randomBytes, X509Certificate } from 'node:crypto'
import { createSocket } from 'node:dgram'
import { once } from 'node:events'
import { closeSync, createReadStream, mkdirSync, openSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { admin, ok, waitFor } from './admin.mjs'
import { createAuthorities, deployBundle, deployIdentity } from './identity.mjs'
import { allocatePorts, host, listen, loopback, reverseProxy, udpListen } from './network.mjs'

const environment = Object.fromEntries(Object.entries(process.env)
  .filter(([name]) => !/^(TUNNEL_|XIGEXB_|ROOT_CA_|DATABASE_URL$)/i.test(name)))
const adminSocket = '/run/xigexb-tunnel/admin.sock'

export async function artifact(file) {
  const hash = createHash('sha256')
  for await (const chunk of createReadStream(file)) hash.update(chunk)
  return { file, sha256: hash.digest('hex') }
}

function launch(binary, path, log, env, cwd) {
  const fd = openSync(log, 'w', 0o600)
  try {
    const child = spawn(binary.file, ['run', '--config', path], {
      env: { ...environment, ...env }, windowsHide: true, stdio: ['ignore', fd, fd], cwd,
    })
    let startupError
    child.on('error', error => { startupError = error })
    const isRunning = () => !startupError && child.pid && child.exitCode === null && child.signalCode === null
    return {
      isRunning,
      healthy() {
        if (!isRunning()) {
          throw new Error('测试进程提前退出 ' + log, { cause: startupError })
        }
      },
      async stop() {
        if (child.exitCode !== null || child.signalCode !== null || !child.pid) return
        const exited = once(child, 'exit', { signal: AbortSignal.timeout(10_000) })
        child.kill()
        try {
          await exited
        } catch {
          const forced = once(child, 'exit', { signal: AbortSignal.timeout(5_000) })
          child.kill('SIGKILL')
          await forced
        }
      },
    }
  } finally {
    closeSync(fd)
  }
}

function writeConfig(file, rows) {
  writeFileSync(file, Object.entries(rows).map(([key, value]) => key + ': ' + JSON.stringify(value)).join('\n') + '\n',
    { mode: 0o600 })
}

function readIdentity(client) {
  const identity = JSON.parse(readFileSync(join(client.identity, 'current.json'), 'utf8'))
  assert.equal(identity.format, 'xigexb-tunnel.client.current/1')
  return identity.data
}

function certificateFingerprint(chain) {
  return createHash('sha256').update(new X509Certificate(chain).raw).digest('base64url')
}

export async function fixture(work, {
  server: serverBinary, client: clientBinary, discardProbes = false, automaticRelay = false,
  startupTimeout = 60_000,
}) {
  const password = 'Smoke$9a-' + randomBytes(18).toString('base64url')
  const authorities = createAuthorities(work, serverBinary.file)
  const [web, control, dynamicRelay, gateway, kcp, idleProbe] =
    await allocatePorts(process.platform === 'darwin' && discardProbes ? 6 : 5)
  const relay = automaticRelay ? 9652 : dynamicRelay
  const localMac = process.platform === 'darwin'
  let server
  let adminTarget
  const https = localMac ? undefined : reverseProxy(authorities.front, () =>
    server?.isRunning() ? adminTarget : undefined)
  const session = https
    ? admin('https://' + loopback(await listen(https)), readFileSync(authorities.webRoot))
    : admin('http://' + loopback(web))
  const directWeb = 'https://' + loopback(web)
  const discard = (discardProbes && !localMac) || automaticRelay ? createSocket('udp4') : undefined
  const probe = discard ? await udpListen(discard, automaticRelay ? 9654 : 0).catch(error => {
    https?.close()
    discard.close()
    if (automaticRelay && error.code === 'EADDRINUSE') throw new Error('请释放本机 9654/UDP 后重试自动中继验收')
    throw error
  }) : undefined
  const clients = []
  const enrollments = []

  async function startServer(overrides = {}, environmentOverrides = {}) {
    assert(!server, '上一个服务端已退出')
    const useSocket = process.platform !== 'win32' && !localMac
    const path = join(work, 'server.yml')
    const settings = {
      host, database: 'sqlite', admin: loopback(web), control: loopback(control),
      relay: loopback(relay), gateway: loopback(gateway), native_bind: host,
      log_level: process.env.TUNNEL_SMOKE_LOG_LEVEL ?? 'info',
      kcp_relay: loopback(kcp),
      // macOS 未预置第二个 IPv4 回环地址，使用同族探测端点不可用的配置。
      ...(discardProbes && { p2p_probe: localMac ? '[::1]:' + idleProbe : '127.0.0.2:' + probe }),
      data_path: join(work, 'data'), log_path: join(work, 'server-logs'),
      ...overrides,
    }
    writeConfig(path, settings)
    adminTarget = useSocket ? { socketPath: adminSocket } : { host, port: web }
    server = launch(serverBinary, path, join(work, 'server.log'),
      { TUNNEL_BACKUP_DIR: join(work, 'backups'), ...environmentOverrides, TUNNEL_INIT_ADMIN_PASSWORD: password }, work)
    await waitFor(async () => {
      server.healthy()
      return (await session.request('/openapi.json').catch(() => null))?.status === 200
    }, '服务端管理入口未就绪', startupTimeout)
    await session.login(password)
  }

  async function stopServer() {
    adminTarget = undefined
    await server?.stop()
    server = undefined
  }

  async function waitClients() {
    await waitFor(async () => {
      server.healthy()
      for (const client of clients) client.process.healthy()
      const rows = ok(await session.request('/clients/options'), '读取客户端在线状态')
      return clients.every(({ id }) => rows.some(row => row.id === id && row.online))
    }, '客户端未完成控制认证和配置同步')
  }

  async function startClient(label, { kcp: testKcp = false, localKey = false } = {}) {
    const { id } = ok(await session.request('/clients', 'POST', { label }), '注册测试客户端')
    const { client_key } = ok(await session.request('/clients/' + id + '/key', 'POST', {}), '读取测试客户端密钥')
    const directory = join(work, label)
    const cert = join(directory, 'cert')
    const path = join(directory, 'client.yml')
    mkdirSync(directory, { mode: 0o700 })
    const fingerprint = localKey ? undefined : await deployIdentity(session, id, password, authorities.root, cert)
    const identity = join(directory, 'identity')
    const relayEndpoints = ['wss', 'ws', 'quic'].map(protocol => protocol + '://' + loopback(relay))
    if (testKcp) relayEndpoints.push('kcp://' + loopback(kcp))
    writeConfig(path, {
      endpoint: 'tls://' + loopback(control),
      web_endpoint: directWeb,
      ...(localKey ? { root: authorities.root } : {
        certificate: join(cert, 'client.pem'), certificate_key: join(cert, 'client.key'), tunnel_ca: join(cert, 'tunnel-ca.pem'),
      }),
      client_key,
      ...(!automaticRelay && { relay_endpoint: 'tls://' + loopback(relay), relay_endpoints: relayEndpoints }),
      log_level: 'info',
      data_path: identity, log_path: join(directory, 'logs'),
    })
    const client = { id, identity, process: launch(clientBinary, path, join(work, label + '.log'), {}, directory) }
    clients.push(client)
    await waitClients()
    const state = readIdentity(client)
    const leaf = new X509Certificate(state.chain)
    if (localKey) {
      assert.equal(leaf.publicKey.asymmetricKeyType, 'ml-dsa-87', '客户端通过 HTTP/3 领到 ML-DSA-87 证书')
      assert.equal(new X509Certificate(readFileSync(authorities.root)).publicKey.asymmetricKeyType,
        'ml-dsa-87', '客户端预置信任根采用 ML-DSA-87')
    } else {
      assert.equal(leaf.fingerprint256, fingerprint, '控制连接使用下发的测试客户端证书')
    }
    assert(state.transport_token.length >= 32, '客户端取得通信口令')
    enrollments.push({ label, transport: 'http3', localKey })
    return id
  }

  async function prepareMqttClient(label, access) {
    const { id } = ok(await session.request('/clients', 'POST', { label, access }), '登记 MQTT 客户端')
    const directory = join(work, label)
    const path = join(directory, 'app.yml')
    const identity = join(directory, 'identity')
    const bundle = await deployBundle(session, id, password, directory, [
      'client.pem', 'client.key', 'tunnel-ca.pem', 'app.yml', 'mqtt-ca.pem', 'mqtt-password', 'mqtt-topics.txt',
    ])
    const config = JSON.parse(bundle['app.yml'])
    writeConfig(path, { ...config, data_path: identity, log_path: join(directory, 'logs') })
    return {
      id,
      topics: bundle['mqtt-topics.txt'].split('\n').filter(line => line.startsWith('xigexb/')),
      async start() {
        const process = launch(clientBinary, path, join(work, label + '.log'), {}, directory)
        clients.push({ id, identity, process })
        await waitClients()
      },
    }
  }

  async function verifyEnrollmentTransport() {
    const path = '/_xigexb/device-key'
    const tcp = admin('http://' + loopback(web))
    const denied = [404, 405]
    assert(denied.includes((await tcp.raw(path, 'POST', {})).status), '服务端拒绝直连 TCP 设备领证')
    console.log('  PASS 服务端拒绝明文 TCP 设备领证')
    if (https) {
      assert(denied.includes((await session.raw(path, 'POST', {})).status), '服务端拒绝 HTTPS 反代设备领证')
      console.log('  PASS 服务端拒绝 HTTPS 反代设备领证')
    }
  }

  async function renewClient(id) {
    const path = '/clients/' + id + '/rotation'
    const client = clients.find(client => client.id === id)
    assert(client, '轮换设备须由当前夹具启动')
    const before = ok(await session.request(path), '查询测试证书状态')
    assert.equal(certificateFingerprint(readIdentity(client).chain), before.fingerprint, '轮换前设备证书已生效')
    ok(await session.request('/clients/' + id + '/rotate', 'POST', {}), '请求测试客户端证书续期')
    await waitFor(async () => {
      const after = ok(await session.request(path), '查询测试证书续期结果')
      return typeof after.generation === 'number' && after.generation > before.generation
        && after.fingerprint !== before.fingerprint
        && certificateFingerprint(readIdentity(client).chain) === after.fingerprint
    }, '测试客户端证书未完成续期')
    await waitClients()
  }

  async function revokeClient(id) {
    ok(await session.credential('/clients/' + id + '/revoke', { password }), '撤销测试客户端授权')
    await waitFor(async () => {
      const rows = ok(await session.request('/clients/options'), '查询撤权后的客户端状态')
      return !rows.some(row => row.id === id && row.online)
    }, '客户端撤权后仍在线')
  }

  async function close() {
    https?.close()
    https?.closeAllConnections()
    discard?.close()
    await Promise.all([stopServer(), ...clients.map(client => client.process.stop())])
  }

  return { session, gateway, password, startServer, stopServer, startClient, prepareMqttClient,
    waitClients, renewClient, revokeClient, verifyEnrollmentTransport, enrollments, close }
}
