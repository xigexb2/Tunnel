import assert from 'node:assert/strict'
import { execFileSync, spawn } from 'node:child_process'
import { createHash, randomBytes, X509Certificate } from 'node:crypto'
import { createSocket } from 'node:dgram'
import { once } from 'node:events'
import { closeSync, cpSync, createReadStream, mkdirSync, openSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { admin, ok, waitFor } from './admin.mjs'
import { createAuthorities, deployIdentity } from './identity.mjs'
import { allocatePorts, host, listen, loopback, reverseProxy, udpListen } from './network.mjs'

const environment = Object.fromEntries(Object.entries(process.env)
  .filter(([name]) => !/^(TUNNEL_|XIGEXB_|ROOT_CA_|DATABASE_URL$)/i.test(name)))
const adminSocket = '/run/xigexb-tunnel/admin.sock'

export async function artifact(file) {
  const text = args => execFileSync(file, args, {
    encoding: 'utf8', windowsHide: true, env: environment, timeout: 10_000, stdio: ['ignore', 'pipe', 'pipe'],
  }).trim()
  let version
  try {
    version = text(['--version'])
  } catch {
    // 早期构建未暴露版本参数，仍可用二进制摘要识别构建。
    version = null
  }
  const hash = createHash('sha256')
  for await (const chunk of createReadStream(file)) hash.update(chunk)
  const pqc = text(['--help']).includes('init-pki-root')
  return { file, version, pqc, help: text(['run', '--help']), sha256: hash.digest('hex') }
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
  return JSON.parse(readFileSync(join(client.identity, 'current.json'), 'utf8'))
}

function certificateFingerprint(chain) {
  return createHash('sha256').update(new X509Certificate(chain).raw).digest('base64url')
}

export async function fixture(work, {
  candidateServer, candidateClient, previousClient, discardProbes = false, automaticRelay = false, pqc = false,
}) {
  const password = 'Smoke$9a-' + randomBytes(18).toString('base64url')
  const authorities = createAuthorities(work, pqc ? candidateServer.file : undefined)
  const [web, control, dynamicRelay, gateway, kcp] = await allocatePorts(5)
  const relay = automaticRelay ? 9652 : dynamicRelay
  let server
  let adminTarget
  const https = reverseProxy(authorities.front, () => server?.isRunning() ? adminTarget : undefined)
  const front = await listen(https)
  const legacyWeb = 'https://' + loopback(front)
  const directWeb = 'https://' + loopback(web)
  const session = admin(legacyWeb, readFileSync(authorities.webRoot))
  const discard = discardProbes || automaticRelay ? createSocket('udp4') : undefined
  const probe = discard ? await udpListen(discard, automaticRelay ? 9654 : 0).catch(error => {
    https.close()
    discard.close()
    if (automaticRelay && error.code === 'EADDRINUSE') throw new Error('请释放本机 9654/UDP 后重试自动中继验收')
    throw error
  }) : undefined
  const clients = []
  const enrollments = []
  let enrollmentClient
  let startup = 0
  let data = join(work, 'data')

  async function startServer(binary) {
    assert(!server, '上一个服务端已退出')
    const useSocket = binary === candidateServer && process.platform !== 'win32'
    const path = join(work, 'server.yml')
    const settings = {
      host, database: 'sqlite', admin: loopback(web), control: loopback(control),
      relay: loopback(relay), gateway: loopback(gateway), native_bind: host,
      ...(authorities.pkiSeed ? { managed_pki_seed: authorities.pkiSeed }
        : { root_ca_pem_path: authorities.root, root_ca_key_path: authorities.rootKey }),
      log_level: process.env.TUNNEL_COMPAT_LOG_LEVEL ?? 'info',
      ...(binary.help.includes('--kcp-relay') && { kcp_relay: loopback(kcp) }),
      // 新服务端公布网关主机与探测端口。该主机上的 UDP 报文由夹具接收并丢弃。
      ...(discardProbes && binary === candidateServer && { p2p_probe: '127.0.0.2:' + probe }),
      ...(binary.help.includes('--data-path')
        ? { data_path: data, log_path: join(work, 'server-logs') }
        : { data }),
    }
    writeConfig(path, settings)
    adminTarget = useSocket ? { socketPath: adminSocket } : { host, port: web }
    server = launch(binary, path, join(work, 'server-' + ++startup + '.log'),
      { TUNNEL_INIT_ADMIN_PASSWORD: password }, work)
    enrollmentClient = binary === candidateServer ? candidateClient : previousClient
    await waitFor(async () => {
      server.healthy()
      return (await session.request('/openapi.json').catch(() => null))?.status === 200
    }, '服务端管理入口未就绪')
    await session.login(password)
  }

  async function stopServer() {
    adminTarget = undefined
    enrollmentClient = undefined
    await server?.stop()
    server = undefined
  }

  function backupServer() {
    assert(!server, '备份前先停止测试服务端')
    const snapshot = join(work, 'rollback-data')
    cpSync(data, snapshot, { recursive: true, errorOnExist: true, force: false })
    return snapshot
  }

  function restoreServer(snapshot) {
    assert(!server, '恢复前先停止测试服务端')
    data = snapshot
  }

  async function waitClients() {
    await waitFor(async () => {
      server.healthy()
      for (const client of clients) client.process.healthy()
      const rows = ok(await session.request('/clients/options'), '读取客户端在线状态')
      return clients.every(({ id }) => rows.some(row => row.id === id && row.online))
    }, '客户端未完成控制认证和配置同步')
  }

  async function startClient(binary, label, testKcp, localKey = false) {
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
    function launchClient(program, log) {
      const hasDataPath = program.help.includes('--data-path')
      const useHttp3 = program === candidateClient
      writeConfig(path, {
        endpoint: 'tls://' + loopback(control),
        [program.help.includes('--web-endpoint') ? 'web_endpoint' : 'client_key_endpoint']: useHttp3 ? directWeb : legacyWeb,
        ...(localKey ? { root: authorities.root } : {
          certificate: join(cert, 'client.pem'), certificate_key: join(cert, 'client.key'), tunnel_ca: join(cert, 'tunnel-ca.pem'),
        }),
        client_key,
        ...(!useHttp3 && { web_ca: authorities.webRoot }),
        ...(!automaticRelay && { relay_endpoint: 'tls://' + loopback(relay), relay_endpoints: relayEndpoints }),
        log_level: 'info',
        ...(hasDataPath ? { data_path: identity, log_path: join(directory, 'logs') } : { identity }),
      })
      return launch(program, path, join(work, log + '.log'), {}, directory)
    }
    const initializer = enrollmentClient
    assert(initializer, '当前测试服务端必须有对应的首次领证客户端')
    const reuse = initializer !== binary
    const client = { id, identity, process: launchClient(initializer, reuse ? label + '-enroll' : label) }
    clients.push(client)
    await waitClients()
    const state = readIdentity(client)
    const leaf = new X509Certificate(state.chain)
    if (localKey) {
      assert.equal(leaf.publicKey.asymmetricKeyType, 'ml-dsa-65', '客户端通过 HTTP/3 领到 ML-DSA-65 证书')
      assert.equal(new X509Certificate(readFileSync(authorities.root)).publicKey.asymmetricKeyType,
        'ml-dsa-65', '客户端预置信任根采用 ML-DSA-65')
    } else {
      assert.equal(leaf.fingerprint256, fingerprint, '控制连接使用下发的测试客户端证书')
    }
    assert(state.transport_token.length >= 32, '客户端取得通信口令')
    if (reuse) {
      // 先用同版本领证，再复用已提交身份复验混用时的业务协议。
      await client.process.stop()
      await waitFor(async () => !ok(await session.request('/clients/options'), '读取客户端离线状态')
        .some(row => row.id === id && row.online), '等待领证客户端退出')
      client.process = launchClient(binary, label)
      await waitClients()
      const retained = readIdentity(client)
      assert.equal(new X509Certificate(retained.chain).fingerprint256, fingerprint, '切换后沿用已提交身份')
      assert(retained.transport_token === state.transport_token, '切换后沿用已提交的通信口令')
    }
    enrollments.push({ label, transport: initializer === candidateClient ? 'http3' : 'legacy-https', reused: reuse, localKey })
    return id
  }

  async function verifyEnrollmentTransport() {
    const path = '/_xigexb/device-key'
    const tcp = admin('http://' + loopback(web))
    const results = await Promise.all([session.raw(path, 'POST', {}), tcp.raw(path, 'POST', {})])
    const denied = pqc ? [404, 405] : [403]
    assert(denied.includes(results[0].status), '候选服务端拒绝 HTTPS 反代设备领证')
    assert(denied.includes(results[1].status), '候选服务端拒绝直连 TCP 设备领证')
    console.log('  PASS 候选服务端拒绝 HTTPS 反代及明文 TCP 设备领证')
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
    https.close()
    https.closeAllConnections()
    discard?.close()
    await Promise.all([stopServer(), ...clients.map(client => client.process.stop())])
  }

  return { session, gateway, startServer, stopServer, backupServer, restoreServer, startClient,
    waitClients, renewClient, revokeClient, verifyEnrollmentTransport, enrollments, close }
}
