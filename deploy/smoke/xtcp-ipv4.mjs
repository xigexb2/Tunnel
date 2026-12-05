import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs'
import { isIPv4 } from 'node:net'
import { join, resolve } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import { admin, mappingGrant, ok, waitFor } from './admin.mjs'
import { artifact } from './fixture.mjs'
import { remote } from './remote.mjs'

const args = process.argv.slice(2)
const usage = 'node deploy/smoke/xtcp-ipv4.mjs <Linux 服务端> <Linux 客户端> <网关主机 A SSH> <主机 B SSH> <网关 IPv4>'
if (args.includes('--help')) {
  console.log(usage)
  process.exit(0)
}
assert.equal(args.length, 5, usage)
const [server, client] = await Promise.all(args.slice(0, 2).map(file => artifact(resolve(file))))
const host = args[4]
assert(isIPv4(host) && host !== '0.0.0.0' && !host.startsWith('127.'), '网关需要两台测试主机可达的 IPv4')
assert.notEqual(args[2], args[3], '需要两台测试主机')
const soakSeconds = Number(process.env.TUNNEL_SMOKE_XTCP_SOAK_SECONDS ?? 0)
assert(Number.isInteger(soakSeconds) && soakSeconds >= 0 && soakSeconds <= 600, '连续回包验收秒数须为 0 至 600')
const scratch = resolve('.ignore')
mkdirSync(scratch, { recursive: true })
const work = mkdtempSync(join(scratch, 'xtcp-ipv4-smoke-'))
const report = { sha256: { server: server.sha256, client: client.sha256 }, cases: [], passed: false }
const password = `Smoke!9-${randomBytes(18).toString('base64url')}`
const side = []
const listenScript = `
const net = require('node:net');
const server = net.createServer(socket => {
  socket.on('error', () => {});
  socket.pipe(socket);
});
server.listen(Number(process.argv[1]), '127.0.0.1');`
const echoScript = `
const { randomBytes } = require('node:crypto');
const { connect } = require('node:net');
const expected = randomBytes(128 * 1024);
const start = performance.now();
let connected, firstPayload, count = 0;
const socket = connect(Number(process.argv[1]), '127.0.0.1');
socket.setTimeout(12000, () => socket.destroy(new Error('TCP 回包超时')));
socket.on('connect', () => {
  connected = performance.now();
  socket.write(expected);
});
socket.on('data', bytes => {
  if (!bytes.equals(expected.subarray(count, count + bytes.length))) {
    socket.destroy(new Error('TCP 回包内容不符'));
    return;
  }
  firstPayload ??= performance.now();
  count += bytes.length;
  if (count !== expected.length) return;
  const elapsed = performance.now() - start;
  console.log(JSON.stringify({ local_connect_ms: connected - start, first_payload_ms: firstPayload - start,
    round_trip_ms: elapsed, mib_per_second: count * 1000 / (elapsed * 1024 * 1024), bytes: count }));
  socket.destroy();
});
socket.on('error', () => { process.exitCode = 1; });
socket.on('close', () => { if (count !== expected.length) process.exitCode = 1; });`
const portsScript = `
const net = require('node:net');
const servers = Array.from({ length: Number(process.argv[1]) }, () => net.createServer());
Promise.all(servers.map(server => new Promise(ok => {
  server.listen(0, process.argv[2], () => ok(server.address().port));
}))).then(ports => {
  for (const server of servers) server.close();
  console.log(JSON.stringify(ports));
});`

function ports(node, count, address) {
  return JSON.parse(node.run('node', '-e', portsScript, String(count), address))
}

function configure(node, name, input) {
  node.write(name, Object.entries(input).map(([key, value]) => `${key}: ${JSON.stringify(value)}`).join('\n') + '\n')
}

function p95(samples, metric) {
  const numbers = samples.map(sample => sample[metric]).sort((a, b) => a - b)
  return Math.round(numbers[Math.ceil(numbers.length * 0.95) - 1] * 10) / 10
}

try {
  const gateway = remote(args[2])
  side.push(gateway)
  const peer = remote(args[3])
  side.push(peer)
  gateway.upload(server.file, 'server')
  for (const node of side) node.upload(client.file, 'client')
  const [web, control, relay, visitor, kcp, discard] = ports(gateway, 6, host)
  const session = admin(`http://${host}:${web}`)
  const address = port => `${host}:${port}`
  gateway.run(gateway.path('server'), 'init-pki-root', '--output', gateway.path('offline'))
  gateway.run(gateway.path('server'), 'init-pki', '--pki', gateway.path('pki'), '--offline-root', gateway.path('offline'))
  gateway.write('admin-password', password + '\n')
  const root = gateway.run('cat', gateway.path('pki') + '/root.pem')

  async function startGateway(discardUdp) {
    configure(gateway, 'server.yml', {
      host, admin: address(web), control: address(control), relay: address(relay), gateway: address(visitor),
      kcp_relay: address(kcp), database: 'sqlite', managed_pki_seed: gateway.path('pki'),
      data_path: gateway.path('data'), log_path: gateway.path('logs'), admin_password_file: gateway.path('admin-password'),
      ...(discardUdp && { p2p_probe: `127.0.0.2:${discard}` }),
    })
    gateway.launch('server', 'env', `TUNNEL_BACKUP_DIR=${gateway.path('backups')}`, gateway.path('server'),
      'run', '--config', gateway.path('server.yml'))
    await waitFor(async () => (await session.request('/openapi.json').catch(() => null))?.status === 200, '隔离网关未就绪')
    await session.login(password)
  }

  const endpoints = []
  async function provision(node, label) {
    const { id } = ok(await session.request('/clients', 'POST', { label }), '创建跨主机测试客户端')
    const { client_key } = ok(await session.request(`/clients/${id}/key`, 'POST', {}), '签发测试登记密钥')
    const [target, ingress] = ports(node, 2, '127.0.0.1')
    node.write('root.pem', root + '\n')
    configure(node, 'client.yml', {
      endpoint: `tls://${address(control)}`, web_endpoint: `https://${address(web)}`, relay_endpoint: `tls://${address(relay)}`,
      root: node.path('root.pem'), client_key, data_path: node.path('client-data'), log_path: node.path('client-logs'),
    })
    // 参数包含测试目录，以便远端清理只识别此夹具的进程。
    node.launch('target', 'node', '-e', listenScript, String(target), node.root)
    endpoints.push({ id, target, ingress, node })
  }

  async function startClients() {
    for (const { node } of endpoints) node.launch('client', node.path('client'), 'run', '--config', node.path('client.yml'))
    await waitFor(async () => {
      const rows = ok(await session.request('/clients/options'), '查询测试客户端')
      return endpoints.every(({ id }) => rows.some(row => row.id === id && row.online))
    }, '跨主机客户端未上线')
  }

  async function measure(stage, expected, keep = false) {
    const connections = []
    for (const [index, provider] of endpoints.entries()) {
      const customer = endpoints[1 - index]
      const path = `/ipv4-smoke-${stage}-${index}`
      ok(await session.request('/mappings', 'POST', {
        path, kind: 'xtcp', label: path, provider: provider.id, target: `127.0.0.1:${provider.target}`, enabled: true,
      }), '建立 XTCP 测试映射')
      ok(await session.request(mappingGrant(path, customer.id), 'PUT', {
        enabled: true, listen: `127.0.0.1:${customer.ingress}`, gateway_endpoint: `tls://${address(visitor)}`,
      }), '授权跨主机 XTCP 访问')
      const echo = () => JSON.parse(customer.node.run('node', '-e', echoScript, String(customer.ingress)))
      const first = await waitFor(async () => {
        try {
          const sample = echo()
          return (await session.p2p(path))?.last_path === expected && sample
        } catch {
          return false
        }
      }, `第 ${index + 1} 个方向未在 ${expected} 路径回包`, 120_000)
      const samples = [first]
      for (let iteration = 0; iteration < 4; iteration++) {
        samples.push(echo())
        assert.equal((await session.p2p(path))?.last_path, expected, '回包期间转发路径应保持预期状态')
      }
      const rate = samples.reduce((sum, sample) => sum + sample.mib_per_second, 0) / samples.length
      const result = { stage, path: expected, direction: index + 1, responses: samples.length, payload_bytes: first.bytes,
        p95_first_payload_ms: p95(samples, 'first_payload_ms'), p95_round_trip_ms: p95(samples, 'round_trip_ms'),
        mean_round_trip_mib_per_second: Math.round(rate * 100) / 100 }
      report.cases.push(result)
      console.log('PASS ' + JSON.stringify(result))
      if (keep) connections.push({ path, echo, samples: [] })
      else ok(await session.request('/mappings' + path, 'DELETE'), '清理隔离映射')
    }
    return connections
  }

  async function soak(connections) {
    const start = performance.now()
    do {
      for (const item of connections) {
        item.samples.push(item.echo())
        assert.equal((await session.p2p(item.path))?.last_path, 'direct', '连续回包期间应保持直连')
      }
      if ((performance.now() - start) / 1000 >= soakSeconds) break
      await delay(1000)
    } while (true)
    const durationSeconds = Math.round((performance.now() - start) / 100) / 10
    for (const [index, { samples }] of connections.entries()) {
      const result = { stage: 'soak', path: 'direct', direction: index + 1, duration_seconds: durationSeconds,
        responses: samples.length, payload_bytes: samples.reduce((total, sample) => total + sample.bytes, 0),
        p95_first_payload_ms: p95(samples, 'first_payload_ms'), p95_round_trip_ms: p95(samples, 'round_trip_ms') }
      report.cases.push(result)
      console.log('PASS ' + JSON.stringify(result))
    }
  }

  await startGateway(false)
  await provision(gateway, 'IPv4 A')
  await provision(peer, 'IPv4 B')
  await startClients()
  await measure('normal', 'direct')
  for (const node of side) node.stop('client')
  gateway.stop('server')
  await startGateway(true)
  await startClients()
  await measure('probe-unreachable', 'relay')
  for (const node of side) node.stop('client')
  gateway.stop('server')
  await startGateway(false)
  await startClients()
  const recovered = await measure('probe-restored', 'direct', soakSeconds > 0)
  if (soakSeconds) await soak(recovered)
  report.passed = true
} catch (error) {
  console.error(error.status === undefined ? error.message : `跨主机验收子命令失败，退出码 ${error.status}`)
  process.exitCode = 1
} finally {
  try {
    for (const node of side.reverse()) node.close()
  } finally {
    writeFileSync(join(work, 'report.json'), JSON.stringify(report, null, 2) + '\n', { mode: 0o600 })
    console.log('验收报告 ' + join(work, 'report.json'))
  }
}
