// 验证已激活设备的过期证书换发、持钥确认及原业务映射恢复。
import assert from 'node:assert/strict'
import { execFileSync, spawn } from 'node:child_process'
import { createHash, X509Certificate } from 'node:crypto'
import { once } from 'node:events'
import { closeSync, mkdirSync, mkdtempSync, openSync, readFileSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { ok, waitFor } from './admin.mjs'
import { artifact, fixture } from './fixture.mjs'
import { allocatePorts, echo, echoTargets } from './network.mjs'

const [server, client] = await Promise.all(process.argv.slice(2).map(file => artifact(resolve(file))))
const work = mkdtempSync(resolve('.ignore/device-certificate-recovery-'))
const run = await fixture(work, { server, client })
const { session, password } = run
const targets = await echoTargets()
const recoveryDir = join(work, 'recovered')
let replacement
let db

function expectStatus(result, status, message) {
  const detail = typeof result.data?.error === 'string' ? `（${result.data.error}）` : ''
  assert.equal(result.status, status, message + detail)
}

function recoveryCertificate(bundle) {
  const python = 'import io,sys,zipfile\nwith zipfile.ZipFile(io.BytesIO(sys.stdin.buffer.read())) as z: print(z.read("client.pem").decode())'
  const chain = execFileSync(process.env.TUNNEL_SMOKE_PYTHON ?? 'python', ['-c', python], { input: bundle, encoding: 'utf8', windowsHide: true })
  return createHash('sha256').update(new X509Certificate(chain).raw).digest('base64url')
}

function runReplacement(bundle) {
  mkdirSync(recoveryDir, { mode: 0o700 })
  const python = [
    'import io,os,pathlib,sys,zipfile',
    'os.umask(0o077)',
    'with zipfile.ZipFile(io.BytesIO(sys.stdin.buffer.read())) as z:',
    '    root = pathlib.Path(sys.argv[1])',
    '    for name in ("client.pem", "client.key", "tunnel-ca.pem"): (root / name).write_bytes(z.read(name))',
  ].join('\n')
  execFileSync(process.env.TUNNEL_SMOKE_PYTHON ?? 'python', ['-c', python, recoveryDir], { input: bundle, windowsHide: true })
  const original = Object.fromEntries(readFileSync(join(work, 'original', 'client.yml'), 'utf8').trim().split('\n')
    .map(line => [line.slice(0, line.indexOf(': ')), JSON.parse(line.slice(line.indexOf(': ') + 2))]))
  const config = {
    ...original, certificate: join(recoveryDir, 'client.pem'), certificate_key: join(recoveryDir, 'client.key'),
    tunnel_ca: join(recoveryDir, 'tunnel-ca.pem'), data_path: join(recoveryDir, 'identity'), log_path: join(recoveryDir, 'logs'),
  }
  const file = join(recoveryDir, 'client.yml')
  writeFileSync(file, Object.entries(config).map(([name, value]) => name + ': ' + JSON.stringify(value)).join('\n') + '\n', { mode: 0o600 })
  const fd = openSync(join(recoveryDir, 'output.log'), 'w', 0o600)
  try {
    const env = Object.fromEntries(Object.entries(process.env).filter(([key]) => !/^(TUNNEL_|XIGEXB_|ROOT_CA_|DATABASE_URL$)/i.test(key)))
    return spawn(client.file, ['run', '--config', file], { cwd: recoveryDir, env, stdio: ['ignore', fd, fd], windowsHide: true })
  } finally {
    closeSync(fd)
  }
}

try {
  await run.startServer()
  const id = await run.startClient('original')
  const base = `/clients/${id}`
  const path = `${base}/certificate/recover`
  const before = ok(await session.request(`${base}/rotation`), '读取恢复前证书')
  assert.equal(before.generation, 1)
  expectStatus(await session.request(path, 'POST', {}), 400, '恢复必须上传新身份凭据')
  expectStatus(await session.credential(path, { password: password + 'invalid' }), 403, '拒绝错误密码')
  expectStatus(await session.credential(path, { password }), 409, '拒绝未过期证书')
  const unused = ok(await session.request('/clients', 'POST', { label: 'unused' }), '登记未使用设备').id
  expectStatus(await session.credential(`/clients/${unused}/certificate/recover`, { password }), 409, '拒绝未激活设备')

  const [port] = await allocatePorts(1)
  const group = ok(await session.request('/port-resources/groups', 'POST', { name: '过期恢复验证', enabled: true, scope: 'global' }), '创建端口组')
  ok(await session.request('/port-resources/entries', 'POST', { group_id: group.id, ports: [port] }), '创建业务端口')
  ok(await session.request('/mappings', 'POST', { enabled: true, label: '证书恢复', path: '/certificate-recovery',
    kind: 'tcp', provider: id, port, target: targets.tcp, relay_protocol: 'tcp' }), '使用原设备创建业务映射')
  await waitFor(() => echo(port).then(() => true, () => false), '原设备 TCP 业务回包')
  db = new DatabaseSync(join(work, 'data', 'state.db'), { timeout: 5000 })
  const now = Math.floor(Date.now() / 1000) - 1
  db.prepare('UPDATE device_identities SET expires_at=? WHERE device=?').run(now, id)
  db.prepare('UPDATE certificates SET expires=? WHERE fingerprint=?').run(now, before.fingerprint)
  db.prepare('INSERT INTO device_access_state(device,enabled,revision) VALUES(?,0,1)').run(id)
  expectStatus(await session.credential(path, { password }), 409, '拒绝暂停接入设备')
  db.prepare('UPDATE device_access_state SET enabled=1 WHERE device=?').run(id)
  db.close()
  db = undefined

  const first = ok(await session.credential(path, { password }), '下载恢复包')
  const repeated = ok(await session.credential(path, { password }), '重新下载恢复包')
  assert.equal(recoveryCertificate(first), recoveryCertificate(repeated))
  const candidate = recoveryCertificate(first)
  assert.notEqual(candidate, before.fingerprint)
  const awaiting = ok(await session.request(`${base}/rotation`), '读取待激活候选证书')
  assert.equal(awaiting.generation, before.generation, '候选签发后仍保留当前代次')
  assert.equal(awaiting.operations[0].candidate_fingerprint, candidate)
  expectStatus(await session.credential(`${base}/certificate`, { password }), 404, '普通下载入口须等待激活')
  replacement = runReplacement(first)
  await waitFor(async () => {
    assert.equal(replacement.exitCode, null, '替代设备运行中')
    const current = ok(await session.request(`${base}/rotation`), '核对重新上线的证书代次')
    return current.generation === before.generation + 1 && current.fingerprint === candidate
  }, '相同设备尚未使用恢复证书完成控制持钥认证')
  await waitFor(() => echo(port).then(() => true, () => false), '原映射尚未恢复业务回包')
  await run.revokeClient(id)
  expectStatus(await session.credential(path, { password }), 409, '拒绝永久吊销设备')
  console.log('PASS 新凭据校验、暂停与吊销拒绝、候选包可重取、控制持钥确认、同一设备与映射恢复')
  console.log(work)
} finally {
  db?.close()
  if (replacement && replacement.pid && replacement.exitCode === null && replacement.signalCode === null) {
    const done = once(replacement, 'exit', { signal: AbortSignal.timeout(10000) })
    replacement.kill()
    await done
  }
  targets.close()
  await run.close()
}
