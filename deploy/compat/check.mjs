import assert from 'node:assert/strict'
import { lstatSync, mkdirSync, mkdtempSync, realpathSync, writeFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { artifact, fixture } from './fixture.mjs'
import {
  verifyAutomaticRelay, verifyLegacyVisitorRejection, verifyRelay, verifyVisitorPortOccupation,
  verifyVisitors, verifyXtcp,
} from './business.mjs'
import { echo, echoDatagram, echoTargets } from './network.mjs'
import { waitFor } from './admin.mjs'

const usage = 'node deploy/compat/check.mjs <旧服务端> <旧客户端> <新服务端> <新客户端>\n' +
  'node deploy/compat/check.mjs --pqc-only <新服务端> <新客户端>'
const args = process.argv.slice(2)
if (args.length === 1 && ['-h', '--help'].includes(args[0])) {
  console.log(usage)
  process.exit(0)
}
const pqcOnly = args[0] === '--pqc-only'
assert.equal(args.length, pqcOnly ? 3 : 4, usage)
const artifactNames = pqcOnly ? ['新服务端', '新客户端'] : ['旧服务端', '旧客户端', '新服务端', '新客户端']
const artifacts = await Promise.all((pqcOnly ? args.slice(1) : args).map(file => artifact(realpathSync(resolve(file)))))
const [candidateServer, candidateClient] = artifacts.slice(-2)
const [previousServer, previousClient] = pqcOnly ? [] : artifacts
const pqc = candidateServer.pqc
if (pqcOnly) assert(pqc, '候选服务端须支持 PQC 根 CA 初始化')
if (!pqcOnly) assert(previousServer.sha256 !== candidateServer.sha256 || previousClient.sha256 !== candidateClient.sha256,
  '候选构建与基线至少有一个发布产物不同')
const project = resolve(import.meta.dirname, '../..')
const scratch = join(project, '.ignore')
mkdirSync(scratch, { recursive: true })
assert(!lstatSync(scratch).isSymbolicLink() && dirname(realpathSync(scratch)) === realpathSync(project),
  '验证输出目录须在项目正下方')
const work = mkdtempSync(join(scratch, 'tunnel-compat-'))
const matrix = pqc ? [['candidate', 'PQC 服务端 × PQC 客户端', candidateServer, candidateClient]] : [
  ['baseline', '旧服务端 × 旧客户端', previousServer, previousClient],
  ['old-client', '新服务端 × 旧客户端', candidateServer, previousClient],
  ['old-server', '旧服务端 × 新客户端', previousServer, candidateClient],
  ['candidate', '新服务端 × 新客户端', candidateServer, candidateClient],
]
const report = { artifacts: [], cases: [], passed: false }
for (const [index, { version, sha256 }] of artifacts.entries()) {
  report.artifacts.push({ role: artifactNames[index], version, sha256 })
}
console.log('验收记录 ' + work)

let active
let targets
function stopTargets() {
  const current = targets
  targets = undefined
  current?.close()
}

function stop() {
  const run = active
  active = undefined
  return run?.close()
}
for (const [signal, code] of [['SIGINT', 130], ['SIGTERM', 143]]) {
  process.once(signal, () => {
    stopTargets()
    Promise.resolve(stop()).finally(() => process.exit(code))
  })
}

async function runCase(name, body, options) {
  const directory = join(work, name)
  mkdirSync(directory, { mode: 0o700 })
  const result = { name, status: 'failed' }
  report.cases.push(result)
  active = await fixture(directory, { ...options, candidateServer, candidateClient, previousClient, pqc })
  result.enrollments = active.enrollments
  try {
    await body(active)
  } finally {
    await stop()
  }
  result.status = 'passed'
}

async function verifyTraffic(run, relayPort, failure) {
  await run.waitClients()
  await waitFor(async () => {
    try {
      await echo(relayPort)
      await echoDatagram(relayPort)
      return true
    } catch {
      return false
    }
  }, failure)
}

async function switchServer(run, nextServer) {
  await run.stopServer()
  await run.startServer(nextServer)
  await run.waitClients()
}

try {
  targets = await echoTargets()
  for (const [name, title, server, client] of matrix) {
    console.log(title)
    await runCase(name, async run => {
      const testingLegacyClient = name === 'old-client'
      await run.startServer(testingLegacyClient ? previousServer : server)
      if (name === 'candidate') await run.verifyEnrollmentTransport()
      const kcp = server.help.includes('--kcp-relay') && client.help.includes('--relay-kcp-mtu')
      const provider = await run.startClient(client, 'provider', kcp, pqc)
      const visitor = await run.startClient(client, 'visitor', kcp)
      await verifyVisitors(run.session, provider, visitor, run.gateway, targets,
        testingLegacyClient ? () => switchServer(run, server) : undefined)
      const relayPort = await verifyRelay(run.session, provider, targets, kcp)
      if (testingLegacyClient) {
        await verifyLegacyVisitorRejection(run.session, provider, visitor, run.gateway, targets)
      } else if (name === 'candidate') {
        await verifyVisitorPortOccupation(run.session, provider, visitor, run.gateway, targets)
      }
      await run.renewClient(provider)
      await verifyTraffic(run, relayPort, '证书续期后现有映射未恢复')
      console.log('  PASS 客户端证书续期、本地身份提交及 TCP/UDP 回包')
    })
  }

  const xtcp = [['xtcp-candidate', candidateServer, 'direct'], ['xtcp-fallback', candidateServer, 'relay']]
  if (!pqc) xtcp.push(['xtcp-baseline', previousServer, 'direct'])
  for (const [name, server, path] of xtcp) {
    await runCase(name, async run => {
      await run.startServer(pqc ? server : previousServer)
      const provider = await run.startClient(pqc ? candidateClient : previousClient, 'provider-client', false)
      const visitor = await run.startClient(candidateClient, 'candidate-client', false)
      await verifyXtcp(run.session, provider, visitor, run.gateway, targets.tcp, path,
        !pqc && server !== previousServer ? () => switchServer(run, server) : undefined)
    }, { discardProbes: path === 'relay' })
  }

  await runCase('automatic-relay', async run => {
    await run.startServer(pqc ? candidateServer : previousServer)
    const provider = await run.startClient(candidateClient, 'automatic-client', false)
    await verifyAutomaticRelay(run, provider, targets)
  }, { automaticRelay: true })

  if (!pqc) await runCase('rollback', async run => {
    await run.startServer(previousServer)
    const provider = await run.startClient(candidateClient, 'retained-client', false)
    const relayPort = await verifyRelay(run.session, provider, targets, false)
    await run.stopServer()
    const snapshot = run.backupServer()
    await run.startServer(candidateServer)
    await verifyTraffic(run, relayPort, '升级后现有映射未恢复')
    await run.stopServer()
    run.restoreServer(snapshot)
    await run.startServer(previousServer)
    await verifyTraffic(run, relayPort, '回滚后现有映射未恢复')
    console.log('  PASS 回滚旧服务端后原客户端、身份和映射恢复 TCP/UDP 业务')
  })
  report.passed = true
  console.log(pqc ? 'PASS PQC 领证与传输检查' : 'PASS 同大版本发布兼容检查')
} catch (error) {
  console.error(error.message)
  process.exitCode = 1
} finally {
  stopTargets()
  try {
    await stop()
  } finally {
    writeFileSync(join(work, 'report.json'), JSON.stringify(report, null, 2) + '\n', { mode: 0o600 })
  }
}
