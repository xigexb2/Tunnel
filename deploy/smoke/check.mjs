import assert from 'node:assert/strict'
import { lstatSync, mkdirSync, mkdtempSync, realpathSync, writeFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { artifact, fixture } from './fixture.mjs'
import {
  verifyAutomaticRelay, verifyRelay, verifyVisitorPortOccupation,
  verifyVisitors, verifyXtcp,
} from './business.mjs'
import { echo, echoDatagram, echoTargets } from './network.mjs'
import { waitFor } from './admin.mjs'

const usage = 'node deploy/smoke/check.mjs <服务端> <客户端>'
const args = process.argv.slice(2)
if (args.length === 1 && ['-h', '--help'].includes(args[0])) {
  console.log(usage)
  process.exit(0)
}
assert.equal(args.length, 2, usage)
const artifactNames = ['服务端', '客户端']
const artifacts = await Promise.all(args.map(file => artifact(realpathSync(resolve(file)))))
const [server, client] = artifacts
const project = resolve(import.meta.dirname, '../..')
const scratch = join(project, '.ignore')
mkdirSync(scratch, { recursive: true })
assert(!lstatSync(scratch).isSymbolicLink() && dirname(realpathSync(scratch)) === realpathSync(project),
  '验证输出目录须在项目正下方')
const work = mkdtempSync(join(scratch, 'tunnel-smoke-'))
const report = { artifacts: [], cases: [], passed: false }
for (const [index, { sha256 }] of artifacts.entries()) {
  report.artifacts.push({ role: artifactNames[index], sha256 })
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
  active = await fixture(directory, { ...options, server, client })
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

try {
  targets = await echoTargets()
  await runCase('transport', async run => {
    await run.startServer()
    await run.verifyEnrollmentTransport()
    const provider = await run.startClient('provider', { kcp: true, localKey: true })
    const visitor = await run.startClient('visitor', { kcp: true })
    await verifyVisitors(run.session, provider, visitor, run.gateway, targets)
    const relayPort = await verifyRelay(run.session, provider, targets)
    await verifyVisitorPortOccupation(run.session, provider, visitor, run.gateway, targets)
    await run.renewClient(provider)
    await verifyTraffic(run, relayPort, '证书续期后现有映射未恢复')
    console.log('  PASS 客户端证书续期、本地身份提交及 TCP/UDP 回包')
    await run.stopServer()
    await assert.rejects(echo(relayPort, 3_000), '网关停止时业务中继应断开')
    await run.startServer()
    await verifyTraffic(run, relayPort, '网关重启后原客户端未恢复')
    console.log('  PASS 网关重启后原客户端自动重连并恢复 TCP/UDP')
  })

  for (const path of ['direct', 'relay']) {
    await runCase('xtcp-' + path, async run => {
      await run.startServer()
      const provider = await run.startClient('provider')
      const visitor = await run.startClient('visitor')
      await verifyXtcp(run.session, provider, visitor, run.gateway, targets.tcp, path)
    }, { discardProbes: path === 'relay' })
  }

  await runCase('automatic-relay', async run => {
    await run.startServer()
    const provider = await run.startClient('automatic-client')
    await verifyAutomaticRelay(run, provider, targets)
  }, { automaticRelay: true })

  report.passed = true
  console.log('PASS PQC 领证与传输检查')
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
