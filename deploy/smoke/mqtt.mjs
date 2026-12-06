import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { chownSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs'
import { basename, join, resolve } from 'node:path'
import { ok, waitFor } from './admin.mjs'
import { artifact, fixture } from './fixture.mjs'
import { allocatePorts, echo, echoDatagram, echoTargets, host, loopback } from './network.mjs'

const args = process.argv.slice(2)
const usage = 'node deploy/smoke/mqtt.mjs <服务端> <客户端> <支持 PQC 的 Mosquitto 镜像>'
if (args.includes('--help')) {
  console.log(usage)
  process.exit(0)
}
assert.equal(args.length, 3, usage)
assert.equal(process.platform, 'linux', 'Broker 验收要求 Linux Docker 宿主机网络')

const [server, client] = await Promise.all(args.slice(0, 2).map(name => artifact(resolve(name))))
const image = args[2]
const report = {
  artifacts: { server: server.sha256, client: client.sha256, broker: docker(['image', 'inspect', '--format', '{{.Id}}', image]).trim() },
  cases: [], passed: false,
}
const scratch = resolve('.ignore')
mkdirSync(scratch, { recursive: true })
const work = mkdtempSync(join(scratch, 'mqtt-smoke-'))
const broker = basename(work).toLowerCase()
const directory = join(work, 'broker')
mkdirSync(directory, { mode: 0o700 })
const uid = process.getuid() || 1883
const gid = process.getuid() === 0 ? 1883 : process.getgid()
chownSync(directory, uid, gid)
const [port, mappingPort] = await allocatePorts(2)
const makePassword = () => randomBytes(24).toString('base64url')
const serverPassword = makePassword()
const clientPassword = makePassword()
const config = join(work, 'mqtt.yml')
let run
let targets
let started = false

function command(program, args, options) {
  return execFileSync(program, args, { encoding: 'utf8', stdio: ['pipe', 'pipe', 'pipe'], timeout: 25_000, ...options })
}

function docker(args) {
  return command('docker', args)
}

function writeBroker(name, value) {
  const file = join(directory, name)
  writeFileSync(file, value, { mode: 0o600 })
  chownSync(file, uid, gid)
}

function issueBrokerCertificate() {
  const root = join(directory, 'ca.pem')
  const rootKey = join(work, 'broker-root.key')
  const key = join(directory, 'server.key')
  const csr = join(work, 'broker.csr')
  const ext = join(work, 'broker.ext')
  writeFileSync(ext, `basicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:${host}\n`)
  command('openssl', ['req', '-x509', '-newkey', 'ML-DSA-87', '-noenc', '-days', '1', '-subj', '/CN=MQTT smoke root',
    '-addext', 'basicConstraints=critical,CA:TRUE', '-addext', 'keyUsage=critical,keyCertSign,cRLSign', '-out', root, '-keyout', rootKey])
  command('openssl', ['req', '-newkey', 'ML-DSA-87', '-noenc', '-subj', `/CN=${host}`, '-out', csr, '-keyout', key])
  command('openssl', ['x509', '-req', '-days', '1', '-in', csr, '-CA', root, '-CAkey', rootKey, '-set_serial', '1',
    '-extfile', ext, '-out', join(directory, 'server.pem')])
  for (const name of ['ca.pem', 'server.pem', 'server.key']) {
    writeBroker(name, readFileSync(join(directory, name)))
  }
  return root
}

function startBroker(topics) {
  assert.equal(topics.length, 4, '部署包应包含上下行的引导与会话主题')
  const [bootstrapUp, sessionUp, bootstrapDown, sessionDown] = topics
  writeBroker('acl', `user gateway\ntopic read ${bootstrapUp}\ntopic read ${sessionUp}\ntopic write ${bootstrapDown}\n` +
    `topic write ${sessionDown}\n\nuser device\ntopic write ${bootstrapUp}\ntopic write ${sessionUp}\n` +
    `topic read ${bootstrapDown}\ntopic read ${sessionDown}\n`)
  writeBroker('passwords', `gateway:${serverPassword}\ndevice:${clientPassword}\n`)
  const mount = `${directory}:/fixture`
  const user = `${uid}:${gid}`
  docker(['run', '--rm', '--network', 'none', '--pull', 'never', '--user', user, '-v', mount,
    '--entrypoint', 'mosquitto_passwd', image, '-U', '/fixture/passwords'])
  writeBroker('mosquitto.conf', `listener ${port} ${host}\nallow_anonymous false\npassword_file /fixture/passwords\n` +
    'acl_file /fixture/acl\ncertfile /fixture/server.pem\nkeyfile /fixture/server.key\ntls_version tlsv1.3\n' +
    'log_dest stdout\nlog_type all\nconnection_messages false\n')
  // 仅为本次 Broker 容器显式启用纯 ML-KEM-1024 和对应的签名、加密套件。
  writeBroker('openssl.cnf', `config_diagnostics = 1
openssl_conf = openssl_init

[openssl_init]
ssl_conf = ssl_configuration

[ssl_configuration]
system_default = tls_configuration

[tls_configuration]
Groups = MLKEM1024
Ciphersuites = TLS_AES_256_GCM_SHA384
SignatureAlgorithms = mldsa87
`)
  docker(['run', '-d', '--name', broker, '--network', 'host', '--pull', 'never', '--user', user,
    '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges', '--read-only', '-v', mount + ':ro',
    '-e', 'OPENSSL_CONF=/fixture/openssl.cnf',
    '--entrypoint', 'mosquitto', image, '-c', '/fixture/mosquitto.conf'])
  started = true
}

async function verifyBroker(root) {
  await waitFor(() => {
    try {
      command('openssl', ['s_client', '-brief', '-connect', loopback(port), '-tls1_3', '-groups', 'MLKEM1024',
        '-ciphersuites', 'TLS_AES_256_GCM_SHA384', '-sigalgs', 'mldsa87',
        '-verify_return_error', '-verify_ip', host, '-CAfile', root], { input: '', timeout: 3_000 })
      return true
    } catch {
      return false
    }
  }, 'Broker 未通过 ML-DSA-87 证书校验及 MLKEM1024、AES-256-GCM TLS 1.3 握手', 15_000)
}

function sessionTopics() {
  const log = docker(['logs', broker])
  return new Set(log.match(/xigexb\/tunnel\/v1\/[^\s'()]+\/session\/[^\s'/()]+\/(?:up|down)/g)
    ?.filter(topic => !topic.includes('/+/')) ?? [])
}

async function verifyTraffic() {
  await waitFor(async () => {
    try {
      await echo(mappingPort)
      await echoDatagram(mappingPort)
      return true
    } catch {
      return false
    }
  }, 'MQTT 工作中继未完成 TCP/UDP 回包', 90_000)
}

async function waitForActivity(check, description) {
  return waitFor(async () => {
    const result = ok(await run.session.request('/mqtt-relays'), '查询 MQTT 中继运行状态')
    const relay = result.items.find(item => item.id === 'smoke')
    assert(relay?.activity, '启用的 MQTT 中继须返回运行状态')
    return check(relay.activity) && relay.activity
  }, description, 45_000)
}

function passed(name) {
  report.cases.push(name)
  console.log('PASS ' + name)
}

try {
  const root = issueBrokerCertificate()
  const credentials = { gateway: serverPassword, device: clientPassword }
  for (const [username, password] of Object.entries(credentials)) {
    writeFileSync(join(work, username + '.txt'), password + '\n', { mode: 0o600 })
  }
  writeFileSync(config, JSON.stringify({ smoke: {
    label: 'MQTT smoke', owner: 'admin', namespace: 'smoke', host, port, server_name: host, ca_pem: root,
    server: { username: 'gateway', password_file: 'gateway.txt' },
    clients: { device: { username: 'device', password_file: 'device.txt' } },
  } }), { mode: 0o600 })
  targets = await echoTargets()
  run = await fixture(work, { server, client })
  await run.startServer({ mqtt_profiles: config })
  const provider = await run.prepareMqttClient('mqtt-device', {
    type: 'mqtt', profile_id: 'smoke', authentication: 'independent', credential_ref: 'device',
  })
  startBroker(provider.topics)
  await verifyBroker(root)
  await waitForActivity(activity => activity.waiting_devices === 1 && activity.online_devices === 0
    && Number.isInteger(activity.observed_at), '订阅引导主题后应等待设备接入')
  await provider.start()
  const { id: group } = ok(await run.session.request('/port-resources/groups', 'POST', {
    name: 'MQTT smoke', enabled: true, scope: 'global',
  }), '新建 MQTT 验收端口组')
  ok(await run.session.request('/port-resources/entries', 'POST', { group_id: group, ports: [mappingPort] }),
    '加入 MQTT 验收映射端口')
  for (const kind of ['tcp', 'udp']) {
    ok(await run.session.request('/mappings', 'POST', {
      path: '/mqtt-smoke-' + kind, label: 'MQTT smoke ' + kind, kind, provider: provider.id,
      port: mappingPort, target: targets[kind], enabled: true, relay_protocol: 'mqtt',
    }), '创建 MQTT 验收映射')
  }
  await verifyTraffic()
  const online = await waitForActivity(activity => activity.online_devices === 1
    && Number.isInteger(activity.last_connected_at), '设备控制就绪后应显示在线与连接时间')
  const before = sessionTopics()
  assert(before.size >= 2, 'Broker 须记录真实会话主题')
  passed('MQTT 5 Broker 双账号 ACL、PQC 控制与 TCP/UDP 回包')

  docker(['stop', '--timeout', '5', broker])
  await assert.rejects(echo(mappingPort, 3_000), 'Broker 停止时 MQTT 中继应停止回包')
  await waitForActivity(activity => activity.online_devices === 0
    && ['broker_connection', 'disconnected'].includes(activity.last_failure?.stage)
    && activity.last_failure.at >= online.last_connected_at, 'Broker 停止后应显示断开或重新连接阶段')
  docker(['start', broker])
  await verifyBroker(root)
  await verifyTraffic()
  await waitForActivity(activity => activity.online_devices === 1
    && activity.last_connected_at >= online.last_connected_at, 'Broker 恢复后应重新显示在线')
  assert([...sessionTopics()].some(topic => !before.has(topic)), 'Broker 恢复应协商新的会话主题')
  passed('Broker 重启后自动恢复并协商新会话主题')

  await run.renewClient(provider.id)
  await verifyTraffic()
  await waitForActivity(activity => activity.online_devices === 1, '证书轮换后设备应恢复在线状态')
  passed('MQTT 客户端证书轮换后继续转发')
  await run.revokeClient(provider.id)
  await assert.rejects(echo(mappingPort, 3_000), '已撤权 MQTT 客户端应停止转发')
  await waitForActivity(activity => activity.online_devices === 0, '已撤权设备应退出在线状态')
  passed('MQTT 客户端撤权后拒绝转发')
  passed('MQTT 管理 API 报告等待、在线、Broker 断开、恢复与撤权')
  report.passed = true
} catch (error) {
  console.error(error.status === undefined ? error.message : `MQTT 验收子命令失败，退出码 ${error.status}`)
  process.exitCode = 1
} finally {
  try {
    await run?.close()
  } finally {
    targets?.close()
    try {
      if (started) docker(['rm', '-f', broker])
    } finally {
      writeFileSync(join(work, 'report.json'), JSON.stringify(report, null, 2) + '\n', { mode: 0o600 })
      console.log('验收报告 ' + join(work, 'report.json'))
    }
  }
}
