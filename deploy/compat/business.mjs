import assert from 'node:assert/strict'
import { mappingGrant, ok, waitFor } from './admin.mjs'
import { allocatePorts, echo, echoDatagram, loopback } from './network.mjs'

function saveMapping(session, mapping) {
  return session.request('/mappings', 'POST', { enabled: true, label: mapping.path.slice(1), ...mapping })
}

function retryTraffic(test, description) {
  return waitFor(async () => {
    try {
      await test()
      return true
    } catch {
      return false
    }
  }, description)
}

export async function verifyRelay(session, provider, targets, includeKcp) {
  const protocols = ['tcp', 'wss', 'websocket', 'quic']
  if (includeKcp) protocols.push('kcp')
  const ports = await allocatePorts(protocols.length)
  const group = ok(await session.request('/port-resources/groups', 'POST', {
    name: '协议兼容测试', enabled: true, scope: 'global',
  }), '创建原生映射端口组')
  ok(await session.request('/port-resources/entries', 'POST', { group_id: group.id, ports }), '添加原生映射端口')
  for (const [index, relayProtocol] of protocols.entries()) {
    const port = ports[index]
    for (const kind of ['tcp', 'udp']) {
      const path = '/relay-' + relayProtocol + '-' + kind
      ok(await saveMapping(session, {
        path, kind, provider, port, target: targets[kind], relay_protocol: relayProtocol,
      }), '创建工作中继映射 ' + path)
      await waitFor(async () => ok(await session.request('/mappings'), '读取原生映射').some(row =>
        row.path === path && row.listening && row.effective_relay_protocol === relayProtocol),
      '原生映射未监听 ' + path)
    }
    await retryTraffic(() => echo(port), relayProtocol + ' 中继 TCP 回包失败')
    await retryTraffic(() => echoDatagram(port), relayProtocol + ' 中继 UDP 回包失败')
    console.log('  PASS 中继 ' + relayProtocol + ' TCP/UDP 业务回包')
  }
  return ports[0]
}

export async function verifyAutomaticRelay(run, provider, targets) {
  const [port, explicitPort] = await allocatePorts(2)
  const { session } = run
  const group = ok(await session.request('/port-resources/groups', 'POST', {
    name: '默认中继测试', enabled: true, scope: 'global',
  }), '创建默认中继测试端口组')
  ok(await session.request('/port-resources/entries', 'POST', {
    group_id: group.id, ports: [port, explicitPort],
  }), '添加默认中继测试端口')
  for (const kind of ['tcp', 'udp']) {
    ok(await saveMapping(session, { path: '/automatic-' + kind, kind, provider, port, target: targets[kind] }),
      '创建默认中继映射')
  }
  await retryTraffic(() => echo(port), '旧服务端 9652/TCP 上的自动中继回包失败')
  await retryTraffic(() => echoDatagram(port), '旧服务端 9652/TCP 上的自动中继 UDP 业务回包失败')
  const explicitKcp = await saveMapping(session, {
    path: '/explicit-kcp', kind: 'tcp', provider, port: explicitPort, target: targets.tcp, relay_protocol: 'kcp',
  })
  assert([200, 400, 409].includes(explicitKcp.status), '显式 KCP 应生效或明确拒绝')
  await assert.rejects(echo(explicitPort, 3_000), '显式 KCP 不能自动改用 TCP')
  await run.revokeClient(provider)
  await assert.rejects(echo(port, 3_000), '客户端撤权后自动中继不能回包')
  console.log('  PASS 旧服务端 KCP 缺席时经认证的 9652/TCP 回包、显式 KCP 与撤权边界')
}

async function visitorMapping(session, provider, visitor, gateway, options) {
  const { kind, port, scheme, suffix, target } = options
  const path = '/' + kind + '-' + scheme + suffix
  ok(await saveMapping(session, { path, kind, provider, target }), '创建访问者映射 ' + path)
  ok(await session.request(mappingGrant(path, visitor), 'PUT', {
    enabled: true, listen: loopback(port), gateway_endpoint: scheme + '://' + loopback(gateway),
  }), '下发访问者授权 ' + path)
  return path
}

export async function verifyVisitors(session, provider, visitor, gateway, targets) {
  const schemes = ['tls', 'wss', 'quic']
  const ports = await allocatePorts(schemes.length * 2)
  for (const [index, scheme] of schemes.entries()) {
    const tcp = ports[index * 2]
    const udp = ports[index * 2 + 1]
    await visitorMapping(session, provider, visitor, gateway, {
      kind: 'stcp', port: tcp, scheme, suffix: '', target: targets.tcp,
    })
    await visitorMapping(session, provider, visitor, gateway, {
      kind: 'sudp', port: udp, scheme, suffix: '', target: targets.udp,
    })
    await retryTraffic(() => echo(tcp), scheme + ' STCP 回包失败')
    await retryTraffic(() => echoDatagram(udp), scheme + ' SUDP 回包失败')
    console.log('  PASS 访问者 ' + scheme + ' STCP/SUDP 业务回包')
  }
}

export async function verifyXtcp(session, first, second, gateway, target, expected) {
  const ports = await allocatePorts(2)
  for (const [index, [provider, visitor]] of [[first, second], [second, first]].entries()) {
    const port = ports[index]
    const path = await visitorMapping(session, provider, visitor, gateway, {
      kind: 'xtcp', port, scheme: 'wss', suffix: '-' + index, target,
    })
    await waitFor(async () => {
      try {
        await echo(port)
      } catch {
        return false
      }
      return (await session.p2p(path))?.last_path === expected
    }, 'XTCP 未在预期路径回包 ' + expected + ' ' + path)
    console.log('  PASS XTCP ' + (index + 1) + ' 方向 ' + expected + ' 业务回包')
  }
}
