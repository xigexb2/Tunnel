import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { createSocket } from 'node:dgram'
import { once } from 'node:events'
import { request as httpRequest } from 'node:http'
import { createServer as httpsServer } from 'node:https'
import { connect, createServer } from 'node:net'

export const host = '127.0.0.1'
export const loopback = port => host + ':' + port

export async function listen(server) {
  server.listen(0, host)
  await once(server, 'listening')
  return server.address().port
}

export async function udpListen(socket, port = 0) {
  socket.bind(port, host)
  await once(socket, 'listening')
  return socket.address().port
}

// 同时预留 TCP 和 UDP，避免选择另一种传输已占用的端口。
export async function allocatePorts(count) {
  const reservations = []
  const ports = []
  try {
    while (ports.length < count) {
      const tcp = createServer()
      const udp = createSocket('udp4')
      reservations.push([tcp, udp])
      const port = await listen(tcp)
      try {
        await udpListen(udp, port)
        ports.push(port)
      } catch (error) {
        if (error.code !== 'EADDRINUSE' || reservations.length > count * 2) throw error
      }
    }
    return ports
  } finally {
    await Promise.all(reservations.flatMap(([tcp, udp]) => [
      new Promise(resolve => tcp.close(resolve)), new Promise(resolve => udp.close(resolve)),
    ]))
  }
}

export function reverseProxy(keys, adminTarget) {
  return httpsServer(keys, (incoming, outgoing) => {
    const target = adminTarget()
    if (!target) {
      outgoing.writeHead(503).end()
      return
    }
    const backend = httpRequest({
      ...target, path: incoming.url, method: incoming.method, agent: false,
      headers: {
        ...incoming.headers,
        'x-real-ip': incoming.socket.remoteAddress,
        'x-forwarded-proto': 'https',
      },
    }, response => {
      outgoing.writeHead(response.statusCode, response.headers)
      response.pipe(outgoing)
      response.on('error', () => outgoing.destroy())
    })
    backend.on('error', () => {
      if (outgoing.headersSent) outgoing.destroy()
      else outgoing.writeHead(502).end()
    })
    outgoing.once('close', () => backend.destroy())
    incoming.pipe(backend)
  })
}

export async function echo(port, timeout = 8_000) {
  const socket = connect(port, host)
  const expected = randomBytes(128 * 1024)
  const chunks = []
  let total = 0
  socket.setTimeout(timeout, () => socket.destroy(new Error('等待 TCP 回包超时')))
  try {
    await once(socket, 'connect', { signal: AbortSignal.timeout(timeout) })
    socket.write(expected)
    for await (const chunk of socket) {
      chunks.push(chunk)
      total += chunk.length
      if (total >= expected.length) break
    }
    assert.equal(total, expected.length, 'TCP 回包长度')
    assert(Buffer.concat(chunks).equals(expected), 'TCP 回包内容')
  } finally {
    socket.destroy()
  }
}

export async function echoDatagram(port) {
  const socket = createSocket('udp4')
  try {
    socket.connect(port, host)
    await once(socket, 'connect', { signal: AbortSignal.timeout(2_000) })
    for (const size of [17, 511, 1200]) {
      const expected = randomBytes(size)
      const pending = once(socket, 'message', { signal: AbortSignal.timeout(4_000) })
      socket.send(expected)
      const [actual] = await pending
      assert(actual.equals(expected), 'UDP 回包内容与边界')
    }
  } finally {
    socket.close()
  }
}

export async function echoTargets() {
  const sockets = new Set()
  const tcp = createServer(socket => {
    sockets.add(socket)
    socket.on('error', () => {})
    socket.once('close', () => sockets.delete(socket))
    socket.pipe(socket)
  })
  const udp = createSocket('udp4')
  udp.on('message', (message, sender) => udp.send(message, sender.port, sender.address))
  const tcpPort = await listen(tcp)
  try {
    const udpPort = await udpListen(udp)
    return {
      tcp: loopback(tcpPort), udp: loopback(udpPort),
      close() {
        for (const socket of sockets) socket.destroy()
        tcp.close()
        udp.close()
      },
    }
  } catch (error) {
    tcp.close()
    udp.close()
    throw error
  }
}
