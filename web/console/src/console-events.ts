import { ApiError, projectRequest, type Device, type Mapping, type Status } from './api'

export type ConsoleSnapshot = {
  status: Status
  devices: Device[]
  mappings: Mapping[]
}

type Updates = {
  snapshot: (value: ConsoleSnapshot) => void
  current: () => void
  refresh: () => Promise<void>
  refreshReady: () => boolean
}

const eventLimit = 1024 * 1024

// 使用 Fetch 保留项目选择请求头，并在重连时携带同一项目的事件编号。
export function followConsoleEvents(signal: AbortSignal, updates: Updates) {
  let cursor: string | undefined
  let retry = 1_000
  let reconnect: ReturnType<typeof setTimeout> | undefined

  async function follow() {
    if (signal.aborted) return
    try {
      await readEvents('/events', cursor, signal, (kind, id, data) => {
        if (kind === 'access_changed') throw new ApiError(Number(data), '实时访问权限已变更')
        if (kind === 'snapshot_limit') throw new ApiError(413, '管理快照超出实时传输上限')
        if (kind === 'current') {
          if (updates.refreshReady()) updates.current()
          return
        }
        if (kind !== 'snapshot' && kind !== 'reset') return
        const snapshot = JSON.parse(data) as ConsoleSnapshot
        if (!snapshot.status || !Array.isArray(snapshot.devices) || !Array.isArray(snapshot.mappings)) {
          throw new Error('管理快照格式无效')
        }
        cursor = id
        retry = 1_000
        if (updates.refreshReady()) updates.snapshot(snapshot)
      })
    } catch (error) {
      if (signal.aborted) return
      if (error instanceof ApiError && [401, 403].includes(error.status)) {
        await updates.refresh().catch(() => undefined)
      }
      if (error instanceof ApiError && [404, 413].includes(error.status)) retry = 12_000
    }
    if (signal.aborted) return
    if (updates.refreshReady()) await updates.refresh().catch(() => undefined)
    if (signal.aborted) return
    reconnect = setTimeout(() => void follow(), retry)
    retry = Math.min(retry * 2, 12_000)
  }

  const metadata = setInterval(() => {
    if (updates.refreshReady()) void updates.refresh().catch(() => undefined)
  }, 30_000)
  signal.addEventListener('abort', () => {
    clearTimeout(reconnect)
    clearInterval(metadata)
  }, { once: true })
  void follow()
}

export async function readEvents(
  path: string,
  cursor: string | undefined,
  signal: AbortSignal,
  event: (kind: string, id: string | undefined, data: string) => void,
) {
  const project = projectRequest()
  const inactivity = new AbortController()
  const active = AbortSignal.any([signal, project.signal, inactivity.signal])
  let watchdog: ReturnType<typeof setTimeout> | undefined
  function renew() {
    clearTimeout(watchdog)
    watchdog = setTimeout(() => inactivity.abort(), 22_000)
  }
  renew()
  try {
    const headers = new Headers(project.headers)
    headers.set('Accept', 'text/event-stream')
    if (cursor) headers.set('Last-Event-ID', cursor)
    const response = await fetch('/api/v1' + path, { headers, signal: active, cache: 'no-store' })
    if (!response.ok) throw new ApiError(response.status, '连接实时管理接口失败')
    if (!response.body || !response.headers.get('content-type')?.startsWith('text/event-stream')) {
      throw new ApiError(404, '实时管理接口不可用')
    }
    const reader = response.body.getReader()
    const decoder = new TextDecoder()
    let pending = ''
    let kind = ''
    let id: string | undefined
    let data = ''
    try {
      while (true) {
        const next = await reader.read()
        if (next.done) break
        active.throwIfAborted()
        renew()
        pending += decoder.decode(next.value, { stream: true })
        const lines = pending.split('\n')
        pending = lines.pop() ?? ''
        for (const raw of lines) {
          const line = raw.endsWith('\r') ? raw.slice(0, -1) : raw
          if (!line) {
            if (data) event(kind, id, data.slice(0, -1))
            kind = ''
            id = undefined
            data = ''
          } else if (line.startsWith('event:')) kind = line.slice(6).trim()
          else if (line.startsWith('id:')) id = line.slice(3).trim()
          else if (line.startsWith('data:')) data += line.slice(line[5] === ' ' ? 6 : 5) + '\n'
          if (data.length > eventLimit) throw new Error('实时管理事件超出大小上限')
        }
        if (pending.length > eventLimit) throw new Error('实时管理事件超出大小上限')
      }
    } finally {
      void reader.cancel().catch(() => undefined)
      reader.releaseLock()
    }
  } finally {
    clearTimeout(watchdog)
  }
}
