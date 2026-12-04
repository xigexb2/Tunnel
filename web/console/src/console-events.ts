import { ApiError, projectRequest, type ConsoleSnapshot } from './api'

type Updates = {
  snapshot: (value: ConsoleSnapshot) => void
  current: () => void
  refresh: () => Promise<void>
  refreshMetadata: () => Promise<void>
  refreshReady: () => boolean
  snapshotRevision: () => number
}

const eventLimit = 1024 * 1024
const lineLimit = eventLimit + 'data: \r'.length

// 使用 Fetch 保留项目选择请求头，并在重连时携带同一项目的事件编号。
export function followConsoleEvents(signal: AbortSignal, updates: Updates) {
  let cursor: string | undefined
  let retry = 1_000
  let reconnect: ReturnType<typeof setTimeout> | undefined
  let live = false

  async function follow() {
    if (signal.aborted) return
    let pending: { id: string | undefined; snapshot: ConsoleSnapshot; revision: number } | undefined
    let accessChanged = false
    let superseded = false
    try {
      await readEvents('/events', cursor, signal, (kind, id, data) => {
        if (kind === 'access_changed') throw new ApiError(Number(data), '实时访问权限已变更')
        if (kind === 'snapshot_limit') throw new ApiError(413, '管理快照超出实时传输上限')
        if (kind === 'snapshot' || kind === 'reset') {
          const snapshot = JSON.parse(data) as ConsoleSnapshot
          if (!snapshot.status || !Array.isArray(snapshot.clients) || !Array.isArray(snapshot.mappings)) {
            throw new Error('管理快照格式无效')
          }
          // 页面刷新或保存期间只保留最新快照，收到下一条实时状态时再应用。
          pending = { id, snapshot, revision: updates.snapshotRevision() }
          retry = 1_000
        } else if (kind !== 'current') {
          return
        }
        live = true
        if (!updates.refreshReady()) return
        if (pending) {
          // 普通查询已提交新数据时，重新连接以获取完整快照，避免暂存的数据覆盖它。
          if (pending.revision !== updates.snapshotRevision()) {
            superseded = true
            throw new Error('普通查询已更新管理快照')
          }
          updates.snapshot(pending.snapshot)
          cursor = pending.id
          pending = undefined
        } else {
          updates.current()
        }
      })
    } catch (error) {
      if (signal.aborted) return
      if (superseded) {
        live = false
        reconnect = setTimeout(() => void follow(), 0)
        return
      }
      accessChanged = error instanceof ApiError && [401, 403].includes(error.status)
      if (error instanceof ApiError && [404, 413].includes(error.status)) retry = 12_000
    }
    live = false
    if (signal.aborted) return
    if (accessChanged || updates.refreshReady()) await updates.refresh().catch(() => undefined)
    if (signal.aborted) return
    reconnect = setTimeout(() => void follow(), retry)
    retry = Math.min(retry * 2, 12_000)
  }

  const metadata = setInterval(() => {
    if (updates.refreshReady()) {
      const refresh = live ? updates.refreshMetadata() : updates.refresh()
      void refresh.catch(() => undefined)
    }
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
    const response = await fetch('/api/v1' + path, { mode: 'same-origin', headers, signal: active, cache: 'no-store' })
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
        const lines = decoder.decode(next.value, { stream: true }).split('\n')
        if (lines.length === 1) {
          // 只扫描新片段中的换行符，避免每次重复遍历未结束的长行。
          pending += lines[0]
          if (pending.length > lineLimit) throw new Error('实时管理事件超出大小上限')
          continue
        }
        lines[0] = pending + lines[0]
        pending = lines.pop() ?? ''
        for (const raw of lines) {
          if (raw.length > lineLimit) throw new Error('实时管理事件超出大小上限')
          const line = raw.endsWith('\r') ? raw.slice(0, -1) : raw
          if (!line) {
            if (data) event(kind, id, data.slice(0, -1))
            kind = ''
            id = undefined
            data = ''
          } else if (line.startsWith('event:')) kind = line.slice(6).trim()
          else if (line.startsWith('id:')) id = line.slice(3).trim()
          else if (line.startsWith('data:')) data += line.slice(line[5] === ' ' ? 6 : 5) + '\n'
          if (data.length > eventLimit + 1) throw new Error('实时管理事件超出大小上限')
        }
        if (pending.length > lineLimit) throw new Error('实时管理事件超出大小上限')
      }
    } finally {
      void reader.cancel().catch(() => undefined)
      reader.releaseLock()
    }
  } finally {
    clearTimeout(watchdog)
  }
}
