import type { Error as ApiErrorResponse } from './generated/openapi'

export type {
  Account,
  AccountRole,
  ConsoleSnapshot,
  Client,
  ClientKey,
  Mapping,
  MappingConfigVersion,
  MappingInput,
  MappingRelay,
  Project,
  RelayProtocol,
  RouteMetrics,
  Status,
} from './generated/openapi'

let projectId: string | undefined
let scope = new AbortController()

export function setConsoleProject(id: string | undefined) {
  if (projectId === id) return
  scope.abort()
  scope = new AbortController()
  projectId = id
}

export function projectRequest() {
  return {
    headers: projectId ? { 'X-Xigexb-Project': projectId } : undefined,
    signal: scope.signal,
  }
}

export class ApiError extends Error {
  constructor(public status: number, text: string, public code?: string) {
    super(text)
  }
}

export async function api<T>(path: string, method = 'GET', data?: unknown, signal?: AbortSignal): Promise<T> {
  const timeout = AbortSignal.timeout(12_000)
  const project = projectRequest()
  const response = await fetch('/api/v1' + path, {
    method,
    signal: AbortSignal.any(signal ? [signal, timeout, project.signal] : [timeout, project.signal]),
    headers: { 'Content-Type': 'application/json', 'X-Xigexb-Request': '1', ...project.headers },
    body: data === undefined ? undefined : JSON.stringify(data),
  })
  if (!response.ok) {
    const payload = await response.json().catch((): null => null) as ApiErrorResponse | null
    throw new ApiError(response.status, payload?.error ?? '请求失败，请稍后重试', payload?.code)
  }
  if (response.status === 204) return undefined as T
  return await response.json() as T
}
