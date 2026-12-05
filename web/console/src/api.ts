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

const apiErrorMessages: Readonly<Partial<Record<string, string>>> = {
  invalid_request: '这次填写的内容未能保存，请检查表单中的提示',
  captcha_required: '请输入图形验证码',
  authentication_required: '身份验证失败，请重新登录',
  forbidden: '没有权限执行此操作',
  not_found: '找不到请求的资源',
  conflict: '当前数据已变化，请刷新后重试',
  method_not_allowed: '服务暂不支持此操作',
  request_timeout: '请求超时，请稍后重试',
  request_too_large: '提交的内容过大',
  unsupported_format: '提交的数据格式不受支持',
  unprocessable: '提交的内容格式有误，请检查表单后重试',
  rate_limited: '操作过于频繁，请稍后重试',
  unavailable: '服务暂时不可用，请稍后重试',
  internal_error: '服务处理请求失败，请稍后重试',
}

const statusErrorCodes: Readonly<Partial<Record<number, string>>> = {
  400: 'invalid_request',
  401: 'authentication_required',
  403: 'forbidden',
  404: 'not_found',
  405: 'method_not_allowed',
  408: 'request_timeout',
  409: 'conflict',
  413: 'request_too_large',
  415: 'unsupported_format',
  422: 'unprocessable',
  429: 'rate_limited',
  500: 'internal_error',
  502: 'unavailable',
  503: 'unavailable',
  504: 'request_timeout',
}

export async function readApiError(response: Response, fallback = '请求失败，请稍后重试'): Promise<ApiError> {
  const payload = await response.json().catch((): null => null) as Partial<ApiErrorResponse> | null
  const code = typeof payload?.code === 'string' ? payload.code : undefined
  const message = typeof payload?.error === 'string' ? payload.error : ''
  // 只有管理 API 统一错误格式中的公开提示可直接显示。
  if (typeof payload?.trace_id === 'string' && code && message) {
    return new ApiError(response.status, message, code)
  }

  const errorCode = code && Object.hasOwn(apiErrorMessages, code) ? code : statusErrorCodes[response.status]
  return new ApiError(response.status, (errorCode ? apiErrorMessages[errorCode] : undefined) ?? fallback, code)
}

async function readJson<T>(response: Response): Promise<T> {
  if (response.status === 204) return undefined as T
  return await response.json() as T
}

export function api<T>(path: string, method = 'GET', data?: unknown, signal?: AbortSignal, timeoutMs?: number): Promise<T> {
  return request(path, method, data, signal, readJson<T>, true, timeoutMs)
}

export function accountApi<T>(path: string, method = 'GET', data?: unknown, signal?: AbortSignal): Promise<T> {
  return request(path, method, data, signal, readJson<T>, false)
}

export function apiAttachment(path: string, method: 'POST', data: unknown, signal: AbortSignal): Promise<Blob> {
  return request(path, method, data, signal, response => {
    if (!/^attachment\b/i.test(response.headers.get('Content-Disposition') ?? '')) {
      throw new Error('管理服务未返回证书文件，请稍后重试')
    }
    return response.blob()
  })
}

async function request<T>(
  path: string,
  method: string,
  data: unknown,
  signal: AbortSignal | undefined,
  read: (response: Response) => Promise<T>,
  includeProject = true,
  timeoutMs = 12_000,
): Promise<T> {
  const timeout = AbortSignal.timeout(timeoutMs)
  const project = projectRequest()
  const active = AbortSignal.any(signal ? [signal, timeout, project.signal] : [timeout, project.signal])
  try {
    const response = await fetch('/api/v1' + path, {
      method,
      mode: 'same-origin',
      signal: active,
      headers: { 'Content-Type': 'application/json', 'X-Xigexb-Request': '1', ...(includeProject ? project.headers : undefined) },
      body: data === undefined ? undefined : JSON.stringify(data),
    })
    if (!response.ok) throw await readApiError(response)
    const result = await read(response)
    active.throwIfAborted()
    return result
  } catch (error: unknown) {
    signal?.throwIfAborted()
    project.signal.throwIfAborted()
    if (timeout.aborted) throw new Error('请求超时，请稍后重试', { cause: error })
    if (error instanceof TypeError) throw new Error('无法连接管理服务，请检查网络后重试', { cause: error })
    if (error instanceof SyntaxError) throw new Error('管理服务返回的数据格式有误，请稍后重试', { cause: error })
    throw error
  }
}
