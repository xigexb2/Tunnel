import { onBeforeUnmount, ref, watch, type Ref } from 'vue'
import { getCertificateIssuance, type CertificateIssuanceConfig } from './certificate-api'

/** 任务进行中短轮询，临近重试、续签和手动保护期结束时按服务端时间复查。 */
function checkDelay(config: CertificateIssuanceConfig) {
  let delay = config.status === 'scheduled' || config.status === 'running' ? 5000 : 60_000
  const retry = config.status === 'failed' ? config.next_attempt_at : null
  for (const deadline of [retry, config.renewal_at, config.manual_retry_at]) {
    if (!deadline) continue
    const remaining = deadline * 1000 - Date.now()
    // 本机时钟可能快于服务端，过期后仍由服务端确认，避免连续空转。
    delay = Math.min(delay, remaining > 0 ? remaining + 100 : 5000)
  }
  return delay
}

export function useIssuanceMonitor(
  id: string,
  config: Ref<CertificateIssuanceConfig | undefined>,
  paused: Ref<boolean>,
  receive: (value: CertificateIssuanceConfig | null) => void,
) {
  const statusError = ref('')
  const reconciling = ref(false)
  let timer: number | undefined
  let request: AbortController | undefined
  let disposed = false

  function stop() {
    window.clearTimeout(timer)
    request?.abort()
    request = undefined
  }

  function schedule() {
    window.clearTimeout(timer)
    if (disposed || paused.value || document.hidden || request) return
    const delay = statusError.value ? 5000 : config.value?.enabled ? checkDelay(config.value) : undefined
    if (delay != null) timer = window.setTimeout(read, delay)
  }

  async function read() {
    if (disposed || paused.value || document.hidden || request) return
    window.clearTimeout(timer)
    const current = new AbortController()
    request = current
    try {
      const result = await getCertificateIssuance(id, current.signal)
      if (current.signal.aborted) return
      statusError.value = ''
      receive(result.config)
      reconciling.value = false
    } catch (reason) {
      if (!current.signal.aborted) {
        const message = reason instanceof Error ? reason.message : '无法刷新签发状态'
        statusError.value = message + '，将自动重试。'
      }
    } finally {
      if (current === request) {
        request = undefined
        schedule()
      }
    }
  }

  // 写请求返回冲突或超时后不能推断任务是否已入队，重新读取成功前禁止重复提交。
  function recheck() {
    reconciling.value = true
    void read()
  }

  function visibilityChanged() {
    if (document.hidden) stop()
    else void read()
  }

  watch(paused, blocked => {
    if (blocked) stop()
    else if (reconciling.value) void read()
    else schedule()
  }, { flush: 'sync' })
  document.addEventListener('visibilitychange', visibilityChanged)
  onBeforeUnmount(() => {
    disposed = true
    document.removeEventListener('visibilitychange', visibilityChanged)
    stop()
  })
  return { statusError, reconciling, recheck, read }
}
