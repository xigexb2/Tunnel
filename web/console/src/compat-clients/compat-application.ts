/** 兼容入口共用网关代次，切换期间仅查询运行状态，禁止重放配置写入。 */
import { inject, provide, ref, watch, type InjectionKey, type Ref } from 'vue'
import { ApiError } from '../api'
import type { FrpCompatSettings } from './api'

interface Application {
  pending: Ref<boolean>
  warning: Ref<string>
}

type Runtime = Pick<FrpCompatSettings, 'revision' | 'runtime_revision'>
const applicationKey: InjectionKey<Application> = Symbol('compat-application')

/** 仅在本次页面访问内共享，避免页面重新进入时继承之前的等待状态。 */
export function provideCompatApplication() {
  const application = { pending: ref(false), warning: ref('') }
  provide(applicationKey, application)
  return application
}

/** 读取已经持久化的修订号对应的运行结果，保留表单中尚未提交的改动。 */
export function useCompatApplication<T extends Runtime>(
  settings: Ref<T | undefined>,
  read: (signal: AbortSignal) => Promise<T>,
  conflict: Ref<boolean>,
) {
  const application = inject(applicationKey)
  if (!application) throw new Error('兼容客户端设置缺少应用状态')
  const { pending, warning } = application
  watch(settings, (saved, _, dispose) => {
    if (!saved) return
    warning.value = ''
    if (saved.runtime_revision === saved.revision) return
    const request = new AbortController()
    const deadline = Date.now() + 30_000
    pending.value = true
    let timer = window.setTimeout(poll, 750)
    dispose(() => {
      request.abort()
      window.clearTimeout(timer)
      pending.value = false
    })
    async function poll() {
      try {
        const latest = await read(request.signal)
        if (request.signal.aborted) return
        if (latest.revision !== saved?.revision) {
          pending.value = false
          conflict.value = true
          return
        }
        if (latest.runtime_revision === latest.revision) {
          settings.value = latest
          return
        }
      } catch (reason) {
        if (request.signal.aborted) return
        if (reason instanceof ApiError && (reason.status === 401 || reason.status === 403)) {
          pending.value = false
          warning.value = reason.message
          return
        }
      }
      if (Date.now() >= deadline) {
        pending.value = false
        warning.value = '设置已保存，暂未确认是否生效。请刷新运行状态。'
        return
      }
      timer = window.setTimeout(poll, 1_500)
    }
  }, { flush: 'sync' })
  return pending
}
