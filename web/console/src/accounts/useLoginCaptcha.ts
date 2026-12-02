import { onUnmounted, ref, shallowRef, watch } from 'vue'
import { ApiError, api } from '../api'

type LoginCaptcha = { challenge_id: string; image: string }
type CaptchaCheck = { required: false } | ({ required: true } & LoginCaptcha)

export function useLoginCaptcha(username: () => string, active: () => boolean) {
  const loginCaptcha = shallowRef<LoginCaptcha>()
  const captchaAnswer = ref('')
  const captchaRequired = ref(false)
  const captchaLoading = ref(false)
  const captchaError = ref('')
  let request: AbortController | undefined
  let timer: ReturnType<typeof setTimeout> | undefined

  function cancel() {
    clearTimeout(timer)
    request?.abort()
    request = undefined
    captchaLoading.value = false
  }

  async function refreshLoginCaptcha() {
    cancel()
    if (!active() || !username().trim()) return
    const current = new AbortController()
    request = current
    captchaLoading.value = true
    loginCaptcha.value = undefined
    captchaAnswer.value = ''
    captchaError.value = ''
    try {
      const result = await api<CaptchaCheck>('/login-captcha', 'POST', { username: username() }, current.signal)
      if (request !== current) return
      captchaRequired.value = result.required
      loginCaptcha.value = result.required ? result : undefined
    } catch (reason) {
      if (request === current) captchaError.value = reason instanceof Error ? reason.message : '获取登录验证码失败'
    } finally {
      if (request === current) {
        request = undefined
        captchaLoading.value = false
      }
    }
  }

  // 账号变化时废弃旧请求，并合并连续输入产生的查询
  watch([username, active], ([name, enabled]) => {
    cancel()
    loginCaptcha.value = undefined
    captchaAnswer.value = ''
    captchaRequired.value = false
    captchaError.value = ''
    if (!enabled || !name.trim()) return
    captchaLoading.value = true
    timer = setTimeout(() => void refreshLoginCaptcha(), 250)
  }, { immediate: true })
  onUnmounted(cancel)

  function captchaSubmission() {
    return loginCaptcha.value && { challenge_id: loginCaptcha.value.challenge_id, answer: captchaAnswer.value.trim() }
  }

  async function retryCaptcha(reason: unknown, sent: boolean) {
    if (reason instanceof ApiError && reason.code === 'captcha_required') captchaRequired.value = true
    if (sent || captchaRequired.value) await refreshLoginCaptcha()
  }

  return {
    loginCaptcha, captchaAnswer, captchaRequired, captchaLoading, captchaError,
    refreshLoginCaptcha, captchaSubmission, retryCaptcha,
  }
}
