/**
 * 编排管理台登录的密码、图形验证码和第二因素挑战。
 *
 * 创建时间：2026-12-05T15:53:14+08:00
 * 版本：0.0.1
 * 作者：xigexb
 */
import { reactive, ref, watch } from 'vue'
import { ApiError } from '../api'
import { credentialApi } from './credential-api'
import { useLoginCaptcha } from './useLoginCaptcha'
import { recoveryCodeValue, validRecoveryCode, validVerificationCode } from './verification'

/**
 * 为登录视图保存当前账号的表单与挑战状态。
 * @param active 当前是否处于登录阶段。
 * @param perform 执行独占的控制台操作并展示失败反馈。
 * @param refresh 登录成功后加载个人资料并进入下一阶段。
 */
export function useSignIn(active: () => boolean, perform: (action: () => Promise<void>) => Promise<void>, refresh: () => Promise<void>) {
  const loginForm = reactive({ username: 'admin', password: '', code: '', recoveryCode: '', useRecovery: false, resetTwoFactor: false })
  const requiresLoginCode = ref(false)
  const captchaState = useLoginCaptcha(() => loginForm.username, active)
  const { captchaLoading, captchaRequired, captchaSubmission, retryCaptcha } = captchaState

  // 第二因素输入与当前登录账号绑定，切换账号或离开登录阶段时清空。
  watch([() => loginForm.username, active], () => {
    requiresLoginCode.value = false
    Object.assign(loginForm, { code: '', recoveryCode: '', useRecovery: false, resetTwoFactor: false })
  })

  /** 提交当前可用的挑战并在登录成功后等待读取账号状态。 */
  function login() {
    const captcha = captchaSubmission()
    if (!loginForm.username || !loginForm.password || captchaLoading.value
      || (captchaRequired.value && (!captcha || !validVerificationCode(captcha.answer)))
      || (requiresLoginCode.value && !(loginForm.useRecovery ? validRecoveryCode(loginForm.recoveryCode) : validVerificationCode(loginForm.code)))) return
    // 认证方式随本次提交固定，通用认证失败继续显示当前的第二因素输入。
    return perform(async () => {
      const { username, password, code, useRecovery, recoveryCode, resetTwoFactor } = loginForm
      const verification = requiresLoginCode.value
        ? (useRecovery ? { recovery_code: recoveryCodeValue(recoveryCode), reset_two_factor: resetTwoFactor || undefined } : { code })
        : undefined
      try {
        await credentialApi('/login', 'POST', { username, password, captcha, ...verification })
      } catch (reason) {
        if (username === loginForm.username) {
          if (reason instanceof ApiError && (reason.code === 'two_factor_required' || reason.code === 'two_factor_invalid')) {
            requiresLoginCode.value = true
          }
          loginForm.code = ''
          loginForm.recoveryCode = ''
          // 已提交的图形挑战可能被服务端消费，重试前重新读取。
          await retryCaptcha(reason, captcha !== undefined)
        }
        throw reason
      }
      Object.assign(loginForm, { password: '', code: '', recoveryCode: '', useRecovery: false, resetTwoFactor: false })
      await refresh()
    })
  }

  return { loginForm, requiresLoginCode, login, ...captchaState }
}
