<!--
  管理台登录表单，按服务端要求展示图形验证码和双因素认证选项。
  创建时间：2026-12-05T15:53:14+08:00
  版本：0.0.1
  作者：xigexb
-->
<script setup lang="ts">
import { computed, watch } from 'vue'
import { Checkbox } from 'ant-design-vue'
import { validRecoveryCode, validVerificationCode } from './verification'

/** 表单草稿和挑战状态由调用方持有，以便请求完成后继续当前登录步骤。 */
const props = defineProps<{
  form: { username: string; password: string; code: string; recoveryCode: string; useRecovery: boolean; resetTwoFactor: boolean }
  busy: boolean
  requiresCode: boolean
  captcha?: { image: string }
  captchaLoading: boolean
  captchaRequired: boolean
  captchaError: string
}>()
/** 将有效表单的提交和图形验证码刷新交给登录流程处理。 */
defineEmits<{ signIn: []; refreshCaptcha: [] }>()
const captchaAnswer = defineModel<string>('captchaAnswer', { required: true })
const verifies = computed(() => !props.requiresCode || (props.form.useRecovery
  ? validRecoveryCode(props.form.recoveryCode) : validVerificationCode(props.form.code)))

/** 切换验证方式并丢弃之前输入的凭据和解绑意图。 */
function switchCode() {
  props.form.useRecovery = !props.form.useRecovery
  Object.assign(props.form, { code: '', recoveryCode: '', resetTwoFactor: false })
}

// 等输入完成渲染和解锁再聚焦，重试图形验证码时优先填写新挑战。
watch([() => props.requiresCode, () => props.busy, () => props.form.useRecovery], ([requiresCode, busy]) => {
  if (!requiresCode || busy) return
  document.getElementById(props.captchaRequired ? 'login-captcha-code'
    : props.form.useRecovery ? 'login-recovery-code' : 'login-two-factor')?.focus()
}, { flush: 'post' })
</script>

<template>
  <a-form name="login" :model="form" layout="vertical" @finish="$emit('signIn')">
    <a-form-item label="账号" name="username" required>
      <a-input v-model:value="form.username" autocomplete="username" :disabled="busy" />
    </a-form-item>
    <a-form-item label="密码" name="password" required>
      <a-input-password v-model:value="form.password" autocomplete="current-password" :disabled="busy" autofocus />
    </a-form-item>
    <!-- 只在服务端要求第二因素后展示认证选项及恢复操作。 -->
    <template v-if="requiresCode">
      <template v-if="form.useRecovery">
        <a-form-item label="恢复码" html-for="login-recovery-code" required>
          <a-input id="login-recovery-code" v-model:value="form.recoveryCode" autocomplete="off" :maxlength="48"
            :disabled="busy" spellcheck="false" />
        </a-form-item>
        <a-form-item>
          <Checkbox v-model:checked="form.resetTwoFactor" :disabled="busy">移除旧认证器绑定</Checkbox>
          <p v-if="form.resetTwoFactor">登录成功后，旧认证器和其余恢复码都会失效，可在账号菜单中重新设置。</p>
        </a-form-item>
      </template>
      <a-form-item v-else label="双因素验证码" html-for="login-two-factor" required>
        <a-input id="login-two-factor" v-model:value="form.code" inputmode="numeric" autocomplete="one-time-code"
          :maxlength="6" :disabled="busy" />
      </a-form-item>
      <a-button type="link" html-type="button" :disabled="busy" @click="switchCode">
        {{ form.useRecovery ? '使用认证器验证码' : '使用恢复码' }}
      </a-button>
    </template>
    <a-form-item v-if="captchaRequired || captcha" label="图形验证码" html-for="login-captcha-code" :required="captchaRequired">
      <div class="captcha-controls" :aria-busy="captchaLoading">
        <a-input id="login-captcha-code" v-model:value="captchaAnswer" inputmode="numeric" autocomplete="off" :maxlength="6"
          :disabled="busy || captchaLoading || !captcha" />
        <a-button html-type="button" :loading="captchaLoading" :disabled="busy" @click="$emit('refreshCaptcha')">换一张</a-button>
        <img v-if="captcha" :src="captcha.image" alt="本次登录的图形验证码" class="captcha-image" />
        <span v-else-if="captchaLoading" class="captcha-status" role="status">正在加载验证码</span>
        <span v-if="captchaError" class="captcha-status" role="alert">{{ captchaError }}</span>
      </div>
    </a-form-item>
    <a-button type="primary" html-type="submit" block :loading="busy"
      :disabled="!form.username || !form.password || captchaLoading || !verifies
        || (captchaRequired && (!captcha || !validVerificationCode(captchaAnswer.trim())))">登录控制台</a-button>
  </a-form>
</template>

<style scoped>
/* 图形与状态跨两列显示，输入列可随窄屏缩小。 */
.captcha-controls {
  display: grid;
  grid-template-columns: minmax(0, 1fr) auto;
  align-items: center;
  gap: 8px;
}
.captcha-image, .captcha-status { grid-column: 1 / -1; }
.captcha-image { grid-row: 1; max-width: 100%; max-height: 64px; border-radius: 6px; }
.captcha-status { overflow-wrap: anywhere; }
</style>
