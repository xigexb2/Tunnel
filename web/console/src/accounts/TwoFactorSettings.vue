<!--
  管理当前账号的双因素认证，完成认证器绑定、恢复码保存和停用。
  创建时间：2026-12-05T15:54:52+08:00
  版本：0.0.1
  作者：xigexb
  注意事项：设置密钥和恢复码由当前组件暂存，下载在浏览器本地生成。
-->
<script setup lang="ts">
import { computed, onMounted, onScopeDispose, ref } from 'vue'
import { Checkbox, message } from 'ant-design-vue'
import { ApiError, api } from '../api'
import BusinessDrawer from '../layout/BusinessDrawer.vue'
import { credentialApi } from './credential-api'
import VerificationField from './VerificationField.vue'
import { validVerificationCode } from './verification'

type Status = { enabled: boolean; remaining_recovery_codes?: number }
type Setup = { setup_id: string; secret: string }
type Enabled = Status & { recovery_codes: string[] }
/** 启停成功后通知调用方刷新个人资料，当前会话保留。 */
const emit = defineEmits<{ close: []; changed: [] }>()
// 面板关闭时取消还未结束的请求，阻止结果写入已经销毁的视图。
const lifetime = new AbortController()
const enabled = ref<boolean>()
const remainingCodes = ref<number>()
// 暂存服务端签发的设置密钥，绑定成功或设置失效时释放引用。
const setup = ref<Setup>()
// 明文恢复码仅在绑定响应中提供，由本面板显示到用户确认保存为止。
const recoveryCodes = ref<string[]>([])
const savedCodes = ref(false)
const verification = ref('')
const busy = ref(false)
const error = ref('')
const hasCodes = computed(() => recoveryCodes.value.length > 0)
const requiresCode = computed(() => Boolean(enabled.value || setup.value))
const valid = computed(() => requiresCode.value ? validVerificationCode(verification.value) : Boolean(verification.value))
const action = computed(() => enabled.value ? '停用双因素认证' : setup.value ? '启用双因素认证' : '获取设置密钥')

/** 读取认证状态和剩余恢复码数量，失败时由用户发起重试。 */
async function read() {
  if (busy.value) return
  busy.value = true
  error.value = ''
  try {
    const status = await api<Status>('/two-factor', 'GET', undefined, lifetime.signal)
    enabled.value = status.enabled
    remainingCodes.value = status.remaining_recovery_codes
  } catch (reason) {
    if (!lifetime.signal.aborted) error.value = reason instanceof Error ? reason.message : '读取双因素认证状态失败'
  } finally {
    busy.value = false
  }
}

/** 按当前步骤获取设置密钥、提交绑定或停用；请求结束前禁止重复提交。 */
async function submit() {
  if (busy.value || enabled.value === undefined || !valid.value || hasCodes.value) return
  const value = verification.value
  verification.value = ''
  busy.value = true
  error.value = ''
  try {
    if (enabled.value) {
      const status = await credentialApi<Status>('/two-factor', 'DELETE', { code: value }, lifetime.signal)
      enabled.value = status.enabled
      remainingCodes.value = status.remaining_recovery_codes
      emit('changed')
      message.success('双因素认证已停用')
    } else if (setup.value) {
      const result = await credentialApi<Enabled>('/two-factor/enable', 'POST', {
        setup_id: setup.value.setup_id, code: value,
      }, lifetime.signal)
      setup.value = undefined
      enabled.value = result.enabled
      recoveryCodes.value = result.recovery_codes
      remainingCodes.value = result.recovery_codes.length
      emit('changed')
    } else {
      const { setup_id, secret } = await credentialApi<Setup>('/two-factor/setup', 'POST', { password: value }, lifetime.signal)
      setup.value = { setup_id, secret }
    }
  } catch (reason) {
    if (lifetime.signal.aborted) return
    // 设置已过期或当前状态发生变化时，重新验证密码并获取设置密钥。
    if (setup.value && reason instanceof ApiError && reason.status === 409) {
      setup.value = undefined
      error.value = '设置密钥已失效，请重新获取。'
    } else {
      error.value = reason instanceof Error ? reason.message : '双因素认证设置失败'
    }
  } finally {
    busy.value = false
  }
}

/** 按用户操作写入浏览器剪贴板，失败时保留面板内容供手动复制。 */
async function copy(value: string) {
  try {
    await navigator.clipboard.writeText(value)
    message.success('已复制')
  } catch {
    message.info('浏览器无法访问剪贴板，请选中文字后复制。')
  }
}

/** 将一次性恢复码生成本地文本下载，并在下载启动后释放对象地址。 */
function downloadCodes() {
  const data = new Blob([recoveryCodes.value.join('\n') + '\n'], { type: 'text/plain;charset=UTF-8' })
  const url = URL.createObjectURL(data)
  const link = document.createElement('a')
  link.href = url
  link.download = 'tunnel-recovery-codes.txt'
  link.click()
  window.setTimeout(() => URL.revokeObjectURL(url), 1000)
}

/** 请求结束且恢复码已确认保存后才允许离开。 */
function close() {
  if (busy.value || (hasCodes.value && !savedCodes.value)) return
  emit('close')
}

// 面板打开后加载实时状态，避免使用菜单中可能过期的状态。
onMounted(() => void read())
// 卸载时取消请求并释放当前组件持有的敏感信息引用。
onScopeDispose(() => {
  lifetime.abort()
  verification.value = ''
  setup.value = undefined
  recoveryCodes.value = []
})
</script>

<template>
  <!-- 恢复码只显示一次，在用户确认保存前锁定普通关闭入口。 -->
  <BusinessDrawer title="双因素认证" :width="480" :busy="busy || (hasCodes && !savedCodes)"
    :dirty="Boolean(verification) || Boolean(setup)" @close="close">
    <a-alert v-if="error" :message="error" type="error" show-icon />
    <template v-if="hasCodes">
      <a-alert type="success" message="双因素认证已启用" show-icon />
      <p>恢复码只显示这一次，每个恢复码只能使用一次。请单独保存，在认证器不可用时使用。</p>
      <a-form-item label="恢复码" html-for="two-factor-recovery-codes">
        <a-textarea id="two-factor-recovery-codes" class="security-code-list" :value="recoveryCodes.join('\n')"
          :rows="Math.min(recoveryCodes.length, 10)" readonly spellcheck="false" />
      </a-form-item>
      <a-space wrap>
        <a-button @click="copy(recoveryCodes.join('\n'))">复制恢复码</a-button>
        <a-button @click="downloadCodes">下载恢复码</a-button>
      </a-space>
      <div class="security-code-saved"><Checkbox v-model:checked="savedCodes">我已妥善保存恢复码</Checkbox></div>
    </template>
    <a-form v-else-if="enabled !== undefined" layout="vertical" @finish="submit">
      <template v-if="setup">
        <p>在认证器中添加基于时间的一次性密码，输入下方设置密钥，再填写认证器生成的 6 位验证码。</p>
        <a-form-item label="设置密钥" html-for="two-factor-secret">
          <a-input id="two-factor-secret" :value="setup.secret" readonly autocomplete="off" spellcheck="false" />
          <a-button type="link" html-type="button" @click="copy(setup.secret)">复制密钥</a-button>
        </a-form-item>
      </template>
      <template v-else-if="enabled">
        <p>双因素认证已启用。输入认证器中的验证码即可停用。</p>
        <p v-if="remainingCodes !== undefined">剩余 {{ remainingCodes }} 个恢复码。</p>
      </template>
      <p v-else>输入当前账号密码，获取添加认证器所需的设置密钥。</p>
      <VerificationField id="two-factor-settings-confirmation" :key="requiresCode ? 'code' : 'password'"
        v-model="verification" :use-code="requiresCode" :busy="busy" />
      <button type="submit" hidden />
    </a-form>
    <a-spin v-else-if="busy" />
    <a-button v-else @click="read">重试</a-button>
    <template #footer="{ requestClose }">
      <a-button v-if="hasCodes" type="primary" :disabled="!savedCodes" @click="close">完成</a-button>
      <template v-else>
        <a-button :disabled="busy" @click="requestClose">关闭</a-button>
        <a-button v-if="enabled !== undefined" type="primary" :danger="enabled" :loading="busy"
          :disabled="!valid" @click="submit">{{ action }}</a-button>
      </template>
    </template>
  </BusinessDrawer>
</template>

<style scoped>
/* 使用等宽字符保持恢复码分组的视觉对齐。 */
.security-code-list { font-family: ui-monospace, monospace; }
.security-code-saved { margin-block-start: 16px; }
</style>
