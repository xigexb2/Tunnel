<!--
  管理当前账号的双因素认证，完成认证器绑定、恢复码保存和停用。
  创建时间：2026-12-05T15:54:52+08:00
  版本：0.0.1
  作者：xigexb
  注意事项：设置密钥和恢复码由当前组件暂存，下载在浏览器本地生成。
-->
<script setup lang="ts">
import { computed, onMounted, onScopeDispose, ref, watch } from 'vue'
import { Checkbox, message } from 'ant-design-vue'
import { ApiError, api } from '../api'
import BusinessDrawer from '../layout/BusinessDrawer.vue'
import { credentialApi } from './credential-api'
import VerificationField from './VerificationField.vue'
import { validVerificationCode } from './verification'

type Status = { enabled: boolean; remaining_recovery_codes?: number }
type Setup = { setup_id: string; secret: string }
type Enabled = Status & { recovery_codes: string[] }
/** 将服务端确认的认证状态同步给个人资料。 */
const emit = defineEmits<{ close: []; changed: [enabled: boolean] }>()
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
const unsavedCodes = computed(() => hasCodes.value && !savedCodes.value)
const requiresCode = computed(() => Boolean(enabled.value || setup.value))
const valid = computed(() => requiresCode.value ? validVerificationCode(verification.value) : Boolean(verification.value))
const action = computed(() => enabled.value ? '停用双因素认证' : setup.value ? '启用双因素认证' : '获取设置密钥')

/** 应用服务端状态，并释放已经完成绑定的设置密钥。 */
function applyStatus(status: Status) {
  enabled.value = status.enabled
  remainingCodes.value = status.remaining_recovery_codes
  if (status.enabled) setup.value = undefined
  emit('changed', status.enabled)
}

/** 读取服务端当前状态，作为启停结果不确定时的核对依据。 */
async function readStatus() {
  const status = await api<Status>('/two-factor', 'GET', undefined, lifetime.signal)
  applyStatus(status)
  return status
}

/** 读取认证状态和剩余恢复码数量，失败时由用户发起重试。 */
async function read() {
  if (busy.value) return
  busy.value = true
  error.value = ''
  try {
    await readStatus()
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
  const wasEnabled = enabled.value
  const pendingSetup = setup.value
  verification.value = ''
  busy.value = true
  error.value = ''
  try {
    if (wasEnabled) {
      const status = await credentialApi<Status>('/two-factor', 'DELETE', { code: value }, lifetime.signal)
      applyStatus(status)
      message.success('双因素认证已停用')
    } else if (pendingSetup) {
      const result = await credentialApi<Enabled>('/two-factor/enable', 'POST', {
        setup_id: pendingSetup.setup_id, code: value,
      }, lifetime.signal)
      recoveryCodes.value = result.recovery_codes
      applyStatus({ enabled: result.enabled, remaining_recovery_codes: result.recovery_codes.length })
    } else {
      const { setup_id, secret } = await credentialApi<Setup>('/two-factor/setup', 'POST', { password: value }, lifetime.signal)
      setup.value = { setup_id, secret }
    }
  } catch (reason) {
    if (lifetime.signal.aborted) return
    const conflict = reason instanceof ApiError && reason.status === 409
    const outcomeUnknown = (wasEnabled || pendingSetup)
      && (!(reason instanceof ApiError) || reason.status >= 500)
    if (conflict) setup.value = undefined
    if (conflict || outcomeUnknown) {
      // 服务端可能已完成启停并清理会话，核对结果后再允许继续提交。
      try {
        const status = await readStatus()
        if (pendingSetup && status.enabled) {
          error.value = '双因素认证已启用，本次未收到恢复码。可用认证器验证码停用后重新绑定。'
          return
        }
        if (wasEnabled && !status.enabled) {
          message.success('双因素认证已停用')
          return
        }
      } catch {
        if (lifetime.signal.aborted) return
        enabled.value = undefined
        error.value = '无法确认双因素认证状态，请重试查询。'
        return
      }
    }
    error.value = pendingSetup && conflict ? '设置密钥已失效，请重新获取。'
      : reason instanceof Error ? reason.message : '双因素认证设置失败'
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
  if (busy.value || unsavedCodes.value) return
  emit('close')
}

/** 恢复码尚未确认保存时，交由浏览器提示刷新或关闭页面的后果。 */
function confirmLeaving(event: BeforeUnloadEvent) {
  event.preventDefault()
  event.returnValue = ''
}

watch(unsavedCodes, (pending, _, onCleanup) => {
  if (!pending) return
  window.addEventListener('beforeunload', confirmLeaving)
  onCleanup(() => window.removeEventListener('beforeunload', confirmLeaving))
}, { flush: 'sync' })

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
  <BusinessDrawer title="双因素认证" :width="480" :busy="busy || unsavedCodes"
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
    <a-form v-else-if="enabled !== undefined" layout="vertical" :model="{ verification }" @finish="submit">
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
        <p>恢复码只在启用时展示。如未妥善保存，可停用后重新绑定生成新码。</p>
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
