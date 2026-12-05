<script setup lang="ts">
import { formatDuration } from '../../display/quantities'
import { computed, onMounted, onUnmounted, ref } from 'vue'
import { Checkbox, message, TabPane, Tabs } from 'ant-design-vue'
import { ApiError } from '../../api'
import BusinessDrawer from '../../layout/BusinessDrawer.vue'
import { getLoginPolicy, updateLoginPolicy, type LoginSecurityPolicy } from './api'

const request = new AbortController()
const saved = ref<LoginSecurityPolicy>()
const draft = ref<LoginSecurityPolicy>()
const busy = ref(false)
const editing = ref(false)
const error = ref('')
const conflict = ref(false)
const changed = computed(() => JSON.stringify(saved.value) !== JSON.stringify(draft.value))
const rules = [
  ['require_uppercase', '包含大写字母'], ['require_lowercase', '包含小写字母'],
  ['require_digit', '包含数字'], ['require_symbol', '包含符号'],
] as const

function resetDraft() {
  draft.value = saved.value && { ...saved.value }
  error.value = ''
}

function closeEditor() {
  if (busy.value) return
  editing.value = false
  resetDraft()
}

function apply(policy: LoginSecurityPolicy) {
  saved.value = policy
  draft.value = { ...policy }
  conflict.value = false
}

async function load() {
  busy.value = true
  error.value = ''
  try {
    apply(await getLoginPolicy(request.signal))
  } catch (reason) {
    if (!request.signal.aborted) error.value = reason instanceof Error ? reason.message : '读取登录安全策略失败'
  } finally {
    busy.value = false
  }
}

async function save() {
  const policy = draft.value
  if (!policy || busy.value || !changed.value || conflict.value) return
  const invalid = numericFields.find(({ key, min, max }) => {
    const value = policy[key]
    return !Number.isSafeInteger(value) || value < min || value > max
  })
  if (invalid) {
    error.value = `${invalid.label}须为 ${invalid.min.toLocaleString('zh-CN')} 至 ${invalid.max.toLocaleString('zh-CN')} 的整数。`
    return
  }
  if (policy.captcha_after_failures >= policy.lock_after_failures) {
    error.value = '要求验证码的失败次数须小于自动封禁的失败次数。'
    return
  }
  if (policy.password_min_bytes > policy.password_max_bytes) {
    error.value = '密码最小长度不能超过最大长度。'
    return
  }
  busy.value = true
  error.value = ''
  try {
    apply(await updateLoginPolicy({ ...policy }, request.signal))
    message.success('登录安全策略已保存')
  } catch (reason) {
    if (!request.signal.aborted) {
      conflict.value = reason instanceof ApiError && reason.status === 409
      error.value = conflict.value ? '策略版本已变化。请重新读取策略后再修改。' : reason instanceof Error ? reason.message : '保存登录安全策略失败'
    }
  } finally {
    busy.value = false
  }
}

const failureFields = [
  { key: 'captcha_after_failures', label: '要求验证码的失败次数', min: 1, max: 99 },
  { key: 'lock_after_failures', label: '自动封禁的失败次数', min: 2, max: 100 },
  { key: 'ip_lock_seconds', label: '自动封禁时长（秒）', min: 60, max: 31_536_000 },
  { key: 'max_ip_locks', label: '最大封禁 IP 数', min: 1, max: 100_000 },
] as const
const passwordFields = [
  { key: 'password_min_bytes', label: '最小长度（UTF-8 字节）', min: 12, max: 256 },
  { key: 'password_max_bytes', label: '最大长度（UTF-8 字节）', min: 12, max: 256 },
] as const
const numericFields = [...failureFields, ...passwordFields]

onMounted(load)
onUnmounted(() => request.abort())
</script>

<template>
  <section class="table-panel policy-panel" aria-label="登录与密码策略" :aria-busy="busy">
    <a-alert v-if="error && !editing" :message="error" type="error" show-icon />
    <template v-if="saved">
      <a-descriptions :column="{ xs: 1, sm: 2, lg: 3 }" size="small" bordered>
        <a-descriptions-item label="要求验证码的失败次数">{{ saved.captcha_after_failures }}</a-descriptions-item>
        <a-descriptions-item label="自动封禁的失败次数">{{ saved.lock_after_failures }}</a-descriptions-item>
        <a-descriptions-item label="自动封禁时长">{{ formatDuration(saved.ip_lock_seconds * 1000) }}</a-descriptions-item>
        <a-descriptions-item label="最大封禁 IP 数">{{ saved.max_ip_locks }}</a-descriptions-item>
        <a-descriptions-item label="密码长度">{{ saved.password_min_bytes }}–{{ saved.password_max_bytes }} 字节</a-descriptions-item>
        <a-descriptions-item label="密码复杂度">{{ rules.filter(([key]) => saved?.[key]).map(([, label]) => label).join('、') || '—' }}</a-descriptions-item>
      </a-descriptions>
      <div class="policy-actions">
        <a-button type="primary" :disabled="busy" @click="editing = true">编辑策略</a-button>
      </div>
    </template>
    <a-spin v-else-if="busy" />
    <a-button v-else :disabled="busy" @click="load">重新读取</a-button>
  </section>
  <BusinessDrawer v-if="editing && draft && saved" title="登录与密码策略" description="安全管理" :busy="busy"
    :dirty="changed" @close="closeEditor">
    <template #summary>
      <a-descriptions :column="1" size="small">
        <a-descriptions-item label="当前验证码阈值">{{ saved.captcha_after_failures }} 次</a-descriptions-item>
        <a-descriptions-item label="当前封禁阈值">{{ saved.lock_after_failures }} 次</a-descriptions-item>
      </a-descriptions>
    </template>
    <a-alert v-if="error" :message="error" type="error" show-icon />
    <a-form :model="draft" layout="vertical" @finish="save">
      <Tabs>
        <TabPane key="failures" tab="连续失败处理">
          <div class="policy-fields">
            <a-form-item v-for="field in failureFields" :key="field.key" :label="field.label" :html-for="field.key" required>
              <a-input-number :id="field.key" v-model:value="draft[field.key]" :min="field.min" :max="field.max" :precision="0" :disabled="busy" />
            </a-form-item>
          </div>
        </TabPane>
        <TabPane key="password" tab="密码强度">
          <div class="policy-fields">
            <a-form-item v-for="field in passwordFields" :key="field.key" :label="field.label" :html-for="field.key" required>
              <a-input-number :id="field.key" v-model:value="draft[field.key]" :min="field.min" :max="field.max" :precision="0" :disabled="busy" />
            </a-form-item>
          </div>
          <div class="password-options">
            <Checkbox v-for="[key, label] in rules" :key="key" v-model:checked="draft[key]" :disabled="busy">{{ label }}</Checkbox>
          </div>
        </TabPane>
      </Tabs>
    </a-form>
    <template #footer="{ requestClose }">
      <a-space wrap>
        <a-button :disabled="busy" @click="requestClose">关闭</a-button>
        <a-button :disabled="busy || !changed || conflict" @click="resetDraft">还原修改</a-button>
        <a-button v-if="conflict" :disabled="busy" @click="load">重新读取</a-button>
        <a-button type="primary" :loading="busy" :disabled="!changed || conflict" @click="save">保存策略</a-button>
      </a-space>
    </template>
  </BusinessDrawer>
</template>

<style scoped>
.policy-panel { display: grid; gap: 12px; }
.policy-fields { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 190px), 1fr)); gap: 10px 16px; }
.policy-fields :deep(.ant-form-item) { margin-block-end: 0; }
.policy-fields :deep(.ant-input-number) { width: 100%; }
.password-options, .policy-actions { display: flex; flex-wrap: wrap; gap: 8px 16px; }
.password-options { margin-block-start: 12px; }
.password-options :deep(.ant-checkbox-wrapper) { margin-inline-start: 0; }
@media (max-width: 580px) {
  .password-options { gap: 0 12px; }
  .password-options :deep(.ant-checkbox-wrapper) { min-block-size: 36px; align-items: center; }
  .policy-actions > button { flex: 1; }
}
</style>
