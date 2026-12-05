<script setup lang="ts">
import { computed, reactive, ref } from 'vue'
import BusinessDrawer from '../../layout/BusinessDrawer.vue'
import { normalizeSource, sourceHint } from '../../security/source-rules'
import type { LoginBanRule, LoginBanRuleInput } from './ban-rules-api'

const props = defineProps<{ rule?: LoginBanRule; busy: boolean; error: string }>()
const emit = defineEmits<{ close: []; save: [input: LoginBanRuleInput] }>()
const modes = [
  { value: 'duration', label: '从现在起指定时长' },
  { value: 'date', label: '指定到期时间' },
  { value: 'permanent', label: '永久封禁' },
] as const
const units = [
  { value: 'year', label: '年' }, { value: 'month', label: '月' },
  { value: 'week', label: '周' }, { value: 'day', label: '日' },
  { value: 'hour', label: '时' }, { value: 'minute', label: '分' }, { value: 'second', label: '秒' },
] as const
type Mode = (typeof modes)[number]['value']
type Unit = (typeof units)[number]['value']
const fixedUnitSeconds = { week: 604800, day: 86400, hour: 3600, minute: 60, second: 1 }
const mode: Mode = !props.rule ? 'duration' : props.rule.expires_at === null ? 'permanent' : 'date'
const expiresAt = new Date((props.rule?.expires_at ?? (Date.now() / 1000 + 30 * 86400)) * 1000)
const localDate = new Date(expiresAt.getTime() - expiresAt.getTimezoneOffset() * 60_000)
const form = reactive({
  source: props.rule?.source ?? '', mode: mode as Mode, duration: 30 as number | null, unit: 'day' as Unit,
  expiresAt: localDate.toISOString().slice(0, 19),
})
const sourceRule = computed(() => normalizeSource(form.source))
function draftSignature() {
  const source = sourceRule.value ?? form.source.trim()
  if (form.mode === 'permanent') return JSON.stringify({ source, permanent: true })
  if (form.mode === 'date') return JSON.stringify({ source, expiresAt: new Date(form.expiresAt).getTime() })
  const count = Number(form.duration)
  const unit = form.unit
  return JSON.stringify(unit === 'month' || unit === 'year'
    ? { source, months: count * (unit === 'year' ? 12 : 1) }
    : { source, seconds: count * fixedUnitSeconds[unit] })
}
const initial = draftSignature()
const dirty = computed(() => draftSignature() !== initial)
const fieldError = ref('')

function endOfDuration(now: number, count: number, unit: Unit): number {
  if (unit !== 'month' && unit !== 'year') {
    return now + count * fixedUnitSeconds[unit] * 1000
  }
  // 月末顺延到目标月的最后一天，例如 1 月 31 日加一个月。
  const date = new Date(now)
  const day = date.getDate()
  date.setDate(1)
  date.setMonth(date.getMonth() + count * (unit === 'year' ? 12 : 1))
  const lastDay = new Date(date.getTime())
  lastDay.setMonth(lastDay.getMonth() + 1, 0)
  date.setDate(Math.min(day, lastDay.getDate()))
  return date.getTime()
}

function submit() {
  fieldError.value = ''
  const source = sourceRule.value
  if (!source) {
    fieldError.value = '请输入有效的来源。' + sourceHint
    return
  }
  if (form.mode === 'permanent') {
    emit('save', { source, permanent: true })
    return
  }
  if (form.mode === 'duration' && (!Number.isSafeInteger(form.duration) || (form.duration ?? 0) < 1)) {
    fieldError.value = '请输入大于 0 的封禁时长整数。'
    return
  }
  const now = Date.now()
  const end = form.mode === 'date' ? new Date(form.expiresAt).getTime() : endOfDuration(now, Number(form.duration), form.unit)
  const seconds = Math.ceil((end - now) / 1000)
  if (!Number.isSafeInteger(seconds) || seconds < 1 || end > 253_402_300_799_000) {
    fieldError.value = '请选择从现在到公元 9999 年之间的到期时间。'
    return
  }
  emit('save', { source, duration_seconds: seconds })
}
</script>

<template>
  <BusinessDrawer :title="rule ? '编辑封禁规则' : '添加封禁规则'" :busy="busy" :dirty="dirty"
    @close="emit('close')">
    <a-alert v-if="fieldError || error" :message="fieldError || error" type="error" show-icon />
    <a-form :model="form" layout="vertical" @finish="submit">
      <a-form-item label="来源地址或 GeoX 规则" html-for="ban-rule-source" :extra="sourceHint" required>
        <a-input id="ban-rule-source" v-model:value="form.source" :maxlength="64" :disabled="busy"
          placeholder="例如 203.0.113.0/24 或 GEOIP,CN" />
      </a-form-item>
      <a-form-item label="时间设置" html-for="ban-rule-mode" required>
        <a-select id="ban-rule-mode" v-model:value="form.mode" :options="modes" :disabled="busy" />
      </a-form-item>
      <a-form-item v-if="form.mode === 'duration'" label="封禁时长" html-for="ban-rule-duration" required>
        <div class="duration">
          <a-input-number id="ban-rule-duration" v-model:value="form.duration" :min="1" :precision="0" :disabled="busy" />
          <a-select v-model:value="form.unit" aria-label="时长单位" :options="units" :disabled="busy" />
        </div>
      </a-form-item>
      <a-form-item v-else-if="form.mode === 'date'" label="到期时间（本地时区）" html-for="ban-rule-expires-at" required>
        <a-input id="ban-rule-expires-at" v-model:value="form.expiresAt" type="datetime-local" step="1" :disabled="busy" />
      </a-form-item>
    </a-form>
    <template #footer="{ requestClose }">
      <a-button :disabled="busy" @click="requestClose">取消</a-button>
      <a-button type="primary" :loading="busy" @click="submit">保存</a-button>
    </template>
  </BusinessDrawer>
</template>

<style scoped>
.duration { display: grid; grid-template-columns: minmax(0, 1fr) 90px; gap: 8px; }
.duration :deep(.ant-input-number) { width: 100%; }
</style>
