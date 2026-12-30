<script setup lang="ts">
import { Checkbox as ACheckbox } from 'ant-design-vue'
import { computed, ref, watch } from 'vue'
import { defaultLogSettings, logLevels, type LogSettings } from './log-api'

const props = defineProps<{ settings: LogSettings; busy: boolean }>()
const emit = defineEmits<{ apply: [settings: LogSettings] }>()
const dirty = defineModel<boolean>('dirty', { required: true })
const numberFields = [
  { key: 'sample_initial', label: '采样初始条数', min: 0, max: 10000 },
  { key: 'sample_every', label: '后续采样间隔', min: 1, max: 10000 },
  { key: 'retention_hours', label: '保留时长（小时）', min: 1, max: 720 },
] as const
type NumberField = (typeof numberFields)[number]['key']
type Draft = Omit<LogSettings, NumberField> & Record<NumberField, number | null>
const draft = ref<Draft>({ ...props.settings })
const changed = computed(() => JSON.stringify(draft.value) !== JSON.stringify(props.settings))
const error = ref('')
watch(changed, value => { dirty.value = value }, { immediate: true, flush: 'sync' })

function submit() {
  if (props.busy || !changed.value) return
  error.value = ''
  for (const { key, label, min, max } of numberFields) {
    const value = draft.value[key]
    if (value == null) {
      error.value = `请填写${label}。`
      return
    }
    if (!Number.isInteger(value) || value < min || value > max) {
      error.value = `${label}须为 ${min} 至 ${max} 的整数。`
      return
    }
  }
  const { sample_initial, sample_every, retention_hours } = draft.value
  if (sample_initial != null && sample_every != null && retention_hours != null) {
    emit('apply', { ...draft.value, sample_initial, sample_every, retention_hours })
  }
}

function reset() {
  draft.value = { ...defaultLogSettings }
  error.value = ''
}

watch(() => props.settings, value => {
  draft.value = { ...value }
  error.value = ''
})
</script>

<template>
  <section class="log-settings" aria-label="采样与保留">
    <form @submit.prevent="submit">
      <a-alert v-if="error" :message="error" type="error" show-icon />
      <div class="monitor-records__fields">
        <label>最低级别 <a-select v-model:value="draft.level" aria-label="最低级别" :options="logLevels" :disabled="busy" /></label>
        <label v-for="field in numberFields" :key="field.key">{{ field.label }}
          <a-input-number :value="draft[field.key] ?? undefined" :min="field.min" :max="field.max" :precision="0"
            aria-required="true" :disabled="busy" @change="draft[field.key] = typeof $event === 'number' ? $event : null" />
        </label>
      </div>
      <a-checkbox v-model:checked="draft.include_api_access" :disabled="busy">记录管理请求</a-checkbox>
      <p class="log-settings__hint">此开关只控制 Web 系统日志。服务端控制台仍会输出请求方法、路由模板、状态码和耗时，不记录参数和正文。</p>
      <p class="log-settings__hint">保存后立即生效。超时或超出容量的日志会自动清理。</p>
      <div class="monitor-records__actions">
        <a-button type="primary" html-type="submit" :loading="busy" :disabled="!changed">保存</a-button>
        <a-button :disabled="busy" @click="reset">恢复默认值</a-button>
      </div>
    </form>
  </section>
</template>

<style scoped>
.log-settings__hint { margin: 6px 0 0; color: var(--console-muted); }
.log-settings .monitor-records__actions { margin-block-end: 0; }
</style>
