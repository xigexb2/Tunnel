<script setup lang="ts">
import { Checkbox as ACheckbox } from 'ant-design-vue'
import { computed, ref, watch } from 'vue'
import { defaultLogSettings, logLevels, type LogSettings } from './log-api'

const props = defineProps<{ settings: LogSettings; busy: boolean }>()
const emit = defineEmits<{ apply: [settings: LogSettings] }>()
const draft = ref({ ...props.settings })
const changed = computed(() => JSON.stringify(draft.value) !== JSON.stringify(props.settings))
const valid = computed(() => [
  [draft.value.sample_initial, 0, 10_000],
  [draft.value.sample_every, 1, 10_000],
  [draft.value.retention_hours, 1, 720],
].every(([value, min, max]) => Number.isInteger(value) && value >= min && value <= max))

watch(() => props.settings, (value, previous) => {
  if (!changed.value || JSON.stringify(value) !== JSON.stringify(previous)) draft.value = { ...value }
})
</script>

<template>
  <section class="log-settings" aria-labelledby="log-settings-title">
    <h3 id="log-settings-title">运行时日志配置</h3>
    <form @submit.prevent="valid && changed && !busy && emit('apply', { ...draft })">
      <div class="monitor-records__fields">
        <label>最低级别 <a-select v-model:value="draft.level" aria-label="最低级别" :options="logLevels" /></label>
        <label>采样初始条数 <a-input-number v-model:value="draft.sample_initial" :min="0" :max="10000" :precision="0" /></label>
        <label>后续采样间隔 <a-input-number v-model:value="draft.sample_every" :min="1" :max="10000" :precision="0" /></label>
        <label>保留时长（小时） <a-input-number v-model:value="draft.retention_hours" :min="1" :max="720" :precision="0" /></label>
      </div>
      <a-checkbox v-model:checked="draft.include_api_access">记录管理接口访问</a-checkbox>
      <p class="log-settings__hint">配置立即应用于当前进程的日志缓冲区。达到保留时长或容量上限的记录会被淘汰。</p>
      <div class="monitor-records__actions">
        <a-button type="primary" html-type="submit" :loading="busy" :disabled="!valid || !changed">保存并应用</a-button>
        <a-button :disabled="busy" @click="draft = { ...defaultLogSettings }">恢复默认值</a-button>
      </div>
    </form>
  </section>
</template>

<style scoped>
.log-settings {
  margin-block-end: 16px;
  padding: 14px;
  background: var(--console-surface-muted);
  border: 1px solid var(--console-border);
  border-radius: 10px;
}
.log-settings h3 { margin-block-end: 12px; }
.log-settings__hint { margin: 6px 0 0; color: var(--console-muted); }
.log-settings .monitor-records__actions { margin-block-end: 0; }
</style>
