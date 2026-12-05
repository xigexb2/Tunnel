<script setup lang="ts">
import { Switch } from 'ant-design-vue'
import { computed, reactive, watch } from 'vue'
import type { Schedule } from './api'

const props = defineProps<{ settings: Schedule; busy: boolean; saving: boolean }>()
const emit = defineEmits<{ save: [value: Schedule] }>()
const draft = reactive({ enabled: false, time: '00:00', timezone: '', retention: 7 as number | null })

watch(() => props.settings, settings => {
  draft.enabled = settings.enabled
  draft.time = [
    String(settings.hour).padStart(2, '0'),
    String(settings.minute).padStart(2, '0'),
  ].join(':')
  draft.timezone = settings.timezone
  draft.retention = settings.retention_days
}, { immediate: true })

const pending = computed<Schedule | undefined>(() => {
  const timezone = draft.timezone.trim()
  const retention = draft.retention
  if (!/^\d{2}:\d{2}$/.test(draft.time) || retention === null || !Number.isInteger(retention)
    || retention < 1 || retention > 365 || !timezone) return
  const [hour, minute] = draft.time.split(':').map(Number)
  if (hour > 23 || minute > 59) return
  const saved = props.settings
  if (draft.enabled === saved.enabled && hour === saved.hour && minute === saved.minute
    && timezone === saved.timezone && retention === saved.retention_days) return
  return { enabled: draft.enabled, hour, minute, timezone, retention_days: retention }
})

function save() {
  if (!props.busy && !props.saving && pending.value) emit('save', pending.value)
}
</script>

<template>
  <section class="backup-card" aria-labelledby="backup-schedule-title">
    <h2 id="backup-schedule-title">定时备份</h2>
    <a-form layout="vertical" :model="draft" :disabled="busy" @finish="save">
      <a-form-item label="启用定时备份" html-for="backup-enabled">
        <Switch id="backup-enabled" v-model:checked="draft.enabled" />
      </a-form-item>
      <div class="backup-fields">
        <a-form-item label="每日执行时间" html-for="backup-time" required>
          <a-input id="backup-time" v-model:value="draft.time" type="time" required />
        </a-form-item>
        <a-form-item label="时区" html-for="backup-timezone" required>
          <a-input id="backup-timezone" v-model:value="draft.timezone" placeholder="Asia/Shanghai"
            autocomplete="off" :maxlength="64" required />
        </a-form-item>
        <a-form-item label="备份保留天数" html-for="backup-retention" required>
          <a-input-number id="backup-retention" v-model:value="draft.retention" :min="1" :max="365"
            :precision="0" :controls="false" class="backup-number" required />
        </a-form-item>
      </div>
      <p v-if="draft.retention" class="backup-hint">保留最近 {{ draft.retention }} 天的备份。</p>
      <a-button type="primary" html-type="submit" :disabled="busy || !pending" :loading="saving">保存备份策略</a-button>
    </a-form>
  </section>
</template>

<style scoped>
.backup-number { inline-size: 100%; }
</style>
