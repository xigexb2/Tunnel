<script setup lang="ts">
import { onMounted, reactive, ref } from 'vue'
import { ApiError, api } from '../api'

type ActivityRetention = { retention_days: number; unit: 'day'; default_days?: number }
const form = reactive<ActivityRetention>({ retention_days: 30, unit: 'day' })
const loading = ref(false)
const saving = ref(false)
const error = ref('')
const saved = ref(false)

async function load() {
  loading.value = true
  error.value = ''
  try {
    Object.assign(form, await api<ActivityRetention>('/activity/settings'))
  } catch (reason) {
    error.value = reason instanceof ApiError ? reason.message : '无法读取活动日志保留设置'
  } finally { loading.value = false }
}
async function save() {
  if (!Number.isInteger(form.retention_days) || form.retention_days < 1 || form.retention_days > 3650) {
    error.value = '保留天数必须是 1 至 3650 的整数'
    return
  }
  saving.value = true
  error.value = ''
  saved.value = false
  try {
    Object.assign(form, await api<ActivityRetention>('/activity/settings', 'PUT', { retention_days: form.retention_days }))
    saved.value = true
  } catch (reason) {
    error.value = reason instanceof ApiError ? reason.message : '活动日志保留设置保存失败'
  } finally { saving.value = false }
}
onMounted(() => { void load() })
</script>

<template>
  <section class="settings-card" aria-labelledby="activity-retention-title">
    <h2 id="activity-retention-title">连接活动日志</h2>
    <p>仅保留最近的活动日志，超出时间的记录会由后台任务自动清理。</p>
    <a-form layout="inline" :model="form" @finish="save">
      <a-form-item label="保留时间"><a-input-number v-model:value="form.retention_days" :min="1" :max="3650" :precision="0" :disabled="loading || saving" /> <span class="suffix">天</span></a-form-item>
      <a-form-item><a-button type="primary" html-type="submit" :loading="saving" :disabled="loading">保存</a-button></a-form-item>
    </a-form>
    <a-alert v-if="error" type="error" show-icon :message="error" />
    <a-alert v-else-if="saved" type="success" show-icon message="活动日志保留设置已保存" />
  </section>
</template>

<style scoped>
.suffix { margin-inline-start: 8px; color: var(--console-muted); }
.ant-alert { margin-block-start: 12px; }
</style>
