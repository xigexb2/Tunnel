<script setup lang="ts">
import { computed, nextTick, onMounted, onScopeDispose, ref } from 'vue'
import { message, Switch } from 'ant-design-vue'
import { ApiError } from '../../api'
import { proxyOptions, type DownloadProxy } from '../../settings/proxies/api'
import { geoFiles, getGeoSettings, saveGeoSettings, updateGeoData, type GeoResponse, type GeoSettings } from './api'

const props = withDefaults(defineProps<{ canManage?: boolean }>(), { canManage: true })
const response = ref<GeoResponse>()
const draft = ref<GeoSettings>()
const proxies = ref<DownloadProxy[]>([])
const loading = ref(false)
const saving = ref(false)
const starting = ref(false)
const error = ref('')
const saveError = ref('')
const submitted = ref(false)
const invalid = computed(() => submitted.value && draft.value ? validation(draft.value) : undefined)
const proxyError = ref('')
const lifetime = new AbortController()
let polling: ReturnType<typeof setTimeout> | undefined
let pollRequest: AbortController | undefined
const busy = computed(() => loading.value || saving.value || starting.value)
const dirty = computed(() => JSON.stringify(response.value?.settings) !== JSON.stringify(draft.value))
const proxyChoices = computed(() => {
  const choices = proxies.value.map(row => ({
    value: row.id, label: row.name + (row.status === 'disabled' ? '（已停用）' : row.status === 'expired' ? '（已过期）' : ''),
  }))
  const selected = draft.value?.proxy_id
  if (selected && !choices.some(option => option.value === selected)) {
    choices.push({ value: selected, label: '当前代理' })
  }
  return choices
})
const formatter = new Intl.DateTimeFormat('zh-CN', { dateStyle: 'medium', timeStyle: 'short' })

function timestamp(value?: number | null) {
  return value ? formatter.format(new Date(value * 1000)) : '—'
}

function copy(settings: GeoSettings): GeoSettings {
  return { ...settings, urls: { ...settings.urls } }
}

function accept(next: GeoResponse, reset = false) {
  const keepDraft = !reset && dirty.value
  response.value = next
  if (!keepDraft || !draft.value) draft.value = copy(next.settings)
  resumePolling(2000)
}

function stopPolling() {
  clearTimeout(polling)
  pollRequest?.abort()
  pollRequest = undefined
}

function resumePolling(delay: number) {
  stopPolling()
  if (response.value?.status.updating && !lifetime.signal.aborted) {
    polling = setTimeout(pollStatus, delay)
  }
}

async function pollStatus() {
  const request = new AbortController()
  pollRequest = request
  try {
    const next = await getGeoSettings(request.signal)
    if (pollRequest === request) accept(next)
  } catch {
    if (pollRequest === request) resumePolling(4000)
  }
}

async function load() {
  if (busy.value) return
  loading.value = true
  error.value = ''
  try {
    accept(await getGeoSettings(lifetime.signal), true)
  } catch (reason) {
    if (!lifetime.signal.aborted) error.value = reason instanceof ApiError ? reason.message : '无法读取 GeoX 设置，请重试。'
  } finally {
    loading.value = false
  }
}

async function loadProxyChoices() {
  proxyError.value = ''
  try {
    proxies.value = await proxyOptions(lifetime.signal)
  } catch {
    if (!lifetime.signal.aborted) proxyError.value = '暂时无法读取系统代理。'
  }
}

function validation(settings: GeoSettings) {
  if (settings.enabled && settings.auto_update && !validInterval(settings.update_interval_minutes)) {
    return { id: 'geox-interval', message: '更新间隔须为 30 至 4294967295 分钟的整数。' }
  }
  for (const file of geoFiles) {
    const source = settings.urls[file.key].trim()
    try {
      const url = new URL(source)
      if (url.protocol === 'https:' && !url.username && !url.password && !source.includes('#')) continue
    } catch {
      // 使用字段名反馈地址格式错误。
    }
    return { id: 'geox-url-' + file.key, message: '请输入有效的 ' + file.name + ' HTTPS 下载地址，不能包含用户名、密码或片段。' }
  }
}

function validInterval(minutes: number) {
  return Number.isInteger(minutes) && minutes >= 30 && minutes <= 0xffff_ffff
}

function fieldFeedback(id: string) {
  return invalid.value?.id === id ? { validateStatus: 'error', help: invalid.value.message } as const : {}
}

async function save() {
  if (!props.canManage || !draft.value || busy.value || !dirty.value) return
  error.value = ''
  saveError.value = ''
  submitted.value = true
  // 手机端保存按钮与输入框可能相隔多屏，定位到当前首个可修正字段。
  const issue = invalid.value
  if (issue) {
    await nextTick()
    const field = document.getElementById(issue.id)
    field?.focus({ preventScroll: true })
    field?.scrollIntoView({ block: 'center' })
    return
  }
  const settings = copy(draft.value)
  // 清空间隔后关闭自动更新时，保留上次有效间隔，避免提交已禁用的空值。
  if (!validInterval(settings.update_interval_minutes) && response.value) {
    settings.update_interval_minutes = response.value.settings.update_interval_minutes
  }
  settings.proxy_id ||= null
  for (const file of geoFiles) settings.urls[file.key] = settings.urls[file.key].trim()
  saving.value = true
  // 写入前废弃正在处理的旧快照，避免它覆盖保存后的设置。
  stopPolling()
  try {
    accept(await saveGeoSettings(settings, lifetime.signal), true)
    submitted.value = false
    message.success('GeoX 设置已保存')
  } catch (reason) {
    if (!lifetime.signal.aborted) saveError.value = reason instanceof ApiError ? reason.message : '无法保存 GeoX 设置，请重试。'
    resumePolling(4000)
  } finally {
    saving.value = false
  }
}

async function startUpdate() {
  if (!props.canManage || busy.value || dirty.value || !response.value?.settings.enabled || response.value.status.updating) return
  starting.value = true
  error.value = ''
  try {
    accept(await updateGeoData(lifetime.signal))
    message.success('已开始更新 GeoX 数据')
  } catch (reason) {
    if (!lifetime.signal.aborted) error.value = reason instanceof ApiError ? reason.message : '无法启动 GeoX 数据更新，请重试。'
  } finally {
    starting.value = false
  }
}

function resetUrls() {
  if (response.value && draft.value) draft.value.urls = { ...response.value.defaults.urls }
}

onMounted(() => {
  void load()
  void loadProxyChoices()
})
onScopeDispose(() => {
  lifetime.abort()
  stopPolling()
})
</script>

<template>
  <section class="table-panel geox-panel" aria-label="GeoX 数据" :aria-busy="busy">
    <a-alert v-if="error" type="error" show-icon :message="error" />
    <template v-if="response && draft">
      <div class="status-bar">
        <a-tag v-if="response.status.updating" color="processing">更新中</a-tag>
        <a-tag v-else-if="!response.settings.enabled">已关闭</a-tag>
        <a-tag v-else-if="response.status.ready" color="green">可以使用</a-tag>
        <a-tag v-else color="orange">等待下载</a-tag>
        <span>上次成功 {{ timestamp(response.status.last_success_at) }}</span>
        <span>上次尝试 {{ timestamp(response.status.last_attempt_at) }}</span>
        <a-button v-if="canManage" :loading="starting || response.status.updating"
          :disabled="busy || dirty || !response.settings.enabled" @click="startUpdate">立即更新</a-button>
      </div>
      <a-alert v-if="response.status.error" type="warning" show-icon :message="response.status.error" />

      <a-form :model="draft" layout="vertical" novalidate @finish="save">
        <fieldset class="geo-fieldset" :disabled="!canManage || busy">
          <legend>更新设置</legend>
          <div class="schedule-grid">
            <a-form-item label="启用 GeoX" html-for="geox-enabled">
              <Switch id="geox-enabled" v-model:checked="draft.enabled" :disabled="!canManage || busy" />
            </a-form-item>
            <a-form-item label="自动更新" html-for="geox-auto">
              <Switch id="geox-auto" v-model:checked="draft.auto_update" :disabled="!canManage || busy || !draft.enabled" />
            </a-form-item>
            <a-form-item label="更新间隔" html-for="geox-interval" extra="最短 30 分钟，默认 24 小时。" required
              v-bind="fieldFeedback('geox-interval')">
              <a-input-number id="geox-interval" v-model:value="draft.update_interval_minutes" :min="30" :precision="0"
                :disabled="!canManage || busy || !draft.enabled || !draft.auto_update" addon-after="分钟" />
            </a-form-item>
          </div>
          <a-form-item label="下载代理" html-for="geox-proxy" extra="留空时直接下载。选择代理后，下载失败会依次尝试它的备用代理。">
            <a-select id="geox-proxy" v-model:value="draft.proxy_id" :options="proxyChoices" allow-clear show-search
              option-filter-prop="label" placeholder="直接下载" :disabled="!canManage || busy" />
            <div v-if="proxyError" class="proxy-error">
              <span>{{ proxyError }}</span>
              <a-button size="small" type="link" @click="loadProxyChoices">重试</a-button>
            </div>
          </a-form-item>
        </fieldset>

        <fieldset class="geo-fieldset" :disabled="!canManage || busy">
          <legend>数据下载地址</legend>
          <div v-for="file in geoFiles" :key="file.key" class="source-row">
            <a-form-item :label="file.name + ' · ' + file.filename" :html-for="'geox-url-' + file.key" :extra="file.purpose" required
              v-bind="fieldFeedback('geox-url-' + file.key)">
              <a-input :id="'geox-url-' + file.key" v-model:value="draft.urls[file.key]" type="url" :maxlength="2048"
                :disabled="!canManage || busy" autocomplete="off" />
            </a-form-item>
            <a-button v-if="canManage" :disabled="busy" :aria-label="'重置 ' + file.name + ' 下载地址'"
              @click="draft.urls[file.key] = response.defaults.urls[file.key]">恢复默认</a-button>
          </div>
        </fieldset>

        <a-alert v-if="saveError && dirty" type="error" show-icon :message="saveError" />
        <div v-if="canManage" class="form-actions">
          <a-button :disabled="busy" @click="resetUrls">恢复全部默认地址</a-button>
          <a-button type="primary" html-type="submit" :loading="saving" :disabled="busy || !dirty">保存设置</a-button>
        </div>
      </a-form>
    </template>
    <a-spin v-else-if="loading" />
    <a-button v-else @click="load">重新读取设置</a-button>
  </section>
</template>

<style scoped>
.geox-panel { display: grid; gap: 16px; }
.status-bar { display: flex; flex-wrap: wrap; align-items: center; gap: 8px 16px; color: var(--console-muted); }
.status-bar button { margin-inline-start: auto; }
.geo-fieldset { min-inline-size: 0; padding: 16px; margin-block-end: 16px; border: 1px solid var(--console-border); border-radius: 8px; }
.geo-fieldset legend { max-inline-size: 100%; padding: 0 6px; color: var(--console-text); font-weight: 650; }
.schedule-grid { display: grid; grid-template-columns: 1fr 1fr minmax(10rem, 2fr); gap: 12px; }
.source-row { display: grid; grid-template-columns: minmax(0, 1fr) auto; gap: 8px; align-items: start; }
.source-row > button { margin-block-start: 30px; }
.form-actions { display: flex; flex-wrap: wrap; gap: 8px; justify-content: flex-end; }
.proxy-error { color: var(--console-muted); }
@media (max-width: 640px) {
  .schedule-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .schedule-grid > :last-child { grid-column: 1 / -1; }
  .source-row { grid-template-columns: 1fr; margin-block-end: 12px; }
  .source-row > button { margin-block-start: -12px; justify-self: end; }
}
</style>
