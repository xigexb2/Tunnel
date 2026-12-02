<script setup lang="ts">
import { computed, onMounted, onUnmounted, reactive, ref } from 'vue'
import { message } from 'ant-design-vue'
import ListPagination from '../../lists/ListPagination.vue'
import { listPageSizes } from '../../lists/useListPage'
import { clearLoginRecords, listLoginRecords, saveLoginBan, type LoginBan, type RecordType, type SecurityPage } from './api'

const props = defineProps<{ type: RecordType }>()
const bans = computed(() => props.type === 'bans')
const title = computed(() => bans.value ? '封禁 IP' : '登录失败记录')
const bulkAction = computed(() => bans.value ? '解除全部封禁' : '清空失败记录')
const action = computed(() => bans.value ? '解封' : '清除')
const result = ref<SecurityPage>()
const loading = ref(false)
const mutating = ref(false)
const error = ref('')
const draftIp = ref('')
const filterIp = ref('')
const deletion = ref<{ ip?: string }>()
const editor = ref<'new' | 'edit'>()
const dialogError = ref('')
const form = reactive({ ip: '', duration: 30 as number | null, unit: 86400, until: '', mode: 'duration' as 'duration' | 'date' })
const units = [{ value: 60, label: '分钟' }, { value: 3600, label: '小时' }, { value: 86400, label: '天' }]
const request = new AbortController()
const dates = new Intl.DateTimeFormat('zh-CN', { dateStyle: 'medium', timeStyle: 'medium' })
const dateText = (value: number) => dates.format(new Date(value * 1000))
let pending: AbortController | undefined
let timer: number | undefined

async function load(page = result.value?.page ?? 1, size = result.value?.page_size ?? listPageSizes[0], quiet = false) {
  if (quiet && (pending || mutating.value || document.visibilityState !== 'visible')) return
  pending?.abort()
  const current = new AbortController()
  pending = current
  if (!quiet) loading.value = true
  try {
    let next = await listLoginRecords(props.type, filterIp.value, page, size, current.signal)
    const last = Math.max(1, Math.ceil(next.total / next.page_size))
    if (page > last) next = await listLoginRecords(props.type, filterIp.value, last, size, current.signal)
    if (pending === current) {
      result.value = next
      error.value = ''
    }
  } catch (reason) {
    if (pending === current && !quiet) error.value = reason instanceof Error ? reason.message : '读取记录失败'
  } finally {
    if (pending === current) {
      pending = undefined
      loading.value = false
    }
  }
}

function search() {
  filterIp.value = draftIp.value.trim()
  void load(1)
}

function openEditor(row?: Pick<LoginBan, 'ip' | 'expires_at'>) {
  const date = new Date((row?.expires_at ?? Date.now() / 1000 + 30 * 86400) * 1000)
  const local = new Date(date.getTime() - date.getTimezoneOffset() * 60_000).toISOString().slice(0, 19)
  Object.assign(form, { ip: row?.ip ?? '', duration: 30, unit: 86400, until: local, mode: row ? 'date' : 'duration' })
  dialogError.value = ''
  editor.value = row ? 'edit' : 'new'
}

function openDeletion(ip?: string) {
  dialogError.value = ''
  deletion.value = { ip }
}

async function mutate(operation: () => Promise<unknown>, feedback: string) {
  if (mutating.value) return
  mutating.value = true
  dialogError.value = ''
  try {
    await operation()
    deletion.value = undefined
    editor.value = undefined
    message.success(feedback)
    await load()
  } catch (reason) {
    if (!request.signal.aborted) dialogError.value = reason instanceof Error ? reason.message : '操作失败，请重试'
  } finally {
    mutating.value = false
  }
}

function applyBan() {
  if (!editor.value) return
  const ip = form.ip.trim()
  if (!ip) {
    dialogError.value = '请输入 IPv4 或 IPv6 地址。'
    return
  }
  const duration = form.mode === 'date' ? Math.ceil((new Date(form.until).getTime() - Date.now()) / 1000) : Number(form.duration) * form.unit
  if (!Number.isSafeInteger(duration) || duration < 60 || duration > 31_536_000) {
    dialogError.value = '封禁时长须为 1 分钟至 365 天。'
    return
  }
  void mutate(() => saveLoginBan(ip, duration, request.signal), editor.value === 'edit' ? '封禁时间已更新' : 'IP 已封禁')
}

onMounted(() => {
  void load()
  timer = window.setInterval(() => void load(undefined, undefined, true), 15_000)
})
onUnmounted(() => {
  window.clearInterval(timer)
  pending?.abort()
  pending = undefined
  request.abort()
})
</script>

<template>
  <section class="table-panel record-panel" :aria-label="title" :aria-busy="loading">
    <div class="record-toolbar">
      <form class="record-filter" role="search" @submit.prevent="search">
        <a-input v-model:value="draftIp" aria-label="搜索安全记录" :placeholder="bans ? '搜索 IP 地址' : '搜索 IP 地址或失败次数'" :maxlength="64" allow-clear />
        <a-button html-type="submit" :disabled="loading || mutating">筛选</a-button>
      </form>
      <div class="record-actions">
        <a-button :loading="loading" :disabled="mutating" @click="load()">刷新</a-button>
        <a-button v-if="bans" type="primary" :disabled="!result || mutating" @click="openEditor()">手动封禁</a-button>
        <a-button danger :disabled="!result || mutating || (!filterIp && result.total === 0)" @click="openDeletion()">{{ bulkAction }}</a-button>
      </div>
    </div>
    <a-alert v-if="error" :message="error" type="error" show-icon />
    <a-spin v-if="loading && !result" />
    <ul v-else-if="result?.items.length" class="compact-list">
      <li v-for="row in result.items" :key="row.ip" class="compact-card record-row">
        <div class="record-data">
          <h3 class="compact-card__title mono">{{ row.ip }}</h3>
          <dl class="compact-card__facts">
            <template v-if="'failures' in row">
              <div><dt>失败次数</dt><dd>{{ row.failures }}</dd></div>
              <div><dt>最近失败</dt><dd>{{ dateText(row.last_failed_at) }}</dd></div>
            </template>
            <div v-else><dt>封禁时间</dt><dd>{{ dateText(row.locked_at) }}</dd></div>
            <div><dt>{{ bans ? '封禁到期' : '记录到期' }}</dt><dd>{{ dateText(row.expires_at) }}</dd></div>
          </dl>
        </div>
        <div class="compact-card__actions record-row-actions">
          <a-button v-if="bans" type="link" size="small" @click="openEditor(row)">修改到期时间</a-button>
          <a-button type="link" size="small" danger @click="openDeletion(row.ip)">{{ action }}</a-button>
        </div>
      </li>
    </ul>
    <p v-else-if="result" class="compact-empty">{{ bans ? '暂无封禁 IP' : '暂无登录失败记录' }}</p>
    <ListPagination v-if="result" :page="result.page" :page-size="result.page_size" :total="result.total" @change="load" />
  </section>

  <a-modal :open="!!deletion" :title="deletion?.ip ? `${action} ${deletion.ip}` : bulkAction"
    :confirm-loading="mutating" :closable="!mutating" :keyboard="!mutating" :mask-closable="false"
    ok-text="确认" :ok-button-props="{ danger: true }" @cancel="!mutating && (deletion = undefined)"
    @ok="mutate(() => clearLoginRecords(type, deletion?.ip, request.signal), bans ? '封禁已解除' : '失败记录已清除')">
    <a-alert v-if="dialogError" :message="dialogError" type="error" show-icon />
    <p v-if="deletion?.ip">{{ bans ? '解除该 IP 的封禁？' : '清除该 IP 的连续失败次数？' }}</p>
    <p v-else>{{ bans ? '解除所有 IP 的封禁，包括当前筛选未显示的记录？' : '清空所有 IP 的连续失败记录，包括当前筛选未显示的记录？' }}</p>
  </a-modal>

  <a-modal :open="!!editor" :title="editor === 'edit' ? '修改封禁时间' : '手动封禁 IP'" :confirm-loading="mutating"
    :closable="!mutating" :keyboard="!mutating" :mask-closable="false" ok-text="保存"
    @cancel="!mutating && (editor = undefined)" @ok="applyBan">
    <a-alert v-if="dialogError" :message="dialogError" type="error" show-icon />
    <a-form :model="form" layout="vertical" @finish="applyBan">
      <a-form-item label="IP 地址" html-for="login-ban-ip" required>
        <a-input id="login-ban-ip" v-model:value="form.ip" :maxlength="45" :disabled="mutating || editor === 'edit'" />
      </a-form-item>
      <a-form-item label="时间设置" html-for="login-ban-mode">
        <a-select id="login-ban-mode" v-model:value="form.mode" :disabled="mutating"
          :options="[{ value: 'duration', label: '从现在起指定时长' }, { value: 'date', label: '指定到期时间' }]" />
      </a-form-item>
      <a-form-item v-if="form.mode === 'duration'" label="封禁时长" html-for="login-ban-duration" required>
        <div class="duration-controls">
          <a-input-number id="login-ban-duration" v-model:value="form.duration" :disabled="mutating" :min="1" :precision="0" />
          <a-select v-model:value="form.unit" aria-label="时长单位" :options="units" :disabled="mutating" />
        </div>
      </a-form-item>
      <a-form-item v-else label="到期时间（本地时区）" html-for="login-ban-until" required>
        <a-input id="login-ban-until" v-model:value="form.until" type="datetime-local" step="1" :disabled="mutating" />
      </a-form-item>
    </a-form>
  </a-modal>
</template>

<style scoped>
.record-panel { display: grid; gap: 12px; }
.record-toolbar { display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 8px 16px; }
.record-toolbar .record-filter { display: flex; flex: 1 1 225px; gap: 8px; max-inline-size: 340px; }
.record-filter :deep(.ant-input-affix-wrapper) { min-inline-size: 0; }
.record-actions { display: flex; flex-wrap: wrap; gap: 8px; }
.record-row { display: grid; grid-template-columns: minmax(0, 1fr) auto; gap: 8px 16px; align-items: center; }
.record-row .record-row-actions { margin: 0; padding: 0; border: 0; }
.duration-controls { display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 96px); gap: 8px; }
.duration-controls :deep(.ant-input-number) { width: 100%; }
@container (max-width: 530px) {
  .record-toolbar .record-filter { max-inline-size: none; flex-basis: 100%; }
  .record-actions { flex: 1; }
  .record-actions > button { flex: 1; }
  .record-row { grid-template-columns: minmax(0, 1fr); }
  .record-row .record-row-actions { padding-block-start: 6px; border-block-start: 1px solid var(--console-border); }
}
</style>
