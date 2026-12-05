<script setup lang="ts">
import { computed, onMounted, onUnmounted, reactive, ref } from 'vue'
import { message } from 'ant-design-vue'
import BusinessDrawer from '../../layout/BusinessDrawer.vue'
import ListPagination from '../../lists/ListPagination.vue'
import { listPageSizes } from '../../lists/useListPage'
import { normalizeSource, validAddress } from '../../security/source-rules'
import { clearLoginRecords, listLoginRecords, saveLoginBan, type LoginAttempt, type LoginBan, type RecordType, type SecurityPage } from './api'
import { saveBanRule } from './ban-rules-api'

const props = defineProps<{ type: RecordType }>()
const emit = defineEmits<{ ruleSaved: [] }>()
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
const selected = ref<LoginAttempt | LoginBan>()
const dialogError = ref('')
const form = reactive({ source: '', duration: 30 as number | null, unit: 86400, until: '', mode: 'duration' as 'duration' | 'date' })
const initialForm = ref('')
const sourceText = computed(() => form.source.trim())
const fixedDuration = computed(() => Number(form.duration) * form.unit)
const dateDeadline = computed(() => new Date(form.until).getTime())
const draftSignature = () => JSON.stringify({
  source: normalizeSource(sourceText.value) ?? sourceText.value,
  mode: form.mode,
  time: form.mode === 'date' ? dateDeadline.value : fixedDuration.value,
})
const dirty = computed(() => draftSignature() !== initialForm.value)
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
  Object.assign(form, { source: row?.ip ?? '', duration: 30, unit: 86400, until: local, mode: row ? 'date' : 'duration' })
  initialForm.value = draftSignature()
  dialogError.value = ''
  editor.value = row ? 'edit' : 'new'
}

function openDeletion(ip?: string) {
  dialogError.value = ''
  deletion.value = { ip }
}

function openRecord(row: LoginAttempt | LoginBan) {
  dialogError.value = ''
  selected.value = row
}

function closeEditor() {
  if (mutating.value) return
  editor.value = undefined
  dialogError.value = ''
}

function editSelected() {
  if (selected.value && 'locked_at' in selected.value) openEditor(selected.value)
}

async function mutate(operation: () => Promise<unknown>, feedback: string, nextTab: 'records' | 'rules' = 'records') {
  if (mutating.value) return
  mutating.value = true
  dialogError.value = ''
  try {
    await operation()
    request.signal.throwIfAborted()
    deletion.value = undefined
    editor.value = undefined
    selected.value = undefined
    message.success(feedback)
    if (nextTab === 'rules') emit('ruleSaved')
    else await load()
  } catch (reason) {
    if (!request.signal.aborted) dialogError.value = reason instanceof Error ? reason.message : '操作失败，请重试'
  } finally {
    mutating.value = false
  }
}

function applyBan() {
  if (!editor.value) return
  const source = sourceText.value
  const singleAddress = validAddress(source)
  const rule = editor.value === 'new' && !singleAddress ? normalizeSource(source) : undefined
  if (!singleAddress && !rule) {
    dialogError.value = editor.value === 'edit' ? '请输入完整的 IPv4 或 IPv6 地址。'
      : '请输入有效的 IP 地址、CIDR 网段或 GeoX 规则。'
    return
  }
  if (form.mode === 'date' && !form.until) {
    dialogError.value = '请选择封禁到期时间。'
    return
  }
  const duration = form.mode === 'date' ? Math.ceil((dateDeadline.value - Date.now()) / 1000) : fixedDuration.value
  if (!Number.isSafeInteger(duration) || duration < 60 || duration > 31_536_000) {
    dialogError.value = form.mode === 'date' ? '到期时间须在当前时间之后 1 分钟至 365 天内。' : '封禁时长须为 1 分钟至 365 天。'
    return
  }
  if (rule) {
    void mutate(() => saveBanRule(undefined, { source: rule, duration_seconds: duration }, request.signal), '封禁规则已添加', 'rules')
  } else {
    void mutate(() => saveLoginBan(source, duration, request.signal), editor.value === 'edit' ? '封禁时间已更新' : 'IP 已封禁')
  }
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
    <business-table :data="result?.items ?? []" :loading="loading" :row-config="{ keyField: 'ip' }"
      :empty-text="bans ? '暂无封禁 IP' : '暂无登录失败记录'" :first-row="((result?.page ?? 1) - 1) * (result?.page_size ?? 10)">
      <vxe-column field="ip" title="IP 地址" min-width="170" class-name="wrap-table-cell" />
      <vxe-column v-if="!bans" field="failures" title="失败次数" width="100" />
      <vxe-column :title="bans ? '封禁时间' : '最近失败'" min-width="174"><template #default="{ row }">
        {{ dateText(bans ? row.locked_at : row.last_failed_at) }}
      </template></vxe-column>
      <vxe-column :title="bans ? '封禁到期' : '记录到期'" min-width="174"><template #default="{ row }">
        {{ dateText(row.expires_at) }}
      </template></vxe-column>
      <vxe-column title="操作" width="145"><template #default="{ row }">
        <a-button type="link" size="small" @click="openRecord(row)">查看</a-button>
        <a-button type="link" size="small" danger @click="openDeletion(row.ip)">{{ action }}</a-button>
      </template></vxe-column>
    </business-table>
    <ListPagination v-if="result" :page="result.page" :page-size="result.page_size" :total="result.total" :disabled="loading || mutating" @change="load" />
  </section>

  <a-modal :open="!!deletion" centered :title="deletion?.ip ? `${action} ${deletion.ip}` : bulkAction"
    :confirm-loading="mutating" :closable="!mutating" :keyboard="!mutating" :mask-closable="false"
    ok-text="确认" cancel-text="取消" :ok-button-props="{ danger: true }" :cancel-button-props="{ disabled: mutating }"
    @cancel="!mutating && (deletion = undefined)"
    @ok="mutate(() => clearLoginRecords(type, deletion?.ip, request.signal), bans ? '封禁已解除' : '失败记录已清除')">
    <a-alert v-if="dialogError" :message="dialogError" type="error" show-icon />
    <p v-if="deletion?.ip">{{ bans ? '解除该 IP 的封禁？' : '清除该 IP 的连续失败次数？' }}</p>
    <p v-else>{{ bans ? '解除所有 IP 的封禁，包括当前筛选未显示的记录？' : '清空所有 IP 的连续失败记录，包括当前筛选未显示的记录？' }}</p>
  </a-modal>

  <BusinessDrawer v-if="selected" :title="selected.ip" :description="title"
    :busy="mutating || Boolean(editor)" @close="selected = undefined">
    <template #summary>
      <a-descriptions :column="1" size="small">
        <a-descriptions-item :label="bans ? '封禁到期' : '记录到期'">{{ dateText(selected.expires_at) }}</a-descriptions-item>
      </a-descriptions>
    </template>
    <a-descriptions :column="1" size="small" bordered>
      <template v-if="'failures' in selected">
        <a-descriptions-item label="失败次数">{{ selected.failures }}</a-descriptions-item>
        <a-descriptions-item label="最近失败">{{ dateText(selected.last_failed_at) }}</a-descriptions-item>
      </template>
      <a-descriptions-item v-else label="封禁时间">{{ dateText(selected.locked_at) }}</a-descriptions-item>
    </a-descriptions>
    <template #footer>
      <a-space wrap>
        <a-button :disabled="mutating" @click="selected = undefined">关闭</a-button>
        <a-button v-if="bans" type="primary" @click="editSelected">修改到期时间</a-button>
      </a-space>
    </template>
  </BusinessDrawer>
  <BusinessDrawer v-if="editor" :title="editor === 'edit' ? '修改封禁到期时间' : '手动封禁 IP'"
    :modal="editor === 'edit'" :description="editor === 'edit' ? selected?.ip : undefined"
    :busy="mutating" :dirty="dirty" @close="closeEditor">
    <a-alert v-if="dialogError" :message="dialogError" type="error" show-icon />
    <a-form :model="form" layout="vertical" @finish="applyBan">
      <a-form-item :label="editor === 'edit' ? 'IP 地址' : '封禁来源'" html-for="login-ban-ip" required
        :extra="editor === 'new' ? '支持 IPv4、IPv6、CIDR 网段（例如 192.0.2.0/24）和 GeoX 规则（例如 GEOIP,CN）。' : undefined">
        <a-input id="login-ban-ip" v-model:value="form.source" :maxlength="editor === 'edit' ? 45 : 64"
          :disabled="mutating || editor === 'edit'" />
      </a-form-item>
      <a-form-item label="时间设置" html-for="login-ban-mode" required>
        <a-select id="login-ban-mode" v-model:value="form.mode" :disabled="mutating"
          :options="[{ value: 'duration', label: '从现在起指定时长' }, { value: 'date', label: '指定到期时间' }]" />
      </a-form-item>
      <a-form-item v-if="form.mode === 'duration'" label="封禁时长" html-for="login-ban-duration" required>
        <div class="duration-controls">
          <a-input-number id="login-ban-duration" v-model:value="form.duration" :disabled="mutating" :min="1" :precision="0" />
          <a-select v-model:value="form.unit" aria-label="时长单位" aria-required="true" :options="units" :disabled="mutating" />
        </div>
      </a-form-item>
      <a-form-item v-else label="到期时间（本地时区）" html-for="login-ban-until" required>
        <a-input id="login-ban-until" v-model:value="form.until" type="datetime-local" step="1" :disabled="mutating" />
      </a-form-item>
    </a-form>
    <template #footer="{ requestClose }">
      <a-button :disabled="mutating" @click="requestClose">取消</a-button>
      <a-button type="primary" :loading="mutating" @click="applyBan">保存</a-button>
    </template>
  </BusinessDrawer>
</template>

<style scoped>
.record-panel { display: grid; gap: 12px; }
.record-toolbar { display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 8px 16px; }
.record-toolbar .record-filter { display: flex; flex: 1 1 225px; gap: 8px; max-inline-size: 340px; }
.record-filter :deep(.ant-input-affix-wrapper) { min-inline-size: 0; }
.record-actions { display: flex; flex-wrap: wrap; gap: 8px; }
.duration-controls { display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 96px); gap: 8px; }
.duration-controls :deep(.ant-input-number) { width: 100%; }
@container (max-width: 530px) {
  .record-toolbar .record-filter { max-inline-size: none; flex-basis: 100%; }
  .record-actions { flex: 1; }
  .record-actions > button { flex: 1; }
}
</style>
