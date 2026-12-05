<script setup lang="ts">
import { message } from 'ant-design-vue'
import { computed, onMounted, onScopeDispose, ref } from 'vue'
import PasswordConfirmationDialog from '../../accounts/PasswordConfirmationDialog.vue'
import BackupHistory from './BackupHistory.vue'
import BackupScheduleForm from './BackupScheduleForm.vue'
import BackupStorageForm from './BackupStorageForm.vue'
import {
  createBackup, deleteBackup, loadBackup, restoreBackup, saveBackup, testBackup,
  type BackupRecord, type BackupSettings, type BackupState, type Schedule, type S3Input, type StorageInput,
} from './api'

type SettingsSection = 'storage' | 'schedule'
type Action = SettingsSection | 'test' | 'create' | 'restore' | 'delete'

const lifetime = new AbortController()
const state = ref<BackupState>()
const storage = ref<Pick<BackupSettings, 'storage' | 's3'>>()
const schedule = ref<Schedule>()
const action = ref<Action>()
const refreshing = ref(false)
const loadError = ref('')
const restoreRecord = ref<BackupRecord>()
const restoreConfirmed = ref(false)
const deleteRecord = ref<BackupRecord>()
const dialogError = ref('')
let refreshTimer: number | undefined
let request: AbortController | undefined

const running = computed(() => state.value?.restore?.status === 'running'
  || Boolean(state.value?.records.some(record => record.status === 'running')))
const busy = computed(() => running.value || Boolean(action.value))

function explain(error: unknown, fallback: string) {
  return error instanceof Error && error.message ? error.message : fallback
}

function syncSettings(settings: BackupSettings, section?: SettingsSection) {
  if (!storage.value || section === 'storage') {
    storage.value = { storage: settings.storage, s3: settings.s3 }
  }
  if (!schedule.value || section === 'schedule') {
    const { enabled, hour, minute, timezone, retention_days } = settings
    schedule.value = { enabled, hour, minute, timezone, retention_days }
  }
}

async function refresh(section?: SettingsSection) {
  if (lifetime.signal.aborted) return
  window.clearTimeout(refreshTimer)
  request?.abort()
  const pending = new AbortController()
  request = pending
  refreshing.value = true
  try {
    const next = await loadBackup(pending.signal)
    if (pending.signal.aborted) return
    state.value = next
    syncSettings(next.settings, section)
    loadError.value = ''
  } catch (error) {
    if (!pending.signal.aborted) loadError.value = explain(error, '无法加载备份信息，请刷新重试。')
  } finally {
    if (pending.signal.aborted) return
    refreshing.value = false
    refreshTimer = window.setTimeout(() => void refresh(), running.value || loadError.value ? 3_000 : 20_000)
  }
}

function persistedStorage(settings: BackupSettings): StorageInput {
  if (!settings.s3) return { storage: settings.storage, s3: null }
  const { endpoint, region, bucket, prefix, access_key_id, path_style } = settings.s3
  return { storage: settings.storage, s3: { endpoint, region, bucket, prefix, access_key_id, path_style } }
}

function persistedSchedule(settings: BackupSettings): Schedule {
  const { enabled, hour, minute, timezone, retention_days } = settings
  return { enabled, hour, minute, timezone, retention_days }
}

async function mutate(kind: Action, run: () => Promise<unknown>, success: string, failure: string) {
  if (action.value) return
  if (running.value) {
    dialogError.value = '已有备份或恢复任务正在运行，请稍后重试。'
    return
  }
  action.value = kind
  dialogError.value = ''
  try {
    await run()
    if (lifetime.signal.aborted) return
    if (kind === 'restore') closeRestore()
    if (kind === 'delete') deleteRecord.value = undefined
    message.success(success)
    if (kind !== 'test') await refresh(kind === 'storage' || kind === 'schedule' ? kind : undefined)
  } catch (error) {
    if (lifetime.signal.aborted) return
    const description = explain(error, failure)
    if (kind === 'restore' || kind === 'delete') dialogError.value = description
    else message.error(description)
  } finally {
    action.value = undefined
  }
}

function storeLocation(value: StorageInput) {
  if (!state.value) return
  const input = {
    ...persistedSchedule(state.value.settings),
    storage: value.storage,
    s3: value.s3 ?? persistedStorage(state.value.settings).s3,
  }
  return mutate('storage', () => saveBackup(input, lifetime.signal), '存储配置已保存', '无法保存存储配置。')
}

function storeSchedule(value: Schedule) {
  if (!state.value) return
  const input = { ...persistedStorage(state.value.settings), ...value }
  return mutate('schedule', () => saveBackup(input, lifetime.signal), '备份策略已保存', '无法保存备份策略。')
}

function testStorage(value: S3Input) {
  return mutate('test', () => testBackup(value, lifetime.signal), 'S3 连接测试通过', '无法连接 S3，请检查存储配置。')
}

function startBackup() {
  return mutate('create', () => createBackup(lifetime.signal), '已提交备份任务', '无法创建备份。')
}

function chooseRestore(record: BackupRecord) {
  dialogError.value = ''
  restoreConfirmed.value = false
  restoreRecord.value = record
}

function closeRestore() {
  restoreRecord.value = undefined
  restoreConfirmed.value = false
}

function chooseDelete(record: BackupRecord) {
  dialogError.value = ''
  deleteRecord.value = record
}

function confirmRestore(password: string) {
  const record = restoreRecord.value
  if (!record) return
  return mutate('restore', () => restoreBackup(record.id, password, lifetime.signal), '已提交恢复任务', '无法启动恢复。')
}

function confirmDelete() {
  const record = deleteRecord.value
  if (!record) return
  return mutate('delete', () => deleteBackup(record.id, lifetime.signal), '备份已删除', '无法删除备份。')
}

onMounted(() => void refresh())
onScopeDispose(() => {
  window.clearTimeout(refreshTimer)
  lifetime.abort()
  request?.abort()
})
</script>

<template>
  <div class="backup-settings">
    <a-alert v-if="loadError" type="warning" show-icon :message="loadError">
      <template #action><a-button size="small" :loading="refreshing" @click="refresh()">重试</a-button></template>
    </a-alert>
    <a-spin v-if="!state && !loadError" aria-label="正在读取备份配置" />
    <template v-if="state && storage && schedule">
      <a-alert v-if="state.restore?.status === 'running'" type="info" show-icon
        message="正在恢复数据库、数据和日志，管理服务可能短时断开。" />
      <a-alert v-else-if="state.restore?.status === 'failed'" type="error" show-icon
        message="备份恢复失败" :description="state.restore.error ?? undefined" />
      <a-alert v-else-if="state.restore?.status === 'completed'" type="success" show-icon message="最近一次恢复已完成" />
      <BackupStorageForm :settings="storage" :busy="busy" :action="action" @save="storeLocation" @test="testStorage" />
      <BackupScheduleForm :settings="schedule" :busy="busy" :saving="action === 'schedule'" @save="storeSchedule" />
      <BackupHistory :rows="state.records" :timezone="state.settings.timezone" :busy="busy" :refreshing="refreshing"
        :creating="action === 'create'" @refresh="refresh()" @create="startBackup" @restore="chooseRestore" @remove="chooseDelete" />
    </template>
    <a-modal v-if="restoreRecord && !restoreConfirmed" :open="true" centered title="覆盖恢复整套数据"
      ok-text="继续恢复" cancel-text="取消" :ok-button-props="{ danger: true }"
      @ok="restoreConfirmed = true" @cancel="closeRestore">
      <p>将用 <strong>{{ restoreRecord.filename }}</strong> 整体覆盖当前数据库、数据目录和日志目录。</p>
      <a-alert type="warning" show-icon message="备份之后新增的记录和文件将被删除，后续修改也会被覆盖。"
        description="恢复期间管理服务可能短时断开。" />
    </a-modal>
    <PasswordConfirmationDialog v-else-if="restoreRecord" title="确认覆盖恢复" confirm-text="确认恢复" danger
      :busy="action === 'restore'" :error="dialogError" @confirm="confirmRestore" @cancel="closeRestore">
      <p>输入当前账号密码，确认用 <strong>{{ restoreRecord.filename }}</strong> 覆盖整个数据库和数据、日志目录。</p>
      <p>备份之后新增的记录和文件将被删除。</p>
    </PasswordConfirmationDialog>
    <a-modal v-if="deleteRecord" :open="true" centered title="删除备份" ok-text="删除" cancel-text="取消"
      :closable="action !== 'delete'" :keyboard="action !== 'delete'" :confirm-loading="action === 'delete'"
      :ok-button-props="{ danger: true }" :cancel-button-props="{ disabled: action === 'delete' }"
      @ok="confirmDelete" @cancel="deleteRecord = undefined">
      <p>确定删除 <strong>{{ deleteRecord.filename }}</strong>？</p>
      <a-alert v-if="dialogError" type="error" show-icon :message="dialogError" />
    </a-modal>
  </div>
</template>

<style scoped>
.backup-settings {
  display: grid;
  gap: 16px;
  max-inline-size: 1280px;
  margin-inline: auto;
  padding-block-end: 8px;
}
.backup-settings :deep(.backup-card) {
  min-inline-size: 0;
  padding: clamp(16px, 3vw, 24px);
  border: 1px solid var(--console-border);
  border-radius: 12px;
  background: var(--console-surface);
}
.backup-settings :deep(.backup-card h2) {
  margin: 0;
  font-size: 16px;
  font-weight: 650;
}
.backup-settings :deep(.backup-card > form) { margin-block-start: 16px; }
.backup-settings :deep(.backup-fields) {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  column-gap: 16px;
}
.backup-settings :deep(.backup-hint) { margin: -2px 0 16px; color: var(--console-muted); }
@media (max-width: 620px) {
  .backup-settings :deep(.backup-fields) { grid-template-columns: minmax(0, 1fr); }
}
</style>
