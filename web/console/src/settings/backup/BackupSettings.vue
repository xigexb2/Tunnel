<script setup lang="ts">
import { message } from 'ant-design-vue'
import { computed, onMounted, onScopeDispose, ref } from 'vue'
import IdentityConfirmationDialog from '../../accounts/IdentityConfirmationDialog.vue'
import type { Verification } from '../../accounts/verification'
import BackupHistory from './BackupHistory.vue'
import BackupScheduleForm from './BackupScheduleForm.vue'
import BackupStorageForm from './BackupStorageForm.vue'
import {
  createBackup, deleteBackup, loadBackup, restoreBackup, saveBackup, testBackup,
  type BackupRecord, type BackupSettings, type BackupSettingsUpdate, type BackupState, type Schedule, type S3Input, type S3View, type StorageInput,
} from './api'

type SettingsSection = 'storage' | 'schedule'
type Action = SettingsSection | 'test' | 'create' | 'restore' | 'delete'

const lifetime = new AbortController()
const state = ref<BackupState>()
const storage = ref<S3View | null>()
const schedule = ref<Schedule>()
const action = ref<Action>()
const refreshing = ref(false)
const loadError = ref('')
const backupAccepted = ref(false)
const restoreRecord = ref<BackupRecord>()
const restoreConfirmed = ref(false)
const deleteRecord = ref<BackupRecord>()
const dialogError = ref('')
let refreshTimer: number | undefined
let request: AbortController | undefined

const running = computed(() => backupAccepted.value || state.value?.restore?.status === 'running'
  || Boolean(state.value?.records.some(record => record.status === 'running')))
const busy = computed(() => running.value || Boolean(action.value))
const storageConfigured = computed(() => Boolean(state.value?.settings.s3?.secret_configured))

function explain(error: unknown, fallback: string) {
  return error instanceof Error && error.message ? error.message : fallback
}

function syncSettings(settings: BackupSettings, section?: SettingsSection) {
  if (storage.value === undefined || section === 'storage') {
    storage.value = settings.s3
  }
  if (!schedule.value || section === 'schedule') {
    schedule.value = persistedSchedule(settings)
  }
}

async function refresh() {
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
    backupAccepted.value = false
    syncSettings(next.settings)
    loadError.value = ''
  } catch (error) {
    if (!pending.signal.aborted) loadError.value = explain(error, '无法加载备份信息，请刷新重试。')
  } finally {
    if (pending.signal.aborted) return
    refreshing.value = false
    refreshTimer = window.setTimeout(() => void refresh(), running.value || loadError.value ? 3_000 : 20_000)
  }
}

function persistedSchedule(settings: BackupSettings): Schedule {
  const { enabled, hour, minute, timezone, retention_days } = settings
  return { enabled, hour, minute, timezone, retention_days }
}

async function mutate<T>(
  kind: Action, run: () => Promise<T>, success: string, failure: string, apply?: (result: T) => void,
) {
  if (action.value) return
  if (running.value) {
    dialogError.value = '已有备份或恢复任务正在运行，请稍后重试。'
    return
  }
  action.value = kind
  dialogError.value = ''
  try {
    const result = await run()
    if (lifetime.signal.aborted) return
    apply?.(result)
    if (kind === 'restore') closeRestore()
    if (kind === 'delete') deleteRecord.value = undefined
    message.success(success)
    if (kind !== 'test') await refresh()
  } catch (error) {
    if (lifetime.signal.aborted) return
    const description = explain(error, failure)
    if (kind === 'restore' || kind === 'delete') dialogError.value = description
    else message.error(description)
  } finally {
    action.value = undefined
  }
}

function saveSettings(input: BackupSettingsUpdate, success: string, failure: string) {
  return mutate(input.section, () => saveBackup(input, lifetime.signal), success, failure, settings => {
    if (state.value) state.value.settings = settings
    syncSettings(settings, input.section)
  })
}

function storeLocation(value: StorageInput) {
  return saveSettings({ section: 'storage', ...value }, '存储配置已保存', '无法保存存储配置。')
}

function storeSchedule(value: Schedule) {
  return saveSettings({ section: 'schedule', ...value }, '备份策略已保存', '无法保存备份策略。')
}

function testStorage(value: S3Input) {
  return mutate('test', () => testBackup(value, lifetime.signal), 'S3 连接测试通过', '无法连接 S3，请检查存储配置。')
}

function startBackup() {
  if (!storageConfigured.value) return
  return mutate('create', () => createBackup(lifetime.signal), '已提交备份任务', '无法创建备份。', () => {
    backupAccepted.value = true
  })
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

function confirmRestore(verification: Verification) {
  const record = restoreRecord.value
  if (!record || !restoreConfirmed.value) return
  return mutate('restore', () => restoreBackup(record.id, verification, lifetime.signal), '已提交恢复任务', '无法启动恢复。', job => {
    if (state.value) state.value.restore = job
  })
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
    <template v-if="state && storage !== undefined && schedule">
      <a-alert v-if="state.restore?.status === 'running'" type="info" show-icon
        message="正在恢复数据库，管理服务可能短时断开。" />
      <a-alert v-else-if="state.restore?.status === 'failed'" type="error" show-icon
        message="备份恢复失败" :description="state.restore.error ?? undefined" />
      <a-alert v-else-if="state.restore?.status === 'completed'" type="success" show-icon message="最近一次恢复已完成" />
      <a-alert v-if="backupAccepted" type="info" show-icon message="备份任务已受理，正在读取任务状态。" />
      <a-alert v-if="!storageConfigured" type="info" show-icon message="保存对象存储配置后可执行手动和定时备份。" />
      <BackupStorageForm :settings="storage" :busy="busy" :action="action" @save="storeLocation" @test="testStorage" />
      <BackupScheduleForm :settings="schedule" :busy="busy" :saving="action === 'schedule'" @save="storeSchedule" />
      <BackupHistory :rows="state.records" :timezone="state.settings.timezone" :busy="busy" :refreshing="refreshing"
        :creating="action === 'create'" :can-create="storageConfigured"
        @refresh="refresh()" @create="startBackup" @restore="chooseRestore" @remove="chooseDelete" />
    </template>
    <a-modal v-if="restoreRecord && !restoreConfirmed" :open="true" centered title="覆盖恢复整套数据"
      ok-text="继续恢复" cancel-text="取消" :ok-button-props="{ danger: true }"
      @ok="restoreConfirmed = true" @cancel="closeRestore">
      <p>将用 <strong>{{ restoreRecord.filename }}</strong> 覆盖整个数据库，包括配置、密钥和设备状态。</p>
      <a-alert type="warning" show-icon message="备份之后新增的业务记录将被清除，后续修改也会被覆盖。"
        description="恢复期间管理服务可能短时断开。" />
    </a-modal>
    <IdentityConfirmationDialog v-else-if="restoreRecord" title="确认覆盖恢复" confirm-text="确认恢复" danger
      :busy="action === 'restore'" :error="dialogError" @confirm="confirmRestore" @cancel="closeRestore">
      <p>验证身份后，将用 <strong>{{ restoreRecord.filename }}</strong> 覆盖整个数据库。</p>
      <p>备份之后新增的业务记录将被清除。</p>
    </IdentityConfirmationDialog>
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
@media (max-width: 620px) {
  .backup-settings :deep(.backup-fields) { grid-template-columns: minmax(0, 1fr); }
}
</style>
