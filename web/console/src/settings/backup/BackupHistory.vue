<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import ListPagination from '../../lists/ListPagination.vue'
import { downloadBackup, type BackupRecord, type BackupStatus } from './api'

const props = defineProps<{ rows: BackupRecord[]; timezone: string; busy: boolean; refreshing: boolean; creating: boolean }>()
const emit = defineEmits<{ refresh: []; create: []; restore: [record: BackupRecord]; remove: [record: BackupRecord] }>()
const page = ref(1)
const size = ref(10)
const statusView: Record<BackupStatus, { title: string; color: string }> = {
  running: { title: '进行中', color: 'processing' },
  completed: { title: '已完成', color: 'success' },
  failed: { title: '失败', color: 'error' },
}

const dateFormat = computed(() => new Intl.DateTimeFormat('zh-CN', {
  dateStyle: 'short',
  timeStyle: 'medium',
  timeZone: props.timezone,
}))
const numberFormat = new Intl.NumberFormat('zh-CN', { maximumFractionDigits: 1 })
const sorted = computed(() => [...props.rows].sort((left, right) => right.created_at - left.created_at))
const visible = computed(() => sorted.value.slice((page.value - 1) * size.value, page.value * size.value))

watch(() => props.rows.length, count => {
  page.value = Math.min(page.value, Math.max(1, Math.ceil(count / size.value)))
})

function setPage(nextPage: number, nextSize: number) {
  page.value = nextPage
  size.value = nextSize
}

function formatSize(bytes: number) {
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB']
  const power = bytes > 0 ? Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1) : 0
  return numberFormat.format(bytes / (1024 ** power)) + ' ' + units[power]
}
</script>

<template>
  <section class="backup-card" aria-labelledby="backup-history-title">
    <div class="history-heading">
      <h2 id="backup-history-title">备份记录</h2>
      <a-space wrap>
        <a-button :loading="refreshing" @click="emit('refresh')">刷新</a-button>
        <a-button type="primary" :disabled="busy" :loading="creating" @click="emit('create')">
          手动备份
        </a-button>
      </a-space>
    </div>
    <p v-if="!rows.length" class="history-empty">暂无备份记录</p>
    <div v-else class="history-scroll" role="region" aria-label="备份记录" tabindex="0">
      <table class="history-table">
        <thead>
          <tr>
            <th scope="col">文件名</th>
            <th scope="col">状态</th>
            <th scope="col">大小</th>
            <th scope="col">存储位置</th>
            <th scope="col">触发方式</th>
            <th scope="col">创建时间</th>
            <th scope="col">操作</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="record of visible" :key="record.id">
            <td class="backup-filename">
              <strong>{{ record.filename }}</strong>
              <p v-if="record.error" class="backup-error">{{ record.error }}</p>
            </td>
            <td><a-tag :color="statusView[record.status].color">{{ statusView[record.status].title }}</a-tag></td>
            <td>{{ record.status === 'completed' ? formatSize(record.size) : '—' }}</td>
            <td>{{ record.storage === 'local' ? '本地' : 'S3' }}</td>
            <td>{{ record.trigger === 'manual' ? '手动' : '定时' }}</td>
            <td>{{ dateFormat.format(new Date(record.created_at * 1000)) }}</td>
            <td>
              <a-space :size="2">
                <a-button v-if="record.status === 'completed'" type="link" size="small"
                  :href="downloadBackup(record.id)" :download="record.filename" :aria-label="'下载 ' + record.filename">
                  下载
                </a-button>
                <a-button v-if="record.status === 'completed'" type="link" size="small"
                  :disabled="busy" :aria-label="'恢复 ' + record.filename" @click="emit('restore', record)">
                  恢复
                </a-button>
                <a-button v-if="record.status !== 'running'" danger type="link" size="small"
                  :disabled="busy" :aria-label="'删除 ' + record.filename" @click="emit('remove', record)">
                  删除
                </a-button>
              </a-space>
            </td>
          </tr>
        </tbody>
      </table>
    </div>
    <ListPagination v-if="rows.length > 10" :page="page" :page-size="size" :total="rows.length" @change="setPage" />
  </section>
</template>

<style scoped>
.history-heading { display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 12px; }
.history-scroll { margin-block-start: 12px; max-inline-size: 100%; overflow-x: auto; }
.history-table { inline-size: 100%; text-align: start; border-collapse: collapse; white-space: nowrap; }
.history-table th, .history-table td { padding: 12px 10px; text-align: start; border-block-end: 1px solid var(--console-border); }
.history-table th { color: var(--console-muted); font-weight: 600; }
.backup-filename { min-inline-size: 150px; max-inline-size: 320px; white-space: normal; overflow-wrap: anywhere; }
.backup-error { margin: 4px 0 0; color: var(--console-danger, var(--console-text)); font-size: 13px; }
.history-empty { margin: 12px 0 0; padding: 20px 0; text-align: center; color: var(--console-muted); }
</style>
