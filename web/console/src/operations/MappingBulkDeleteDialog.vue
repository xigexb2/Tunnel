<script setup lang="ts">
import { onBeforeUnmount, onMounted, ref } from 'vue'
import { message } from 'ant-design-vue'
import { ApiError, type Mapping } from '../api'
import { deleteMapping, previewMappingDelete, type MappingDeletePreview } from './mapping-lifecycle-api'

const props = defineProps<{ rows: Mapping[] }>()
const emit = defineEmits<{ changed: [paths: string[]]; close: [] }>()
const scope = new AbortController()
const pending = new Set(props.rows.map(row => row.path))
const previews = ref<MappingDeletePreview[]>([])
const loading = ref(true)
const deleting = ref(false)
const error = ref('')
const missingCount = ref(0)

async function load() {
  loading.value = true
  previews.value = []
  error.value = ''
  const results = await Promise.all([...pending].map(async path => {
    try {
      return { path, preview: await previewMappingDelete(path, scope.signal) }
    } catch (reason) {
      return { path, reason }
    }
  }))
  if (scope.signal.aborted) return

  const missing: string[] = []
  for (const result of results) {
    if (result.preview) {
      previews.value.push(result.preview)
    } else if (result.reason instanceof ApiError && result.reason.status === 404) {
      pending.delete(result.path)
      missing.push(result.path)
    } else if (!error.value) {
      error.value = result.reason instanceof Error ? result.reason.message : '删除影响读取失败。'
    }
  }
  missingCount.value += missing.length
  loading.value = false
  if (missing.length) emit('changed', missing)
}

async function confirmDelete() {
  if (loading.value || deleting.value || error.value || !previews.value.length) return
  deleting.value = true
  error.value = ''
  const deleted: string[] = []
  let current: MappingDeletePreview | undefined
  try {
    for (const preview of previews.value) {
      current = preview
      const result = await deleteMapping(preview, scope.signal)
      if (!result.deleted) throw new Error('服务端未确认删除')
      pending.delete(preview.path)
      deleted.push(preview.path)
    }
    message.success(`已删除 ${props.rows.length - missingCount.value} 个映射`)
    emit('close')
  } catch (reason) {
    if (scope.signal.aborted) return
    const detail = reason instanceof Error ? reason.message : '请刷新后核对删除结果'
    error.value = `已删除 ${props.rows.length - pending.size - missingCount.value} 个映射。「${current?.label}」删除未确认，已停止本次操作。 ${detail}`
  } finally {
    if (!scope.signal.aborted) emit('changed', deleted)
    deleting.value = false
  }
}

onMounted(load)
onBeforeUnmount(() => scope.abort())
</script>

<template>
  <a-modal :open="true" centered title="批量删除映射" :confirm-loading="deleting"
    :mask-closable="false" :closable="!deleting" :keyboard="!deleting"
    :ok-button-props="{ danger: true, disabled: loading || !!error || !previews.length }"
    :cancel-button-props="{ disabled: deleting }" ok-text="确认删除"
    :cancel-text="!loading && !error && !previews.length ? '关闭' : '取消'"
    @ok="confirmDelete" @cancel="emit('close')">
    <a-spin :spinning="loading">
      <p v-if="missingCount" role="status">{{ missingCount }} 个映射已不存在。</p>
      <p v-if="!error && previews.length">删除后将停止新接入并断开所选映射的现有连接。</p>
      <a-alert v-if="!loading && !error && previews.length" type="warning" show-icon>
        <template #message>确认删除 {{ previews.length }} 个映射？</template>
        <template #description>
          <div class="mapping-delete-list">
            <div v-for="preview in previews" :key="preview.path">
              <strong>{{ preview.label }}</strong>
              <span>{{ preview.active_sessions }} 个活动连接，{{ preview.visitor_entries }} 个访问入口</span>
            </div>
          </div>
        </template>
      </a-alert>
      <a-alert v-if="error" type="error" show-icon :message="error">
        <template #description>
          <a-button type="link" size="small" @click="load">重新读取删除影响</a-button>
        </template>
      </a-alert>
    </a-spin>
  </a-modal>
</template>

<style scoped>
.mapping-delete-list { display: grid; gap: 6px; max-block-size: 240px; overflow: auto; }
.mapping-delete-list div { display: flex; justify-content: space-between; gap: 12px; }
.mapping-delete-list span { color: var(--console-muted); }
@media (max-width: 600px) { .mapping-delete-list div { display: grid; gap: 2px; } }
</style>
