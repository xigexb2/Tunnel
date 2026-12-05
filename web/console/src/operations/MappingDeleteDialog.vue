<script setup lang="ts">
import { onBeforeUnmount, onMounted, ref } from 'vue'
import { message } from 'ant-design-vue'
import { ApiError } from '../api'
import { formatCount } from '../display/quantities'
import { deleteMapping, previewMappingDelete, type MappingDeletePreview } from './mapping-lifecycle-api'

const props = defineProps<{ path: string }>()
const emit = defineEmits<{ close: []; changed: [] }>()
const scope = new AbortController()
const preview = ref<MappingDeletePreview>()
const loading = ref(true)
const deleting = ref(false)
const error = ref('')

onMounted(load)
onBeforeUnmount(() => scope.abort())

async function load() {
  loading.value = true
  preview.value = undefined
  error.value = ''
  try {
    preview.value = await previewMappingDelete(props.path, scope.signal)
  } catch (reason) {
    if (!scope.signal.aborted) error.value = reason instanceof Error ? reason.message : '删除影响读取失败。'
  } finally {
    loading.value = false
  }
}

async function submit() {
  if (!preview.value || deleting.value) return
  deleting.value = true
  error.value = ''
  try {
    await deleteMapping(preview.value, scope.signal)
    message.success('映射已删除')
    emit('changed')
    emit('close')
  } catch (reason) {
    if (scope.signal.aborted) return
    preview.value = undefined
    error.value = reason instanceof ApiError && reason.status === 409
      ? '映射版本已变化，请重新读取删除影响。'
      : reason instanceof Error ? reason.message : '未收到删除结果，请刷新后核对。'
    emit('changed')
  } finally {
    deleting.value = false
  }
}
</script>

<template>
  <a-modal :open="true" centered :title="preview ? `删除映射 · ${preview.label}` : '删除映射'"
    :mask-closable="false" :closable="!deleting" :keyboard="!deleting"
    :confirm-loading="deleting" :ok-button-props="{ danger: true, disabled: !preview }"
    :cancel-button-props="{ disabled: deleting }" ok-text="删除映射" cancel-text="取消"
    @cancel="emit('close')" @ok="submit">
    <a-spin :spinning="loading">
      <a-alert v-if="error" :message="error" type="error" show-icon />
      <a-button v-if="error && !preview && !loading" type="link" @click="load">重新读取删除影响</a-button>
      <template v-if="preview">
        <p>删除后停止新接入并断开现有连接。</p>
        <a-descriptions bordered size="small" :column="1">
          <a-descriptions-item label="入口">
            <code>{{ preview.port == null ? preview.path : `${preview.kind.toUpperCase()} / ${preview.port}` }}</code>
            <span v-if="preview.port != null"> · {{ preview.listening ? '监听中' : '未监听' }}</span>
          </a-descriptions-item>
          <a-descriptions-item label="当前连接与会话">{{ formatCount(preview.active_sessions) }}</a-descriptions-item>
          <a-descriptions-item v-if="preview.visitor_entries" label="关联访问端配置">
            {{ preview.visitor_entries }}
          </a-descriptions-item>
          <a-descriptions-item label="期望 / 生效版本">
            {{ preview.expected_revision }} / {{ preview.expected_applied_revision }}
          </a-descriptions-item>
        </a-descriptions>
      </template>
    </a-spin>
  </a-modal>
</template>
