<!--
  在客户端详情按实例编辑端口映射并管理升级前的凭据绑定。
  author: xigexb
  data: 2026-12-12T13:45:30+08:00
  since: 0.0.2
-->
<script setup lang="ts">
import { computed, onScopeDispose, ref, watch } from 'vue'
import { Popconfirm as APopconfirm } from 'ant-design-vue'
import { ApiError, api } from '../../api'
import { useConsole } from '../../store'
import type { NeutrinoMapping } from '../../compat-clients/api'
import NeutrinoMappings from '../../compat-clients/NeutrinoMappings.vue'

const props = defineProps<{ clientId: string; legacy: boolean }>()
const state = useConsole()
// 编辑入口权限变化后重建表单，撤销仍打开的新增、编辑或删除确认框。
const mappingAccess = computed(() => ({
  canCreate: state.can('mappings.create'),
  canEdit: state.can('mappings.edit'),
  canDelete: state.can('mappings.delete'),
}))
const editorKey = computed(() => Object.values(mappingAccess.value).join(':'))
const error = ref('')
const busy = ref(false)
const data = ref<Snapshot>()
let current: AbortController | undefined

interface Snapshot {
  revision: number
  mappings: NeutrinoMapping[]
  legacy_count: number
}

/** 旧响应不得覆盖切换客户端后的新数据。 */
async function request(suffix = 'neutrino-mappings', method = 'GET', payload?: unknown) {
  current?.abort()
  const controller = new AbortController()
  current = controller
  const path = '/clients/' + encodeURIComponent(props.clientId) + '/' + suffix
  busy.value = true
  error.value = ''
  try {
    const next = await api<Snapshot>(path, method, payload, controller.signal)
    if (controller.signal.aborted) return false
    data.value = next
    return true
  } catch (reason) {
    if (controller.signal.aborted) return false
    error.value = reason instanceof Error ? reason.message : '操作失败，请刷新后重试'
    if (method !== 'GET' && reason instanceof ApiError && reason.status === 409) {
      try {
        const latest = await api<Snapshot>('/clients/' + encodeURIComponent(props.clientId) + '/neutrino-mappings', 'GET', undefined, controller.signal)
        if (!controller.signal.aborted) data.value = latest
      } catch (refreshError) {
        if (!controller.signal.aborted && refreshError instanceof Error) error.value = refreshError.message
      }
    }
    return false
  } finally {
    if (!controller.signal.aborted) busy.value = false
  }
}

async function save(mappings: NeutrinoMapping[]) {
  if (!data.value || busy.value) return false
  return request('neutrino-mappings', 'PUT', { revision: data.value.revision, mappings })
}

function removeLegacy() {
  if (!data.value || busy.value) return
  void request('neutrino-legacy/remove', 'PUT', { revision: data.value.revision })
}

watch(() => props.clientId, () => {
  data.value = undefined
  void request()
}, { immediate: true })
onScopeDispose(() => current?.abort())
</script>

<template>
  <a-space direction="vertical" style="width: 100%">
    <a-alert v-if="error" type="error" show-icon :message="error" role="alert">
      <template #action><a-button size="small" :disabled="busy" @click="request()">刷新</a-button></template>
    </a-alert>
    <a-spin :spinning="busy">
      <NeutrinoMappings v-if="data" :key="editorKey" v-bind="mappingAccess" :provider-id="clientId"
        :mappings="data.mappings" :disabled="busy" :save="save" :save-error="error"
      />
    </a-spin>
    <a-alert v-if="legacy && data?.legacy_count" type="info" show-icon :message="`已关联 ${data.legacy_count} 条旧版中微子凭据`">
      <template v-if="state.can('clients.key')" #action>
        <a-popconfirm title="解除该实例的全部旧凭据并断开关联的中微子会话？" ok-text="解除" cancel-text="取消" @confirm="removeLegacy">
          <a-button size="small" danger :disabled="busy">解除旧凭据</a-button>
        </a-popconfirm>
      </template>
    </a-alert>
  </a-space>
</template>
