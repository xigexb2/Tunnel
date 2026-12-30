<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { message } from 'ant-design-vue'
import { ApiError, type Mapping } from '../api'
import BusinessDrawer from '../layout/BusinessDrawer.vue'
import ListPagination from '../lists/ListPagination.vue'
import { matchesKeyword, useListPage } from '../lists/useListPage'
import { mappingChanges } from './mapping-fields'
import { businessProtocolSearch, businessProtocolText, firstDataText } from './mapping-editor/native-admission'
import { mappingVersions, rollbackMapping, type MappingRevision, type MappingVersions } from './mapping-lifecycle-api'

const props = defineProps<{ mapping: Mapping; canConfigure: boolean }>()
const emit = defineEmits<{ close: []; changed: [] }>()
const scope = new AbortController()
const versions = ref<MappingVersions>()
const selected = ref<MappingRevision>()
const loading = ref(false)
const submitting = ref(false)
const error = ref('')
const labels: Record<string, string> = {
  create: '创建', update: '编辑', rollback: '回滚', enable: '启用', disable: '停用', delete: '删除',
  batch_create: '清单批量创建', batch_update: '清单批量更新',
}
const versionAction = (action: string) => Object.hasOwn(labels, action) ? labels[action] : '未知来源'
const keyword = ref('')
const action = ref<string>()
const actions = Object.entries(labels).map(([value, label]) => ({ value, label }))
const { page, pageSize, total, visibleRows, setPage } = useListPage(() => (versions.value?.items ?? []).filter(row =>
  (!action.value || row.action === action.value) && matchesKeyword(keyword.value, String(row.revision),
    versionAction(row.action), row.operation_id, row.mapping.label, row.mapping.path, row.mapping.target, row.mapping.kind,
    keyword.value && businessProtocolSearch(row.mapping))),
  () => [keyword.value, action.value])
const canRollback = computed(() => props.canConfigure && props.mapping.enabled && !loading.value && !submitting.value
  && props.mapping.config_state !== 'pending' && props.mapping.config_state !== 'committed')
const changes = computed(() => selected.value ? mappingChanges(props.mapping, selected.value.mapping) : [])

onMounted(() => void load())
onBeforeUnmount(() => scope.abort())

async function load() {
  if (loading.value) return
  loading.value = true
  error.value = ''
  try {
    versions.value = await mappingVersions(props.mapping.path, scope.signal)
    if (selected.value) selected.value = versions.value.items.find(row => row.revision === selected.value?.revision)
  } catch (reason) {
    if (!scope.signal.aborted) error.value = reason instanceof Error ? reason.message : '无法读取历史版本'
  } finally {
    loading.value = false
  }
}

async function rollback() {
  if (!selected.value || !versions.value || !canRollback.value) return
  const target = selected.value.revision
  if (target === versions.value.applied_revision) return
  submitting.value = true
  error.value = ''
  try {
    const saved = await rollbackMapping(props.mapping.path, versions.value.desired_revision, target, scope.signal)
    if (saved.config_state === 'applied') message.success('映射回滚已生效')
    else if (saved.config_state === 'failed') message.error(saved.config_error || '映射回滚生效失败')
    else message.info('已提交回滚，等待设备确认。')
    emit('changed')
    emit('close')
  } catch (reason) {
    if (scope.signal.aborted) return
    if (reason instanceof ApiError && reason.status === 409) {
      await load()
      error.value ||= `${reason.message}。请核对刷新后的版本再提交。`
    } else error.value = reason instanceof Error ? reason.message : '回滚映射失败'
  } finally {
    submitting.value = false
  }
}

function dateLabel(seconds: number) {
  return seconds > 0 ? new Date(seconds * 1000).toLocaleString('zh-CN') : '—'
}
</script>

<template>
  <BusinessDrawer modal :dirty="false" :title="`历史版本 · ${mapping.label}`" :width="720" :busy="submitting" @close="emit('close')">
    <template #summary>
      <span v-if="versions">期望版本 {{ versions.desired_revision }} · 生效版本 {{ versions.applied_revision }}</span>
    </template>
    <a-alert v-if="error" :message="error" type="error" show-icon />
    <div class="tools">
      <a-input-search v-model:value="keyword" aria-label="搜索历史版本" placeholder="搜索版本、映射、协议或目标" allow-clear />
      <a-select v-model:value="action" aria-label="筛选版本来源" placeholder="全部来源" :options="actions" allow-clear />
      <a-button :loading="loading" :disabled="submitting" @click="load">刷新</a-button>
    </div>
    <business-table :data="visibleRows" :loading="loading" :row-config="{ keyField: 'revision' }"
      max-height="320" empty-text="暂无历史版本" :first-row="((page) - 1) * (pageSize)">
      <vxe-column title="版本" width="120"><template #default="{ row }">
        {{ row.revision }} <a-tag v-if="row.revision === versions?.applied_revision" color="green">生效中</a-tag>
      </template></vxe-column>
      <vxe-column title="来源" width="120"><template #default="{ row }">{{ versionAction(row.action) }}</template></vxe-column>
      <vxe-column title="内网目标" min-width="155" class-name="wrap-table-cell"><template #default="{ row }">{{ row.mapping.target }}</template></vxe-column>
      <vxe-column title="保存时间" min-width="155"><template #default="{ row }">{{ dateLabel(row.saved_at) }}</template></vxe-column>
      <vxe-column title="操作" width="96"><template #default="{ row }">
        <a-button type="link" :disabled="submitting" @click="selected = row">查看</a-button>
      </template></vxe-column>
    </business-table>
    <ListPagination :page="page" :page-size="pageSize" :total="total" @change="setPage" />
    <a-descriptions v-if="selected" :title="`版本 ${selected.revision}`" :column="1" size="small" bordered class="version-details">
      <a-descriptions-item label="名称 / 协议">{{ selected.mapping.label }} · {{ selected.mapping.kind.toUpperCase() }}</a-descriptions-item>
      <a-descriptions-item label="外部入口">{{ selected.mapping.port ?? selected.mapping.path }}</a-descriptions-item>
      <a-descriptions-item label="内网目标">{{ selected.mapping.target }}</a-descriptions-item>
      <a-descriptions-item v-if="selected.mapping.port != null" label="业务协议">{{ businessProtocolText(selected.mapping) }}</a-descriptions-item>
      <a-descriptions-item v-if="selected.mapping.port != null && selected.mapping.kind === 'tcp'" label="首包超时">{{ firstDataText(selected.mapping) }}</a-descriptions-item>
      <a-descriptions-item label="变更项目">{{ changes.join('、') || '与当前映射相同' }}</a-descriptions-item>
      <a-descriptions-item v-if="selected.operation_id" label="操作 ID"><code>{{ selected.operation_id }}</code></a-descriptions-item>
    </a-descriptions>
    <template #footer>
      <a-button :disabled="submitting" @click="emit('close')">关闭</a-button>
      <a-button v-if="canConfigure && mapping.enabled && selected && selected.revision !== versions?.applied_revision" type="primary"
        :loading="submitting" :disabled="!canRollback" @click="rollback">回滚到版本 {{ selected.revision }}</a-button>
    </template>
  </BusinessDrawer>
</template>

<style scoped>
.version-details { margin-block-start: 12px; overflow-wrap: anywhere; }
</style>
