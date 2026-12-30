<script setup lang="ts">
import { computed, onBeforeUnmount, ref } from 'vue'
import { Radio } from 'ant-design-vue'
import type { Mapping } from '../api'
import BusinessDrawer from '../layout/BusinessDrawer.vue'
import ListPagination from '../lists/ListPagination.vue'
import { matchesKeyword, useListPage } from '../lists/useListPage'
import { toggleMappingBatch, type MappingBatchResult, type MappingDisableMode } from './mapping-lifecycle-api'

const props = defineProps<{ rows: Mapping[]; enabled: boolean }>()
const emit = defineEmits<{ close: []; changed: [handledPaths: string[]] }>()
const scope = new AbortController()
const busy = ref(false)
const error = ref('')
const requestFailed = ref(false)
const mode = ref<MappingDisableMode>('force')
const seconds = ref<number | null>(30)
const results = ref<MappingBatchResult[]>()
const rowsByPath = computed(() => new Map(props.rows.map(row => [row.path, row.label])))
const canDrain = computed(() => !props.enabled && props.rows.every(row => row.kind === 'tcp' || row.kind === 'stcp'))
const failures = computed(() => results.value?.filter(item => item.status === 'failed').length ?? 0)
const states = {
  applied: { label: '已生效', color: 'green' },
  pending: { label: '等待设备确认', color: 'orange' },
  failed: { label: '未完成', color: 'red' },
}
const keyword = ref('')
const review = useListPage(() => props.rows.filter(row => matchesKeyword(keyword.value, row.path, row.label, row.target)),
  () => keyword.value)
const outcome = useListPage(() => (results.value ?? []).filter(row => matchesKeyword(keyword.value, row.path,
  rowsByPath.value.get(row.path), states[row.status].label, row.error, row.operation_id)), () => keyword.value)

onBeforeUnmount(() => scope.abort())

async function submit() {
  if (busy.value || results.value || requestFailed.value) return
  const disableMode = props.enabled ? undefined : canDrain.value ? mode.value : 'force'
  if (disableMode === 'drain' && (seconds.value === null || !Number.isInteger(seconds.value)
      || seconds.value < 1 || seconds.value > 300)) {
    error.value = seconds.value === null ? '请填写最长排空时间。' : '排空时间须为 1 至 300 秒的整数。'
    return
  }
  busy.value = true
  error.value = ''
  const entries = props.rows.map(row => ({ path: row.path, expected_revision: row.desired_revision ?? '0' }))
  try {
    const response = await toggleMappingBatch(props.enabled, entries, disableMode,
      disableMode === 'drain' ? seconds.value ?? undefined : undefined, scope.signal)
    results.value = response.items
    keyword.value = ''
    emit('changed', response.items.filter(item => item.status !== 'failed').map(item => item.path))
  } catch (reason) {
    if (scope.signal.aborted) return
    requestFailed.value = true
    error.value = reason instanceof Error ? reason.message : '未收到批量操作结果。'
    emit('changed', [])
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <BusinessDrawer :title="enabled ? '批量启用映射' : '批量停用映射'" :busy="busy" :dirty="false" @close="emit('close')">
    <template #summary>
      <p v-if="results" role="status">共 {{ results.length }} 项，{{ failures }} 项未完成。</p>
      <p v-else-if="enabled">启用 {{ rows.length }} 条映射。已提交的激活操作会等待客户端确认。</p>
      <p v-else>停用 {{ rows.length }} 条映射并停止新接入。{{ canDrain ? '' : '存量连接将立即断开。' }}</p>
    </template>
    <div class="tools"><a-input-search v-model:value="keyword" placeholder="搜索映射或路径" aria-label="搜索批量映射" allow-clear /></div>
    <template v-if="results">
      <business-table :data="outcome.visibleRows.value" :row-config="{ keyField: 'path' }" stripe empty-text="暂无匹配的结果" :first-row="((outcome.page.value) - 1) * (outcome.pageSize.value)">
        <vxe-column title="映射" min-width="150" class-name="wrap-table-cell">
          <template #default="{ row }">{{ rowsByPath.get(row.path) }}</template>
        </vxe-column>
        <vxe-column field="path" title="路径" min-width="160" class-name="wrap-table-cell" />
        <vxe-column title="状态" min-width="150">
          <template #default="{ row }">
            <a-tag :color="states[row.status as MappingBatchResult['status']].color">{{ states[row.status as MappingBatchResult['status']].label }}</a-tag>
          </template>
        </vxe-column>
        <vxe-column title="详情" min-width="220">
          <template #default="{ row }">
            <div v-if="row.error">{{ row.error }}</div>
            <div v-if="row.drain_until">排空至 {{ new Date(row.drain_until * 1000).toLocaleString('zh-CN') }}</div>
            <div v-if="row.operation_id">操作 ID <code>{{ row.operation_id }}</code></div>
          </template>
        </vxe-column>
      </business-table>
      <ListPagination :page="outcome.page.value" :page-size="outcome.pageSize.value"
        :total="outcome.total.value" @change="outcome.setPage" />
    </template>
    <template v-else>
      <a-alert v-if="error" :message="error" :description="requestFailed ? '请关闭窗口，核对列表状态后再提交。' : undefined" type="error" show-icon />
      <business-table :data="review.visibleRows.value" :row-config="{ keyField: 'path' }" stripe empty-text="暂无匹配的映射" :first-row="((review.page.value) - 1) * (review.pageSize.value)">
        <vxe-column field="label" title="映射" min-width="150" class-name="wrap-table-cell" />
        <vxe-column field="path" title="路径" min-width="160" class-name="wrap-table-cell" />
        <vxe-column field="target" title="目标" min-width="160" class-name="wrap-table-cell" />
      </business-table>
      <ListPagination :page="review.page.value" :page-size="review.pageSize.value"
        :total="review.total.value" @change="review.setPage" />
      <a-form v-if="canDrain" layout="vertical" :model="{ mode, seconds }" @finish="submit">
        <a-form-item label="存量连接处理" html-for="batch-mapping-force">
          <Radio.Group v-model:value="mode" :disabled="busy">
            <Radio id="batch-mapping-force" value="force">立即断开</Radio>
            <Radio value="drain">等待连接排空</Radio>
          </Radio.Group>
        </a-form-item>
        <a-form-item v-if="mode === 'drain'" label="最长排空时间（秒）" html-for="batch-mapping-seconds" required>
          <a-input-number id="batch-mapping-seconds" v-model:value="seconds" :precision="0"
            :min="1" :max="300" :disabled="busy" />
        </a-form-item>
      </a-form>
    </template>
    <template #footer>
      <a-button :disabled="busy" @click="emit('close')">{{ results ? '关闭' : '取消' }}</a-button>
      <a-button v-if="!results" type="primary" :danger="!enabled && mode === 'force'" :loading="busy" :disabled="requestFailed"
        @click="submit">{{ enabled ? '启用映射' : '停用映射' }}</a-button>
    </template>
  </BusinessDrawer>
</template>
