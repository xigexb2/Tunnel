<script setup lang="ts">
import { ref } from 'vue'
import { Checkbox } from 'ant-design-vue'
import { api, type Mapping, type MappingInput } from '../api'
import { formatCount } from '../display/quantities'
import BusinessDrawer from '../layout/BusinessDrawer.vue'
import ListPagination from '../lists/ListPagination.vue'
import { matchesKeyword, useListPage } from '../lists/useListPage'
import { mappingChanges, mappingInput } from './mapping-fields'

type PlanEntry = {
  desired: MappingInput
  previous: MappingInput | null
  action: 'create' | 'update' | 'unchanged'
  closes_sessions: boolean
  active_sessions: number
  access_may_expand: boolean
  protected: boolean
  capabilities: 'not_required' | 'unsupported' | 'offline' | 'compatible'
  errors: string[]
}
type Plan = { baseline: string; valid: boolean; entries: PlanEntry[]; capacity_error: string | null }
type Applied = {
  path: string
  status: 'applied' | 'already_current' | 'pending'
  effective?: 'disabled' | 'listening' | 'unavailable' | 'configured' | 'pending'
}
const resultLabel = { applied: '已应用', already_current: '当前配置已一致', pending: '已保存，等待生效' }

const props = defineProps<{ mappings: Mapping[] }>()
const emit = defineEmits<{ applied: [] }>()

const open = ref(false)
const text = ref('')
const initialText = ref('')
const busy = ref<'preview' | 'apply'>()
const confirmed = ref(false)
const plan = ref<Plan>()
const result = ref<Applied[]>()
const error = ref('')
const actions = { create: '新建', update: '更新', unchanged: '无变更' }
const capabilities = { not_required: '未启用', unsupported: '能力不足', offline: '离线待确认', compatible: '已确认' }
const effective = { disabled: '已停用', listening: '已监听', unavailable: '监听未就绪', configured: '映射配置已启用', pending: '等待设备确认' }
const keyword = ref('')
const previewPage = useListPage(() => (plan.value?.entries ?? [])
  .map((entry, index) => ({ ...entry, index }))
  .filter(row => matchesKeyword(keyword.value, row.desired.label, row.desired.path, row.desired.target,
    row.action, actions[row.action], capabilities[row.capabilities], fields(row), ...row.errors)), () => keyword.value)
const resultPage = useListPage(() => (result.value ?? []).filter(row =>
  matchesKeyword(keyword.value, row.path, resultLabel[row.status], row.effective ? effective[row.effective] : undefined)),
  () => keyword.value)

function resetPreview() {
  plan.value = undefined
  result.value = undefined
  error.value = ''
  confirmed.value = false
  keyword.value = ''
  previewPage.setPage(1)
  resultPage.setPage(1)
}

function seed() {
  const { length } = props.mappings
  if (length > 64) return
  const mappings = props.mappings.map(mappingInput)
  text.value = JSON.stringify({ mappings }, null, 2)
  resetPreview()
}

function launch() {
  open.value = true
  if (props.mappings.length && props.mappings.length <= 64) seed()
  else text.value = '{\n  "mappings": []\n}'
  initialText.value = text.value
}

function close() {
  open.value = false
  resetPreview()
  text.value = ''
}

async function preview() {
  if (busy.value) return
  resetPreview()
  busy.value = 'preview'
  try {
    if (!text.value.trim()) throw new Error('请填写映射清单或载入筛选结果')
    let input: unknown
    try { input = JSON.parse(text.value) } catch { throw new Error('请输入有效的 JSON 清单') }
    if (!input || typeof input !== 'object' || !('mappings' in input) || !Array.isArray(input.mappings)) {
      throw new Error('映射清单须包含 mappings 数组')
    }
    if (!input.mappings.length || input.mappings.length > 64) throw new Error('映射清单须包含 1 至 64 条映射')
    plan.value = await api<Plan>('/mapping-plan/preview', 'POST', input)
  } catch (reason) {
    error.value = reason instanceof Error ? reason.message : '预览失败'
  } finally {
    busy.value = undefined
  }
}

async function apply() {
  if (!plan.value?.valid || !confirmed.value || busy.value) return
  busy.value = 'apply'
  error.value = ''
  try {
    const { entries } = await api<{ entries: Applied[] }>('/mapping-plan/apply', 'POST', {
      baseline: plan.value.baseline,
      mappings: plan.value.entries.map(entry => entry.desired),
    })
    result.value = entries
    initialText.value = text.value
    plan.value = undefined
    keyword.value = ''
    emit('applied')
  } catch (reason) {
    error.value = reason instanceof Error ? reason.message : '应用失败'
  } finally {
    busy.value = undefined
    confirmed.value = false
  }
}

function fields(entry: PlanEntry) {
  return entry.previous ? mappingChanges(entry.previous, entry.desired).join('、') : '应用清单中的配置'
}
</script>

<template>
  <a-button @click="launch">清单预览与应用</a-button>
  <BusinessDrawer :open="open" title="清单预览与应用" :width="820" :busy="Boolean(busy)" :dirty="text !== initialText" @close="close">
    <a-alert v-if="error" :message="error" type="error" show-icon />
    <template v-if="!result">
      <div class="plan-summary">
        <label for="mapping-plan-json">映射清单（JSON）</label>
        <a-button v-if="mappings.length && mappings.length <= 64" size="small" :disabled="!!busy" @click="seed">载入筛选结果</a-button>
      </div>
      <a-textarea id="mapping-plan-json" v-model:value="text" :rows="7" :disabled="!!busy" aria-required="true" spellcheck="false" @change="resetPreview" />
      <p class="plan-hint">每次可应用 1–64 条映射。预览后提交。</p>
      <a-alert v-if="plan?.capacity_error" :message="plan.capacity_error" type="error" show-icon />
      <template v-if="plan">
        <div class="tools"><a-input-search v-model:value="keyword" placeholder="搜索映射、变更或错误" aria-label="搜索清单预览" allow-clear /></div>
        <business-table :data="previewPage.visibleRows.value" :row-config="{ keyField: 'index' }" stripe empty-text="暂无匹配的清单项目" :first-row="((previewPage.page.value) - 1) * (previewPage.pageSize.value)">
          <vxe-column title="映射" min-width="185" class-name="wrap-table-cell">
            <template #default="{ row }">{{ row.desired.label }} · <code>{{ row.desired.path }}</code></template>
          </vxe-column>
          <vxe-column title="变更" min-width="150">
            <template #default="{ row }">
              {{ actions[row.action as PlanEntry['action']] }}<template v-if="row.action !== 'unchanged'"> · {{ fields(row) }}</template>
            </template>
          </vxe-column>
          <vxe-column title="影响" min-width="300">
            <template #default="{ row }">
              <div>客户端能力 {{ capabilities[row.capabilities as PlanEntry['capabilities']] }} · 当前会话 {{ formatCount(row.active_sessions) }}<span v-if="row.closes_sessions"> · 应用后结束当前会话</span></div>
              <div v-if="row.access_may_expand">访问范围可能改变<span v-if="row.protected"> · 已有安全组继续生效</span></div>
              <div v-for="detail in row.errors" :key="detail" class="plan-error">{{ detail }}</div>
            </template>
          </vxe-column>
        </business-table>
        <ListPagination :page="previewPage.page.value" :page-size="previewPage.pageSize.value"
          :total="previewPage.total.value" @change="previewPage.setPage" />
      </template>
      <Checkbox v-if="plan?.valid && plan.entries.some(entry => entry.action !== 'unchanged')" v-model:checked="confirmed" :disabled="!!busy">
        已核对差异、访问范围和现有会话影响
      </Checkbox>
    </template>
    <template v-else>
      <div class="tools"><a-input-search v-model:value="keyword" placeholder="搜索路径或状态" aria-label="搜索应用结果" allow-clear /></div>
      <business-table :data="resultPage.visibleRows.value" :row-config="{ keyField: 'path' }" stripe empty-text="暂无匹配的应用结果" :first-row="((resultPage.page.value) - 1) * (resultPage.pageSize.value)">
        <vxe-column field="path" title="路径" min-width="160" class-name="wrap-table-cell" />
        <vxe-column title="提交结果" min-width="160">
          <template #default="{ row }">{{ resultLabel[row.status as Applied['status']] }}</template>
        </vxe-column>
        <vxe-column title="生效状态" min-width="165">
          <template #default="{ row }">{{ row.effective ? effective[row.effective as NonNullable<Applied['effective']>] : '—' }}</template>
        </vxe-column>
      </business-table>
      <ListPagination :page="resultPage.page.value" :page-size="resultPage.pageSize.value"
        :total="resultPage.total.value" @change="resultPage.setPage" />
    </template>
    <template #footer="{ requestClose }">
      <a-button :disabled="!!busy" @click="requestClose">{{ result ? '关闭' : '取消' }}</a-button>
      <a-button v-if="!result" :loading="busy === 'preview'" :disabled="busy === 'apply' || !text.trim()" @click="preview">预览差异</a-button>
      <a-button v-if="!result" type="primary" :loading="busy === 'apply'" :disabled="!confirmed || !plan?.valid || busy === 'preview'" @click="apply">应用清单</a-button>
    </template>
  </BusinessDrawer>
</template>

<style scoped>
.plan-summary { display: flex; align-items: center; justify-content: space-between; gap: 8px; margin: 10px 0 6px; }
.plan-hint { margin: 4px 0; color: var(--console-muted); }
.plan-error { color: var(--console-danger, #c62828); }
</style>
