<script setup lang="ts">
import { ref } from 'vue'
import { Checkbox } from 'ant-design-vue'
import { api, type Mapping } from '../api'

type PlanEntry = {
  desired: Mapping
  previous: Mapping | null
  action: 'create' | 'update' | 'unchanged'
  closes_sessions: boolean
  active_sessions: number
  access_may_expand: boolean
  protected: boolean
  capabilities: 'not_required' | 'unsupported' | 'offline' | 'compatible'
  errors: string[]
}
type Plan = { baseline: string; valid: boolean; entries: PlanEntry[]; capacity_error: string | null }
type Applied = { path: string; status: 'applied' | 'already_current'; effective?: 'disabled' | 'listening' | 'unavailable' | 'configured'; access_key?: string | null }

const props = defineProps<{ mappings: Mapping[] }>()
const emit = defineEmits<{ applied: [] }>()

const open = ref(false)
const text = ref('')
const busy = ref<'preview' | 'apply'>()
const confirmed = ref(false)
const plan = ref<Plan>()
const result = ref<Applied[]>()
const error = ref('')
const actions = { create: '新建', update: '更新', unchanged: '无变更' }
const capabilities = { not_required: '未启用', unsupported: '能力不足', offline: '离线待确认', compatible: '已确认' }
const effective = { disabled: '已停用', listening: '已监听', unavailable: '监听未就绪', configured: '映射配置已启用' }

function resetPreview() {
  plan.value = undefined
  result.value = undefined
  error.value = ''
  confirmed.value = false
}

function seed() {
  const { length } = props.mappings
  if (length > 64) return
  const mappings = props.mappings.map(({ listening: _listening, ...row }) => row)
  text.value = JSON.stringify({ mappings }, null, 2)
  resetPreview()
}

function launch() {
  open.value = true
  if (props.mappings.length && props.mappings.length <= 64) seed()
  else text.value = '{\n  "mappings": []\n}'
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
    let input: unknown
    try { input = JSON.parse(text.value) } catch { throw new Error('请输入有效的 JSON 清单') }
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
    plan.value = undefined
    emit('applied')
  } catch (reason) {
    error.value = reason instanceof Error ? reason.message : '应用失败'
  } finally {
    busy.value = undefined
    confirmed.value = false
  }
}

function fields(entry: PlanEntry) {
  if (!entry.previous) return '应用清单中的配置'
  const keys: Array<[keyof Mapping, string]> = [
    ['label', '名称'], ['kind', '协议'], ['provider', '提供端'], ['visitor', '访问设备'],
    ['port', '端口'], ['target', '目标'], ['enabled', '启用状态'],
    ['udp_policy', 'UDP 策略'], ['proxy_protocol', 'PROXY 协议'],
  ]
  const previous = entry.previous
  return keys.filter(([key]) => JSON.stringify(previous[key]) !== JSON.stringify(entry.desired[key]))
    .map(([, label]) => label).join('、')
}
</script>

<template>
  <a-button @click="launch">清单预览与应用</a-button>
  <a-modal :open="open" title="清单预览与应用" :width="820" :closable="!busy" :mask-closable="false" :keyboard="!busy" @cancel="close">
    <a-alert v-if="error" :message="error" type="error" show-icon />
    <template v-if="!result">
      <div class="plan-summary">
        <label for="mapping-plan-json">映射清单（JSON）</label>
        <a-button v-if="mappings.length && mappings.length <= 64" size="small" :disabled="!!busy" @click="seed">载入筛选结果</a-button>
      </div>
      <a-textarea id="mapping-plan-json" v-model:value="text" :rows="7" :disabled="!!busy" spellcheck="false" @change="resetPreview" />
      <p class="plan-hint">每次应用 1–64 条映射，清单之外的映射保留。预览通过后可一次提交整批变更。</p>
      <a-alert v-if="plan?.capacity_error" :message="plan.capacity_error" type="error" show-icon />
      <ul v-if="plan" class="plan-entries" aria-label="清单预览">
        <li v-for="entry in plan.entries" :key="entry.desired.path">
          <div><strong>{{ entry.desired.label }}</strong> <code>{{ entry.desired.path }}</code> · {{ actions[entry.action] }} <span v-if="entry.action !== 'unchanged'">· {{ fields(entry) }}</span></div>
          <div class="plan-hint">设备能力 {{ capabilities[entry.capabilities] }} · 当前会话 {{ entry.active_sessions }}<span v-if="entry.closes_sessions"> · 应用后结束当前会话</span></div>
          <div v-if="entry.access_may_expand" class="plan-hint">访问范围可能改变<span v-if="entry.protected"> · 已有安全组继续生效</span></div>
          <div v-for="detail in entry.errors" :key="detail" class="plan-error">{{ detail }}</div>
        </li>
      </ul>
      <Checkbox v-if="plan?.valid && plan.entries.some(entry => entry.action !== 'unchanged')" v-model:checked="confirmed" :disabled="!!busy">
        已核对差异、访问范围和现有会话影响
      </Checkbox>
    </template>
    <ul v-else class="plan-entries" aria-label="应用结果">
      <li v-for="entry in result" :key="entry.path">
        <code>{{ entry.path }}</code> · {{ entry.status === 'applied' ? '已应用' : '当前配置已一致' }}
        <span v-if="entry.effective"> · {{ effective[entry.effective] }}</span>
        <template v-if="entry.access_key">
          <label :for="`plan-key-${entry.path}`">新建私有映射的访问密钥</label>
          <a-input :id="`plan-key-${entry.path}`" :value="entry.access_key" readonly />
        </template>
      </li>
    </ul>
    <template #footer>
      <a-button :disabled="!!busy" @click="close">{{ result ? '关闭' : '取消' }}</a-button>
      <a-button v-if="!result" :loading="busy === 'preview'" :disabled="busy === 'apply' || !text.trim()" @click="preview">预览差异</a-button>
      <a-button v-if="!result" type="primary" :loading="busy === 'apply'" :disabled="!confirmed || !plan?.valid || busy === 'preview'" @click="apply">应用清单</a-button>
    </template>
  </a-modal>
</template>

<style scoped>
.plan-summary { display: flex; align-items: center; justify-content: space-between; gap: 8px; margin: 10px 0 6px; }
.plan-entries { list-style: none; max-height: 260px; overflow: auto; padding: 0; }
.plan-entries li { padding: 8px 0; border-bottom: 1px solid var(--console-border); }
.plan-entries label { display: block; margin: 4px 0; }
.plan-hint { margin: 4px 0; color: var(--console-muted); }
.plan-error { color: var(--console-danger, #c62828); }
</style>
