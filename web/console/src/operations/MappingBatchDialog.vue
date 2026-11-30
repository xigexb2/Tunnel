<script setup lang="ts">
import { computed, onBeforeUnmount, ref } from 'vue'
import { Radio } from 'ant-design-vue'
import type { Mapping } from '../api'
import { toggleMappingBatch, type MappingBatchResult, type MappingDisableMode } from './mapping-lifecycle-api'

const props = defineProps<{ rows: Mapping[]; enabled: boolean }>()
const emit = defineEmits<{ close: []; changed: [handledPaths: string[]] }>()
const scope = new AbortController()
const busy = ref(false)
const error = ref('')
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

onBeforeUnmount(() => scope.abort())

async function submit() {
  if (busy.value || results.value) return
  const disableMode = props.enabled ? undefined : canDrain.value ? mode.value : 'force'
  if (disableMode === 'drain' && (seconds.value === null || !Number.isInteger(seconds.value)
      || seconds.value < 1 || seconds.value > 300)) {
    error.value = '排空时间须为 1 至 300 秒的整数。'
    return
  }
  busy.value = true
  error.value = ''
  const entries = props.rows.map(row => ({ path: row.path, expected_revision: row.desired_revision ?? '0' }))
  try {
    const response = await toggleMappingBatch(props.enabled, entries, disableMode,
      disableMode === 'drain' ? seconds.value ?? undefined : undefined, scope.signal)
    results.value = response.items
    emit('changed', response.items.filter(item => item.status !== 'failed').map(item => item.path))
  } catch (reason) {
    if (scope.signal.aborted) return
    error.value = reason instanceof Error ? reason.message : '未收到批量操作结果。'
    emit('changed', [])
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <a-modal :open="true" :title="enabled ? '批量启用映射' : '批量停用映射'" :footer="null"
    :mask-closable="false" :closable="!busy" :keyboard="!busy" @cancel="emit('close')">
    <div v-if="results" aria-live="polite">
      <p>共 {{ results.length }} 项，{{ failures }} 项未完成。</p>
      <ul class="batch-items">
        <li v-for="item in results" :key="item.path">
          <a-tag :color="states[item.status].color">{{ states[item.status].label }}</a-tag>
          <span>{{ rowsByPath.get(item.path) }} <code>{{ item.path }}</code></span>
          <div v-if="item.error">{{ item.error }}</div>
          <div v-if="item.drain_until">排空至 {{ new Date(item.drain_until * 1000).toLocaleString('zh-CN') }}</div>
          <div v-if="item.operation_id">操作 ID <code>{{ item.operation_id }}</code></div>
        </li>
      </ul>
      <div class="batch-footer">
        <a-button type="primary" @click="emit('close')">关闭</a-button>
      </div>
    </div>
    <template v-else>
      <a-alert v-if="error" :message="error" description="列表正在刷新，请核对当前状态后再提交。" type="error" show-icon />
      <p v-if="enabled">启用 {{ rows.length }} 条映射。已提交的激活操作会等待设备确认。</p>
      <p v-else>停用 {{ rows.length }} 条映射并停止新接入。{{ canDrain ? '' : '存量连接将立即断开。' }}</p>
      <ul class="batch-items">
        <li v-for="row in rows" :key="row.path">{{ row.label }} <code>{{ row.path }}</code></li>
      </ul>
      <a-form v-if="canDrain" layout="vertical" @finish="submit">
        <a-form-item label="存量连接处理" html-for="batch-mapping-force">
          <Radio.Group v-model:value="mode" :disabled="busy">
            <Radio id="batch-mapping-force" value="force">立即断开</Radio>
            <Radio value="drain">等待连接排空</Radio>
          </Radio.Group>
        </a-form-item>
        <a-form-item v-if="mode === 'drain'" label="最长排空时间（秒）" html-for="batch-mapping-seconds">
          <a-input-number id="batch-mapping-seconds" v-model:value="seconds" :precision="0"
            :min="1" :max="300" :disabled="busy" />
        </a-form-item>
      </a-form>
      <div class="batch-footer">
        <a-button :disabled="busy" @click="emit('close')">取消</a-button>
        <a-button type="primary" :danger="!enabled && mode === 'force'" :loading="busy" :disabled="Boolean(error)"
          @click="submit">{{ enabled ? '启用映射' : '停用映射' }}</a-button>
      </div>
    </template>
  </a-modal>
</template>

<style scoped>
.batch-items { max-height: 245px; overflow: auto; padding-inline-start: 22px; overflow-wrap: anywhere; }
.batch-items li { padding-block: 4px; }
.batch-footer { display: flex; justify-content: end; gap: 8px; margin-top: 16px; }
</style>
