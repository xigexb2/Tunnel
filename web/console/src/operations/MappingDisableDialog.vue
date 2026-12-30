<script setup lang="ts">
import { computed, onBeforeUnmount, ref } from 'vue'
import { message, Radio } from 'ant-design-vue'
import type { Mapping } from '../api'
import { disableMapping, type MappingDisableMode } from './mapping-lifecycle-api'

const props = defineProps<{ mapping: Mapping }>()
const emit = defineEmits<{ close: []; changed: [] }>()
const scope = new AbortController()
const busy = ref(false)
const error = ref('')
const mode = ref<MappingDisableMode>('force')
const seconds = ref<number | null>(30)
const canDrain = computed(() => props.mapping.enabled && (props.mapping.kind === 'tcp' || props.mapping.kind === 'stcp'))

onBeforeUnmount(() => scope.abort())

async function submit() {
  if (busy.value) return
  const selected = canDrain.value ? mode.value : 'force'
  const limit = selected === 'drain' ? seconds.value ?? undefined : undefined
  if (selected === 'drain' && (limit === undefined || !Number.isInteger(limit) || limit < 1 || limit > 300)) {
    error.value = limit === undefined ? '请填写最长排空时间。' : '排空时间须为 1 至 300 秒的整数。'
    return
  }
  busy.value = true
  error.value = ''
  try {
    const result = await disableMapping(props.mapping.path, props.mapping.desired_revision ?? '0',
      selected, limit, scope.signal)
    if (result.drain_until) message.info('入口已停用，正在排空存量连接。')
    else message.success('映射已停用')
    emit('changed')
    emit('close')
  } catch (reason) {
    if (!scope.signal.aborted) error.value = reason instanceof Error ? reason.message : '停用映射失败'
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <a-modal :open="true" centered :title="`停用映射 · ${mapping.label}`" :mask-closable="false" :closable="!busy"
    :keyboard="!busy" :confirm-loading="busy" :cancel-button-props="{ disabled: busy }"
    ok-text="停用映射" cancel-text="取消" :ok-button-props="{ danger: mode === 'force' }"
    @cancel="emit('close')" @ok="submit">
    <a-alert v-if="error" :message="error" type="error" show-icon />
    <p>停用后立即停止新接入。</p>
    <a-form v-if="canDrain" layout="vertical" :model="{ mode, seconds }" @finish="submit">
      <a-form-item label="存量连接处理" html-for="mapping-disable-force">
        <Radio.Group v-model:value="mode" :disabled="busy">
          <Radio id="mapping-disable-force" value="force">立即断开</Radio>
          <Radio value="drain">等待连接排空</Radio>
        </Radio.Group>
      </a-form-item>
      <a-form-item v-if="mode === 'drain'" label="最长排空时间（秒）" html-for="mapping-drain-seconds" required
        extra="存量连接可先自行关闭，达到截止时间后系统断开剩余连接。">
        <a-input-number id="mapping-drain-seconds" v-model:value="seconds" :precision="0" :min="1" :max="300" :disabled="busy" />
      </a-form-item>
    </a-form>
    <p v-else>此协议的存量会话将立即结束。</p>
  </a-modal>
</template>
