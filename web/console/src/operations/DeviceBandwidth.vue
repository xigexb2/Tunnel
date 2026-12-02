<script setup lang="ts">
import { onMounted, onUnmounted, reactive, ref } from 'vue'
import { message } from 'ant-design-vue'
import { api, type Client } from '../api'
import BandwidthRateField from './BandwidthRateField.vue'
import { bandwidthFields, describeRate, rateDraft, readRate, type DirectionRates } from './bandwidth-fields'

const props = defineProps<{ device: Client; canConfigure: boolean }>()
const emit = defineEmits<{ saving: [value: boolean] }>()
const endpoint = `/clients/${encodeURIComponent(props.device.id)}/bandwidth`
const draft = reactive({ ingress: rateDraft(), egress: rateDraft() })
const rates = ref<DirectionRates>()
const loading = ref(false)
const saving = ref(false)
const error = ref('')
const lifetime = new AbortController()
const { signal } = lifetime

async function load() {
  if (loading.value) return
  loading.value = true
  error.value = ''
  try {
    const result = await api<DirectionRates>(endpoint, 'GET', undefined, signal)
    signal.throwIfAborted()
    rates.value = result
    draft.ingress = rateDraft(result.ingress)
    draft.egress = rateDraft(result.egress)
  } catch (reason) {
    if (!signal.aborted) error.value = reason instanceof Error ? reason.message : '读取客户端限速失败。'
  } finally {
    loading.value = false
  }
}

async function save() {
  if (!props.canConfigure || !rates.value || saving.value) return
  saving.value = true
  emit('saving', true)
  error.value = ''
  try {
    const update = { ingress: readRate(draft.ingress, '入向'), egress: readRate(draft.egress, '出向') }
    const result = await api<DirectionRates>(endpoint, 'PUT', update, signal)
    signal.throwIfAborted()
    rates.value = result
    draft.ingress = rateDraft(result.ingress)
    draft.egress = rateDraft(result.egress)
    message.success('客户端默认限速已保存')
  } catch (reason) {
    if (!signal.aborted) error.value = reason instanceof Error ? reason.message : '保存客户端限速失败。'
  } finally {
    saving.value = false
    emit('saving', false)
  }
}

onMounted(load)
onUnmounted(() => lifetime.abort())
</script>

<template>
  <section aria-label="客户端默认限速">
    <p class="device-bandwidth-help">客户端为每条连接或 UDP 来源会话提供默认限速，映射上的单连接设置可分别覆盖入向和出向。</p>
    <a-alert v-if="error" :message="error" type="error" show-icon />
    <a-spin v-if="loading" aria-label="读取客户端默认限速" />
    <a-button v-else-if="!rates" @click="load">重试</a-button>
    <a-form v-else-if="canConfigure" :model="draft" layout="vertical" @finish="save">
      <BandwidthRateField v-for="(label, direction) in bandwidthFields" :key="direction" v-model="draft[direction]"
        :label="label" :disabled="saving" />
      <a-button type="primary" html-type="submit" :loading="saving">保存限速</a-button>
    </a-form>
    <a-descriptions v-else :column="1" size="small" bordered>
      <a-descriptions-item v-for="(label, direction) in bandwidthFields" :key="direction" :label="label">
        {{ describeRate(rates[direction]) }}
      </a-descriptions-item>
    </a-descriptions>
  </section>
</template>

<style scoped>
.device-bandwidth-help { color: var(--console-muted); }
.ant-alert { margin-bottom: 12px; }
</style>
