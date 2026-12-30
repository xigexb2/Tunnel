<script setup lang="ts">
import { computed, onMounted, onUnmounted, reactive, ref, watch } from 'vue'
import { message } from 'ant-design-vue'
import { api, type Client } from '../api'
import BandwidthRateField from './BandwidthRateField.vue'
import { bandwidthFields, describeRate, rateChanged, rateDraft, readRate, type DirectionRates } from './bandwidth-fields'
import './traffic-settings.css'

const props = defineProps<{ device: Client; canConfigure: boolean }>()
const emit = defineEmits<{ saving: [value: boolean]; dirty: [value: boolean] }>()
const endpoint = `/clients/${encodeURIComponent(props.device.id)}/bandwidth`
const draft = reactive({ ingress: rateDraft(), egress: rateDraft() })
const rates = ref<DirectionRates>()
const loading = ref(false)
const saving = ref(false)
const error = ref('')
const lifetime = new AbortController()
const { signal } = lifetime
const dirty = computed(() => props.canConfigure && !!rates.value
  && (rateChanged(draft.ingress, rates.value.ingress) || rateChanged(draft.egress, rates.value.egress)))
watch(dirty, value => emit('dirty', value), { immediate: true })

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
    <p class="traffic-settings-help">按 TCP 连接或 UDP 会话限速。映射可单独设置入向和出向限速。</p>
    <a-alert v-if="error" :message="error" type="error" show-icon class="traffic-settings-feedback" />
    <a-spin v-if="loading" aria-label="读取客户端默认限速" />
    <div v-else-if="!rates" class="traffic-settings-actions">
      <a-button @click="load">重试</a-button>
    </div>
    <a-form v-else-if="canConfigure" :model="draft" layout="vertical" @finish="save">
      <div class="traffic-settings-grid">
        <BandwidthRateField v-for="(label, direction) in bandwidthFields" :key="direction" v-model="draft[direction]"
          :label="label" :disabled="saving" />
      </div>
      <div class="traffic-settings-actions device-bandwidth-actions">
        <a-button type="primary" html-type="submit" :loading="saving" aria-label="保存限速">保存</a-button>
      </div>
    </a-form>
    <dl v-else class="traffic-settings-grid traffic-settings-values">
      <div v-for="(label, direction) in bandwidthFields" :key="direction">
        <dt>{{ label }}</dt>
        <dd>{{ describeRate(rates[direction]) }}</dd>
      </div>
    </dl>
  </section>
</template>

<style scoped>
.device-bandwidth-actions {
  margin-block-start: 24px;
  padding-block-start: 16px;
  border-block-start: 1px solid var(--console-border);
}
</style>
