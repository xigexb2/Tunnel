<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from 'vue'
import { AutoComplete as AAutoComplete } from 'ant-design-vue'
import { consoleSessionSignal } from '../../api'
import { targetPresetOptions, type TargetPresets } from '../../target-presets/api'
import { splitTarget, targetHost, validPort } from './mapping-target'

const props = withDefaults(defineProps<{ idPrefix?: string; disabled?: boolean; ipOnly?: boolean }>(), { idPrefix: 'mapping-target' })
const host = defineModel<string>('host', { required: true })
const port = defineModel<number | undefined>('port')
const presets = ref<TargetPresets>()
const lifetime = new AbortController()
const hostFilter = ref('')
const hostTouched = ref(false)
const portFilter = ref('')
const portText = ref(port.value?.toString() ?? '')
const addressOptions = computed(() => (presets.value?.addresses ?? [])
  .filter(({ host }) => !props.ipOnly || !addressError(host))
  .map(({ host, label }) => ({ value: host, label: label === host ? host : label + ' · ' + host })))
const portOptions = computed(() => (presets.value?.ports ?? []).map(({ port, label }) => ({
  value: String(port), label: label + ' · ' + port,
})))
const matchingAddresses = computed(() => matchingOptions(addressOptions.value, hostFilter.value))
const matchingPorts = computed(() => matchingOptions(portOptions.value, portFilter.value))
const invalidPort = computed(() => portText.value !== '' && parsePort(portText.value) === undefined)
const hostError = computed(() => hostTouched.value && host.value.trim() ? addressError(host.value) : undefined)

function addressError(value: string) {
  try {
    targetHost(value, true, props.ipOnly)
    return undefined
  } catch (error) {
    return error instanceof Error ? error.message : '目的地址无效'
  }
}

function matchingOptions(options: { label: string; value: string }[], filter: string) {
  const search = filter.trim().toLowerCase()
  return options.filter(option => option.label.toLowerCase().includes(search))
}

function parsePort(text: string): number | undefined {
  const integer = /^\d+$/.test(text) ? Number(text) : undefined
  return validPort(integer) ? integer : undefined
}

function setHost(value: unknown) {
  host.value = typeof value === 'string' ? value : ''
}

function setPort(value: unknown) {
  portText.value = typeof value === 'string' ? value : ''
  port.value = parsePort(portText.value)
}

function pasteTarget(event: ClipboardEvent) {
  if (!(event.target instanceof HTMLInputElement) || event.target.id !== props.idPrefix + '-host') return
  const text = event.clipboardData?.getData('text/plain')
  if (!text) return
  const target = splitTarget(text)
  if (target.port === undefined) return
  event.preventDefault()
  host.value = target.host
  setPort(target.port.toString())
}

function finishHost() {
  hostFilter.value = ''
  hostTouched.value = true
}

watch(port, value => {
  if (parsePort(portText.value) !== value) portText.value = value?.toString() ?? ''
})

onMounted(async () => {
  const scope = consoleSessionSignal()
  scope.addEventListener('abort', () => { presets.value = undefined }, { once: true, signal: lifetime.signal })
  try {
    const available = await targetPresetOptions()
    if (!lifetime.signal.aborted && !scope.aborted) presets.value = available
  } catch {
    // 常用列表不可用时保留手动输入。
  }
})
onUnmounted(() => lifetime.abort())
</script>

<template>
  <div class="target-address" @paste="pasteTarget">
    <a-form-item label="目的地址" :html-for="idPrefix + '-host'" required
      :validate-status="hostError ? 'error' : undefined" :help="hostError">
      <AAutoComplete :id="idPrefix + '-host'" :value="host" :options="matchingAddresses" :disabled="disabled"
        :show-arrow="addressOptions.length > 0" :default-active-first-option="false"
        :show-action="['focus', 'click']" @update:value="setHost" @search="hostFilter = $event"
        @blur="finishHost">
        <a-input autocomplete="off" :placeholder="ipOnly ? '选择或输入 IPv4 或 IPv6 地址' : '选择或输入内网地址'" />
      </AAutoComplete>
    </a-form-item>
    <a-form-item label="目的端口" :html-for="idPrefix + '-port'" required
      :validate-status="invalidPort ? 'error' : undefined" :help="invalidPort ? '请输入 1 至 65535 的整数' : undefined">
      <AAutoComplete :id="idPrefix + '-port'" :value="portText" :options="matchingPorts" :disabled="disabled"
        :show-arrow="portOptions.length > 0" :default-active-first-option="false"
        :show-action="['focus', 'click']" @update:value="setPort" @search="portFilter = $event"
        @blur="portFilter = ''">
        <a-input inputmode="numeric" autocomplete="off" placeholder="选择或输入端口" />
      </AAutoComplete>
    </a-form-item>
  </div>
</template>

<style scoped>
.target-address { display: grid; grid-template-columns: minmax(0, 2fr) minmax(128px, 1fr); gap: 12px; }
.target-address :deep(.ant-select) { width: 100%; }
@media (max-width: 480px) {
  .target-address { grid-template-columns: minmax(0, 1fr); gap: 0; }
}
</style>
