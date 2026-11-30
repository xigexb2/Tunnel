<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { getPortOptions } from './api'

const props = defineProps<{ provider: string; kind: string; currentPort?: number; hint: string }>()
const port = defineModel<number | undefined>()
const choices = ref<Awaited<ReturnType<typeof getPortOptions>>>()
const loading = ref(false)
const error = ref('')
const manual = ref(false)
const reload = ref(0)

const options = computed(() => {
  const available = choices.value?.ports
    .filter(row => row.port !== props.currentPort)
    .map(row => ({ value: row.port, label: `${row.port} · ${row.group_name}` })) ?? []
  return props.currentPort == null
    ? available
    : [{ value: props.currentPort, label: `${props.currentPort} · 当前配置端口` }, ...available]
})

watch(() => [props.provider, props.kind, reload.value] as const, ([provider, kind], _, onCleanup) => {
  let active = true
  onCleanup(() => { active = false })
  choices.value = undefined
  loading.value = false
  error.value = ''
  manual.value = false
  if (!provider) return
  loading.value = true
  void getPortOptions(provider, kind).then(result => {
    if (active) choices.value = result
  }).catch((reason: unknown) => {
    if (active) error.value = reason instanceof Error ? reason.message : '端口列表加载失败'
  }).finally(() => {
    if (active) loading.value = false
  })
}, { immediate: true })

function usePool() {
  manual.value = false
  if (!options.value.some(option => option.value === port.value)) port.value = undefined
}
</script>

<template>
  <a-form-item label="监听端口" :extra="hint" :validate-status="error ? 'error' : undefined">
    <a-input-number v-if="manual" v-model:value="port" aria-label="监听端口" :min="1" :max="65535"
      :precision="0" style="width: 100%" placeholder="输入服务端允许范围内的端口" />
    <a-select v-else v-model:value="port" aria-label="监听端口" :options="options" :loading="loading"
      :disabled="!provider || loading" :placeholder="provider ? '搜索或选择可用端口' : '请先选择提供端'"
      :not-found-content="error ? '端口列表加载失败' : '没有可用的池内端口'" option-filter-prop="label" show-search />
    <a-button v-if="error" type="link" @click="reload += 1">重试加载</a-button>
    <a-button v-else-if="choices?.required === false && !manual" type="link" @click="manual = true">手工输入端口</a-button>
    <a-button v-else-if="manual" type="link" @click="usePool">从端口池选择</a-button>
    <template v-if="error" #help>{{ error }}</template>
  </a-form-item>
</template>
