<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { getPortOptions } from './api'

const props = defineProps<{ provider: string; kind: string; currentPort?: number; hint: string }>()
const port = defineModel<number | undefined>()
const choices = ref<Awaited<ReturnType<typeof getPortOptions>>>()
const loading = ref(false)
const error = ref('')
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

</script>

<template>
  <a-form-item label="监听端口" html-for="mapping-port" required :extra="hint" :validate-status="error ? 'error' : undefined">
    <a-select id="mapping-port" v-model:value="port" aria-label="监听端口" aria-required="true" :options="options" :loading="loading"
      :disabled="!provider || loading" :placeholder="provider ? '搜索或选择可用端口' : '请先选择目标客户端'"
      :not-found-content="error ? '端口列表加载失败' : '无可用端口，请先在端口资源中登记'" option-filter-prop="label" show-search />
    <a-button v-if="error" type="link" @click="reload += 1">重试加载</a-button>
    <template v-if="error" #help>{{ error }}</template>
  </a-form-item>
</template>
