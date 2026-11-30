<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, shallowRef, useId } from 'vue'
import { message } from 'ant-design-vue'
import { api, type Device, type Mapping } from '../api'

type Backend = { provider: string; target: string }
type Member = Backend & { online: boolean }
type Backends = { backends: Backend[]; members: Member[] }
type BackendDraft = Backend & { key: number }

const props = defineProps<{ mapping: Mapping; devices: Device[]; canConfigure: boolean }>()
const maxExtras = 7
const endpoint = '/native-route-backends' + props.mapping.path.split('/').map(encodeURIComponent).join('/')
const formId = useId()
const lifetime = new AbortController()
const { signal } = lifetime
const selection = shallowRef<Backends>()
const draft = ref<BackendDraft[]>([])
const loading = ref(false)
const saving = ref(false)
const editing = ref(false)
const loadError = ref('')
const formError = ref('')
let nextKey = 0

const deviceLabels = computed(() => new Map(props.devices.map(device => [device.id, device.label])))
const providerOptions = computed(() => props.devices.filter(device => device.role === 'provider').map(device => ({
  value: device.id, label: `${device.label}（${device.online ? '在线' : '离线'}）`,
})))
const changed = computed(() => {
  const saved = selection.value?.backends
  return Boolean(saved && (saved.length !== draft.value.length || draft.value.some((backend, i) =>
    backend.provider !== saved[i]?.provider || backend.target.trim() !== saved[i]?.target)))
})

async function load() {
  if (loading.value || editing.value) return
  loading.value = true
  loadError.value = ''
  try {
    const result = await api<Backends>(endpoint, 'GET', undefined, signal)
    signal.throwIfAborted()
    selection.value = result
  } catch (reason) {
    if (!signal.aborted) loadError.value = reason instanceof Error ? reason.message : '读取负载组失败。'
  } finally {
    loading.value = false
  }
}

function open() {
  if (!props.canConfigure || !selection.value || loading.value) return
  draft.value = selection.value.backends.map(backend => ({ ...backend, key: ++nextKey }))
  formError.value = ''
  editing.value = true
}

function add() {
  if (draft.value.length < maxExtras) draft.value.push({ key: ++nextKey, provider: '', target: '' })
}

function validatedBackends(): Backend[] {
  const primary = selection.value?.members[0] ?? props.mapping
  const identity = (provider: string, target: string) => JSON.stringify([provider, target])
  const seen = new Set([identity(primary.provider, primary.target)])
  return draft.value.map(({ provider, target }, index) => {
    const address = target.trim()
    if (!provider || !address) throw new Error(`请填写后端 ${index + 2} 的提供端和目标地址。`)
    const key = identity(provider, address)
    if (seen.has(key)) throw new Error(`后端 ${index + 2} 的提供端和目标地址与现有后端重复。`)
    seen.add(key)
    return { provider, target: address }
  })
}

async function save() {
  if (!editing.value || !changed.value || saving.value || !props.canConfigure) return
  saving.value = true
  formError.value = ''
  try {
    const result = await api<Backends>(endpoint, 'PUT', { backends: validatedBackends() }, signal)
    signal.throwIfAborted()
    selection.value = result
    editing.value = false
    message.success('TCP 负载组已保存')
  } catch (reason) {
    if (!signal.aborted) formError.value = reason instanceof Error ? reason.message : '保存负载组失败。'
  } finally {
    saving.value = false
  }
}

onMounted(load)
onUnmounted(() => lifetime.abort())
</script>

<template>
  <span v-if="!selection && loading" role="status">正在读取负载组</span>
  <a-space v-if="loadError" wrap>
    <span role="alert">{{ loadError }}</span>
    <a-button size="small" type="link" @click="load">重试</a-button>
  </a-space>
  <template v-if="selection">
    <ul class="backend-members">
      <li v-for="(member, index) in selection.members" :key="JSON.stringify([member.provider, member.target])">
        <span>{{ deviceLabels.get(member.provider) ?? member.provider }} · {{ member.target }}</span>
        <a-tag v-if="index === 0">主目标</a-tag>
        <a-tag :color="member.online ? 'green' : 'default'">{{ member.online ? '设备在线' : '设备离线' }}</a-tag>
      </li>
    </ul>
    <a-space wrap>
      <a-button v-if="canConfigure" size="small" type="link" :disabled="loading" @click="open">配置负载组</a-button>
      <a-button size="small" type="link" :loading="loading" @click="load">刷新状态</a-button>
    </a-space>
  </template>

  <a-modal :open="editing" :title="`${mapping.label} · TCP 负载组`" :width="640" :confirm-loading="saving"
    :ok-button-props="{ disabled: !changed }" :cancel-button-props="{ disabled: saving }" :closable="!saving"
    :keyboard="!saving" :mask-closable="false" ok-text="保存" @ok="save" @cancel="!saving && (editing = false)">
    <a-alert v-if="formError" :message="formError" show-icon type="error" />
    <p>新连接在可用后端之间分配。主目标在映射表单中编辑，最多添加 {{ maxExtras }} 个后端。</p>
    <a-alert v-if="mapping.enabled" message="保存后会断开此映射的现有连接。" show-icon type="warning" />
    <a-form layout="vertical" :model="draft" @finish="save">
      <section v-for="(backend, index) in draft" :key="backend.key" class="backend-card"
        :aria-labelledby="`${formId}-backend-${backend.key}`">
        <div class="backend-toolbar">
          <strong :id="`${formId}-backend-${backend.key}`">后端 {{ index + 2 }}</strong>
          <a-button type="link" danger :disabled="saving" :aria-label="`移除后端 ${index + 2}`"
            @click="draft.splice(index, 1)">移除</a-button>
        </div>
        <div class="backend-inputs">
          <a-form-item label="提供端" :html-for="`${formId}-provider-${backend.key}`" required>
            <a-select :id="`${formId}-provider-${backend.key}`" v-model:value="backend.provider" :options="providerOptions"
              :disabled="saving" show-search option-filter-prop="label" />
          </a-form-item>
          <a-form-item label="目标地址" :html-for="`${formId}-target-${backend.key}`" required>
            <a-input :id="`${formId}-target-${backend.key}`" v-model:value="backend.target" :disabled="saving"
              placeholder="127.0.0.1:8080 或 [::1]:8080" />
          </a-form-item>
        </div>
      </section>
      <a-button :disabled="saving || draft.length >= maxExtras" @click="add">添加后端</a-button>
    </a-form>
  </a-modal>
</template>

<style scoped>
.backend-members { list-style: none; margin: 0 0 4px; padding: 0; }
.backend-members li { display: flex; flex-wrap: wrap; align-items: center; gap: 4px 8px; padding: 2px 0; overflow-wrap: anywhere; }
.backend-members .ant-tag { margin: 0; }
.ant-alert { margin-bottom: 12px; }
.backend-card { padding: 8px 12px; margin-bottom: 12px; border: 1px solid var(--console-border); border-radius: 8px; }
.backend-toolbar { display: flex; justify-content: space-between; align-items: center; }
.backend-inputs { display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 1fr); gap: 0 12px; }
.backend-inputs :deep(.ant-form-item) { margin-bottom: 6px; }
@media (max-width: 520px) { .backend-inputs { grid-template-columns: minmax(0, 1fr); } }
</style>
