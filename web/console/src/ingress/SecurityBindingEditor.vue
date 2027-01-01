<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, useId, watch } from 'vue'
import { message } from 'ant-design-vue'
import { api, type Client, type Mapping } from '../api'
import { mappingInput } from '../operations/mapping-fields'
import { useConsole } from '../store'
import { updateMapping } from '../useConsoleState/helpers'
import { bindClientSecurity, bindEndpointSecurity, bindSecurity, getSecurity, type SecurityGroup, type SecurityResources } from './api'
import { bindPublicGroups, publicRoutePathPrefix } from './public-api'
import SecurityScopeFields from './SecurityScopeFields.vue'

const props = defineProps<{
  resource: 'client' | 'mapping' | 'endpoint' | 'public'
  id: string
  canBind: boolean
  canConfigure?: boolean
  client?: Client
  mapping?: Mapping
}>()
const emit = defineEmits<{ saving: [value: boolean]; dirty: [value: boolean]; bound: [resources: SecurityResources] }>()
const state = useConsole()
const request = new AbortController()
const { signal } = request
const selectId = 'security-groups-' + useId()
const groups = ref<SecurityGroup[]>([])
const currentIds = ref<string[]>([])
const selectedIds = ref<string[]>([])
const loading = ref(false)
const ready = ref(false)
const saving = ref<'bindings' | 'scope'>()
const error = ref('')
const locked = computed(() => loading.value || !!saving.value || !ready.value)
const bindingLocked = computed(() => locked.value || !props.canBind)
const target = computed(() => props.mapping?.desired_mapping ?? props.mapping)
const sourceGlobal = computed(() => props.client?.apply_global_security_group ?? target.value?.apply_global_security_group ?? true)
const sourceClient = computed(() => props.resource === 'mapping' ? target.value?.apply_client_security_group ?? true : undefined)
const applyGlobal = ref(sourceGlobal.value)
const applyClient = ref(sourceClient.value)
const settingsChanged = computed(() => applyGlobal.value !== sourceGlobal.value || applyClient.value !== sourceClient.value)
const forcedGlobal = computed(() => groups.value.some(group => group.enabled && group.global_enabled && group.global_forced))
const changed = computed(() => selectedIds.value.length !== currentIds.value.length
  || selectedIds.value.some((id, index) => id !== currentIds.value[index]))
const removed = computed(() => currentIds.value.some(id => !selectedIds.value.includes(id)))
const names = computed(() => new Map(groups.value.map(group => [
  group.id, group.enabled ? group.name : `${group.name}（已停用）`,
])))
const options = computed(() => [...names.value].map(([value, label]) => ({ value, label })))

// 实时快照可以更新未编辑的字段，不覆盖尚未提交的草稿。
watch(sourceGlobal, (value, previous) => { if (applyGlobal.value === previous) applyGlobal.value = value })
watch(sourceClient, (value, previous) => { if (applyClient.value === previous) applyClient.value = value })
watch(() => changed.value || settingsChanged.value, value => emit('dirty', value))
watch(saving, value => emit('saving', !!value), { flush: 'sync' })

/** 服务端使用完整列表替换绑定，回读时保留每个资源的独立顺序。 */
async function readBindings() {
  const result = await getSecurity(signal)
  signal.throwIfAborted()
  const path = props.resource === 'public' ? publicRoutePathPrefix + props.id : props.id
  const rows = props.resource === 'client'
    ? result.client_bindings?.filter(item => item.client_id === props.id)
    : props.resource === 'endpoint'
      ? result.endpoint_bindings?.filter(item => item.endpoint_id === props.id)
      : result.bindings?.filter(item => item.path === path)
  if (!rows) throw new Error('未能读取完整的安全组绑定，请刷新后重试')
  groups.value = result.groups
  const order = new Map(groups.value.map(group => [group.id, group.global_order]))
  currentIds.value = rows.sort((a, b) => (order.get(a.group_id) ?? 10) - (order.get(b.group_id) ?? 10)
    || a.bind_order - b.bind_order || a.group_id.localeCompare(b.group_id)).map(item => item.group_id)
  return result
}

async function load() {
  if (loading.value || saving.value) return
  loading.value = true
  error.value = ''
  try {
    await readBindings()
    selectedIds.value = [...currentIds.value]
    ready.value = true
  } catch (reason) {
    if (!signal.aborted) error.value = reason instanceof Error ? reason.message : '安全组绑定读取失败'
  } finally {
    loading.value = false
  }
}

async function save() {
  if (bindingLocked.value || !changed.value) return
  saving.value = 'bindings'
  error.value = ''
  let submitted = false
  try {
    const bindings = selectedIds.value.map((group_id, bind_order) => ({ group_id, bind_order }))
    if (bindings.length > 256) throw new Error('最多可绑定 256 个安全组')
    if (props.resource === 'client') await bindClientSecurity(props.id, bindings, signal)
    else if (props.resource === 'endpoint') await bindEndpointSecurity(props.id, bindings, signal)
    else if (props.resource === 'public') await bindPublicGroups(props.id, bindings, signal)
    else await bindSecurity(props.id, bindings, signal)
    submitted = true
    const result = await readBindings()
    if (changed.value) throw new Error('实际绑定或顺序与提交内容不一致，请重新核对')
    message.success(bindings.length ? '安全组绑定已保存' : '安全组绑定已解除')
    emit('bound', result)
  } catch (reason) {
    if (signal.aborted) return
    const detail = reason instanceof Error ? reason.message : '安全组绑定保存失败'
    error.value = submitted ? '已提交绑定，但未能确认保存结果。' + detail : detail
    message.error(error.value)
  } finally {
    saving.value = undefined
  }
}

function move(index: number, direction: -1 | 1) {
  const target = index + direction
  if (bindingLocked.value || target < 0 || target >= selectedIds.value.length) return
  const next = [...selectedIds.value]
  const [item] = next.splice(index, 1)
  if (item) next.splice(target, 0, item)
  selectedIds.value = next
}

/** 范围与绑定分开保存，回读对应资源时不重置另一部分的编辑。 */
async function saveSettings() {
  if (!props.canConfigure || !settingsChanged.value || locked.value) return
  saving.value = 'scope'
  error.value = ''
  const apply_global_security_group = applyGlobal.value
  const apply_client_security_group = applyClient.value
  let submitted = false
  try {
    if (props.resource === 'client') {
      await api(`/clients/${encodeURIComponent(props.id)}`, 'PATCH', { apply_global_security_group }, signal)
      submitted = true
      const clients = await api<Client[]>('/clients/options', 'GET', undefined, signal)
      const current = clients.find(row => row.id === props.id)
      if (!current || current.apply_global_security_group !== apply_global_security_group) {
        throw new Error('客户端应用范围与提交内容不一致，请刷新后核对')
      }
      state.devices = state.devices.map(row => row.id === props.id ? current : row)
    } else if (props.mapping && target.value && apply_client_security_group !== undefined) {
      const payload = { ...mappingInput(target.value), apply_global_security_group, apply_client_security_group }
      await updateMapping(payload, props.mapping.desired_revision, signal)
      submitted = true
      const mappings = await api<Mapping[]>('/mappings', 'GET', undefined, signal)
      const current = mappings.find(row => row.path === props.id)
      if (!current) throw new Error('未找到对应穿透映射，请刷新后核对')
      state.mappings = state.mappings.map(row => row.path === props.id ? current : row)
      const desired = current.desired_mapping ?? current
      if (desired.apply_global_security_group !== apply_global_security_group || desired.apply_client_security_group !== apply_client_security_group) {
        throw new Error('映射应用范围与提交内容不一致，请刷新后核对')
      }
      if (current.config_state === 'failed') throw new Error(current.config_error || '映射变更生效失败')
      if (current.config_state === 'pending' || current.config_state === 'committed') {
        message.info('已保存安全组应用范围，等待映射变更生效')
        return
      }
    } else throw new Error('未找到可配置的资源，请刷新后重试')
    message.success('安全组应用范围已更新')
  } catch (reason) {
    if (signal.aborted) return
    const detail = reason instanceof Error ? reason.message : '安全组应用范围保存失败'
    error.value = submitted ? '已提交应用范围。' + detail : detail
    message.error(error.value)
  } finally {
    saving.value = undefined
  }
}

onMounted(load)
onBeforeUnmount(() => request.abort())
</script>

<template>
  <section class="security-binding-editor" aria-label="安全组绑定">
    <a-alert v-if="error" type="error" show-icon :message="error" />
    <a-spin v-if="loading" aria-label="读取安全组绑定" />
    <a-button v-else-if="!ready" @click="load">重新读取</a-button>
    <template v-else>
      <a-form v-if="resource === 'client' || resource === 'mapping'" layout="vertical" :model="{ applyGlobal, applyClient }" @finish="saveSettings">
        <SecurityScopeFields :mapping="resource === 'mapping'" v-model:apply-global="applyGlobal" v-model:apply-client="applyClient" :disabled="locked || !canConfigure" />
        <a-alert v-if="forcedGlobal" type="info" show-icon message="当前存在强制全局安全组，关闭开关仅忽略普通全局安全组。" />
        <a-button v-if="canConfigure && settingsChanged" type="primary" :loading="saving === 'scope'" :disabled="locked" html-type="submit" aria-label="保存应用范围">保存</a-button>
        <span v-else-if="!canConfigure">当前账号无权修改应用范围</span>
      </a-form>
      <a-form layout="vertical" :model="{ selectedIds }" @finish="save">
        <a-form-item label="安全组" :html-for="selectId" extra="可绑定多个安全组。每个层面按安全组自身顺序从小到大检查，同顺序按绑定顺序稳定执行，任意安全组拒绝都会拦截。已停用的安全组暂不生效。">
          <a-select :id="selectId" v-model:value="selectedIds" mode="multiple" :options="options" option-filter-prop="label"
            :disabled="bindingLocked" placeholder="可多选安全组" />
        </a-form-item>
        <ol v-if="selectedIds.length" class="binding-order" aria-label="安全组顺序">
          <li v-for="(group, index) in selectedIds" :key="group">
            <span>{{ index + 1 }}. {{ names.get(group) ?? '安全组已不存在' }}</span>
            <a-button size="small" type="link" :disabled="index === 0 || bindingLocked" @click="move(index, -1)">上移</a-button>
            <a-button size="small" type="link" :disabled="index === selectedIds.length - 1 || bindingLocked" @click="move(index, 1)">下移</a-button>
          </li>
        </ol>
        <a-alert v-if="removed" message="解除已有安全组绑定可能扩大可访问范围，请确认后保存。" type="warning" show-icon />
        <a-button v-if="canBind" type="primary" :disabled="!changed || bindingLocked" :loading="saving === 'bindings'"
          :danger="removed && !selectedIds.length" html-type="submit" aria-label="保存绑定">保存</a-button>
        <a-button v-else disabled>无绑定权限</a-button>
      </a-form>
    </template>
  </section>
</template>

<style scoped>
.security-binding-editor { display: grid; gap: 12px; max-inline-size: 520px; }
.binding-order { display: grid; gap: 4px; margin: 0 0 12px; padding: 10px 14px; border: 1px solid var(--console-border); border-radius: 8px; }
.binding-order li { display: flex; align-items: center; gap: 4px; }
.binding-order li span { flex: 1; overflow-wrap: anywhere; }
.ant-alert { margin-block-end: 8px; }
</style>
