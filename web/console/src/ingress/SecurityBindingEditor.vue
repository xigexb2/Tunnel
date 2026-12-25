<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { message } from 'ant-design-vue'
import { ApiError, api, type Client, type Mapping } from '../api'
import { bindClientSecurity, bindSecurity, getSecurity, type SecurityBindingSpec, type SecurityGroup } from './api'
import { mappingInput } from '../operations/mapping-fields'

const props = defineProps<{ resource: 'client' | 'mapping'; id: string; canConfigure: boolean; client?: Client; mapping?: Mapping }>()
const groups = ref<SecurityGroup[]>([])
const currentIds = ref<string[]>([])
const selectedIds = ref<string[]>([])
const loading = ref(false)
const saving = ref(false)
const error = ref('')
const applyGlobal = ref(true)
const applyClient = ref(true)
const settingsChanged = computed(() => props.resource === 'client'
  ? applyGlobal.value !== (props.client?.apply_global_security_group ?? true)
  : applyGlobal.value !== (props.mapping?.apply_global_security_group ?? true)
    || applyClient.value !== (props.mapping?.apply_client_security_group ?? true))
const forcedGlobal = computed(() => groups.value.some(group => group.enabled && group.global_enabled && group.global_forced))
const changed = computed(() => selectedIds.value.join(',') !== currentIds.value.join(','))
const orderedGroups = computed(() => selectedIds.value.map(id => groups.value.find(group => group.id === id)).filter((group): group is SecurityGroup => Boolean(group)))
const options = computed(() => [
  ...groups.value.map(group => ({ value: group.id, label: group.enabled ? group.name : `${group.name}（已停用，绑定后暂不生效）` })),
])

async function load() {
  loading.value = true
  error.value = ''
  try {
    const result = await getSecurity()
    groups.value = result.groups
    const bindings = props.resource === 'client'
      ? result.client_bindings?.filter(item => item.client_id === props.id) ?? []
      : result.bindings?.filter(item => item.path === props.id) ?? []
    currentIds.value = bindings.sort((a, b) => a.bind_order - b.bind_order || a.group_id.localeCompare(b.group_id)).map(item => item.group_id)
    selectedIds.value = [...currentIds.value]
    applyGlobal.value = props.resource === 'client'
      ? props.client?.apply_global_security_group ?? true
      : props.mapping?.apply_global_security_group ?? true
    applyClient.value = props.mapping?.apply_client_security_group ?? true
    // 强制全局安全组始终覆盖客户端或业务自身的关闭设置。
    if (result.groups.some(group => group.enabled && group.global_enabled && group.global_forced)) applyGlobal.value = true
  } catch (reason) {
    error.value = reason instanceof Error ? reason.message : '安全组绑定读取失败'
  } finally {
    loading.value = false
  }
}

async function save() {
  if (!props.canConfigure || !changed.value || saving.value) return
  saving.value = true
  error.value = ''
  try {
    const bindings: SecurityBindingSpec[] = selectedIds.value.map((group_id, bind_order) => ({ group_id, bind_order }))
    if (props.resource === 'client') await bindClientSecurity(props.id, bindings)
    else await bindSecurity(props.id, bindings)
    message.success(bindings.length ? '安全组绑定已保存' : '安全组绑定已解除')
    await load()
  } catch (reason) {
    if (reason instanceof ApiError && reason.status === 409) await load()
    error.value = reason instanceof Error ? reason.message : '安全组绑定保存失败'
  } finally {
    saving.value = false
  }
}

function move(index: number, direction: -1 | 1) {
  const target = index + direction
  if (target < 0 || target >= selectedIds.value.length) return
  const next = [...selectedIds.value]
  const [item] = next.splice(index, 1)
  if (item) next.splice(target, 0, item)
  selectedIds.value = next
}

async function saveSettings() {
  if (!props.canConfigure || !settingsChanged.value || saving.value) return
  saving.value = true
  error.value = ''
  try {
    if (props.resource === 'client') {
      await api(`/clients/${encodeURIComponent(props.id)}`, 'PATCH', {
        label: props.client?.label ?? '',
        note: props.client?.note ?? '',
        apply_global_security_group: applyGlobal.value,
      })
    } else if (props.mapping) {
      const expected = props.mapping.desired_revision ?? props.mapping.applied_revision ?? '0'
      const path = props.mapping.path.split('/').map(encodeURIComponent).join('/')
      await api(`/mappings/${path}?expected_revision=${encodeURIComponent(expected)}`, 'PUT', {
        ...mappingInput(props.mapping),
        apply_global_security_group: applyGlobal.value,
        apply_client_security_group: applyClient.value,
      })
    }
    message.success('安全组应用范围已更新')
    await load()
  } catch (reason) {
    error.value = reason instanceof Error ? reason.message : '安全组应用范围保存失败'
  } finally {
    saving.value = false
  }
}

onMounted(() => void load())
</script>

<template>
  <section class="security-binding-editor" aria-label="安全组绑定">
    <a-alert v-if="error" type="error" show-icon :message="error" />
    <a-form layout="vertical" @finish="save">
      <a-form-item v-if="resource === 'client'" label="应用全局安全组" extra="关闭后客户端不会应用普通全局安全组，强制全局安全组仍会生效。">
        <a-switch v-model:checked="applyGlobal" :disabled="loading || saving || !canConfigure || forcedGlobal" checked-children="应用" un-checked-children="忽略" />
      </a-form-item>
      <template v-else>
        <a-form-item label="应用全局安全组" extra="关闭后穿透业务不会应用普通全局安全组，强制全局安全组仍会生效。">
          <a-switch v-model:checked="applyGlobal" :disabled="loading || saving || !canConfigure || forcedGlobal" checked-children="应用" un-checked-children="忽略" />
        </a-form-item>
        <a-form-item label="应用所属客户端安全组" extra="关闭后穿透业务不会应用所属客户端的安全组规则。">
          <a-switch v-model:checked="applyClient" :disabled="loading || saving || !canConfigure" checked-children="应用" un-checked-children="忽略" />
        </a-form-item>
      </template>
      <a-alert v-if="forcedGlobal" type="warning" show-icon message="当前存在强制全局安全组，无法关闭全局安全组应用。" />
      <a-button v-if="canConfigure && settingsChanged" type="primary" :loading="saving" @click="saveSettings">保存应用范围</a-button>
      <a-form-item label="安全组" extra="安全组启用且存在有效关联时才会生效。全局安全组会自动覆盖此处的显式绑定。">
        <a-select v-model:value="selectedIds" mode="multiple" :options="options" :disabled="loading || saving || !canConfigure" placeholder="可多选安全组" />
      </a-form-item>
      <ol v-if="orderedGroups.length" class="binding-order" aria-label="安全组执行顺序">
        <li v-for="(group, index) in orderedGroups" :key="group.id">
          <span>{{ index + 1 }}. {{ group.name }}</span>
          <a-button size="small" type="link" :disabled="index === 0 || saving" @click="move(index, -1)">上移</a-button>
          <a-button size="small" type="link" :disabled="index === orderedGroups.length - 1 || saving" @click="move(index, 1)">下移</a-button>
        </li>
      </ol>
      <a-button v-if="canConfigure" type="primary" :disabled="!changed" :loading="saving" html-type="submit">保存绑定</a-button>
      <a-button v-else disabled>无配置权限</a-button>
    </a-form>
  </section>
</template>

<style scoped>
.security-binding-editor { display: grid; gap: 12px; max-inline-size: 520px; }
.binding-order { display: grid; gap: 4px; margin: 0; padding: 10px 14px 10px 32px; border: 1px solid var(--console-border); border-radius: 8px; }
.binding-order li { display: flex; align-items: center; gap: 4px; }
.binding-order li span { flex: 1; overflow-wrap: anywhere; }
.ant-alert { margin-block-end: 8px; }
</style>
