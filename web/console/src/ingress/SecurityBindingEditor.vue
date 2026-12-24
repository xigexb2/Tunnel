<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { message } from 'ant-design-vue'
import { ApiError } from '../api'
import { bindClientSecurity, bindSecurity, getSecurity, type SecurityGroup } from './api'

const props = defineProps<{ resource: 'client' | 'mapping'; id: string; canConfigure: boolean }>()
const groups = ref<SecurityGroup[]>([])
const currentId = ref<string>()
const selectedId = ref<string>()
const loading = ref(false)
const saving = ref(false)
const error = ref('')
const changed = computed(() => (selectedId.value ?? '') !== (currentId.value ?? ''))
const options = computed(() => [
  { value: '', label: '不绑定安全组' },
  ...groups.value.map(group => ({ value: group.id, label: group.enabled ? group.name : `${group.name}（已禁用）`, disabled: !group.enabled && group.id !== currentId.value })),
])

async function load() {
  loading.value = true
  error.value = ''
  try {
    const result = await getSecurity()
    groups.value = result.groups
    const binding = props.resource === 'client'
      ? result.client_bindings?.find(item => item.client_id === props.id)
      : result.bindings?.find(item => item.path === props.id)
    currentId.value = binding?.group_id
    selectedId.value = currentId.value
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
    const previous = groups.value.find(group => group.id === currentId.value)
    const target = groups.value.find(group => group.id === selectedId.value)
    if (props.resource === 'client') await bindClientSecurity(props.id, target, previous)
    else await bindSecurity(props.id, target, previous)
    message.success(target ? '安全组绑定已保存' : '安全组绑定已解除')
    await load()
  } catch (reason) {
    if (reason instanceof ApiError && reason.status === 409) await load()
    error.value = reason instanceof Error ? reason.message : '安全组绑定保存失败'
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
      <a-form-item label="安全组" extra="安全组启用且存在有效关联时才会生效。全局安全组会自动覆盖此处的显式绑定。">
        <a-select v-model:value="selectedId" :options="options" :disabled="loading || saving || !canConfigure" />
      </a-form-item>
      <a-button v-if="canConfigure" type="primary" :disabled="!changed" :loading="saving" html-type="submit">保存绑定</a-button>
      <a-button v-else disabled>无配置权限</a-button>
    </a-form>
  </section>
</template>

<style scoped>
.security-binding-editor { display: grid; gap: 12px; max-inline-size: 520px; }
.ant-alert { margin-block-end: 8px; }
</style>
