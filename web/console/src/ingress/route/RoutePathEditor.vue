<script setup lang="ts">
import BusinessDrawer from '../../layout/BusinessDrawer.vue'
import { computed, reactive, ref } from 'vue'
import { Switch as ASwitch } from 'ant-design-vue'
import type { Client } from '../../api'
import MappingTargetAddress from '../../operations/mapping-editor/MappingTargetAddress.vue'
import { splitTarget, targetAuthority, type TargetAddress } from '../../operations/mapping-editor/mapping-target'
import { saveRoutePath, type RouteIngress, type RoutePath, type RouteTarget } from './route-ingress-api'

const props = defineProps<{ route: RouteIngress; path?: RoutePath; clients: Client[] }>()
const emit = defineEmits<{ changed: []; close: [] }>()
let nextTarget = 0
type TargetDraft = TargetAddress & Pick<RouteTarget, 'provider' | 'protocol'> & { key: number }
function newTarget(row?: RouteTarget): TargetDraft {
  return { key: ++nextTarget, provider: row?.provider ?? '', protocol: row?.protocol ?? 'tcp', ...splitTarget(row?.target ?? '') }
}
const draft = reactive({
  label: props.path?.label ?? '',
  path: props.path?.path ?? '/',
  enabled: props.path?.enabled ?? true,
  targets: props.path?.targets.map(newTarget) ?? [newTarget()],
})
const providers = computed(() => props.clients.filter(device => device.role === 'provider').map(device => ({
  label: device.label + (device.online ? '' : '（离线）'), value: device.id,
})))
const protocols = [{ label: 'TCP', value: 'tcp' }, { label: 'UDP', value: 'udp' }]
const busy = ref(false)
const error = ref('')
const maxTargets = 8

async function save() {
  if (busy.value) return
  error.value = ''
  busy.value = true
  try {
    const label = draft.label.trim()
    const path = draft.path.trim()
    if (!label || !path.startsWith('/') || path.startsWith('//') || /[?#\\\s]/.test(path)) {
      throw new Error('请填写路径名称，并输入以 / 开头的精确 URL 路径')
    }
    const targets = draft.targets.map((row, index) => {
      if (!row.provider) throw new Error('请选择第 ' + (index + 1) + ' 个目标客户端')
      try {
        return { target: targetAuthority(row), provider: row.provider, protocol: row.protocol }
      } catch (reason) {
        if (reason instanceof Error) throw new Error('第 ' + (index + 1) + ' 个目标：' + reason.message)
        throw reason
      }
    })
    if (new Set(targets.map(row => JSON.stringify([row.provider, row.protocol, row.target.toLowerCase()]))).size !== targets.length) {
      throw new Error('目标客户端、协议和目的地址不能重复')
    }
    await saveRoutePath(props.route.id, { label, path, enabled: draft.enabled, targets }, props.path)
    emit('changed')
  } catch (reason) {
    error.value = reason instanceof Error ? reason.message : '路径保存失败'
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <BusinessDrawer :title="path ? '编辑 URL 路径' : '添加 URL 路径'" :width="640" :busy="busy" @close="!busy && emit('close')">
    <a-alert v-if="error" type="error" show-icon :message="error" />
    <a-form layout="vertical" @submit.prevent="save">
      <div class="field-pair">
        <a-form-item label="路径名称" html-for="route-path-label" required>
          <a-input id="route-path-label" v-model:value="draft.label" :maxlength="60" :disabled="busy" />
        </a-form-item>
        <a-form-item label="URL 路径" html-for="route-path-url" required>
          <a-input id="route-path-url" v-model:value="draft.path" :maxlength="512" placeholder="/sensor/data" :disabled="busy" />
        </a-form-item>
      </div>
      <div class="targets-bar">
        <div>
          <h3>目标 {{ draft.targets.length }} / {{ maxTargets }}</h3>
          <p>一条 WebSocket 消息会转发给此路径下全部目标。</p>
        </div>
        <a-button :disabled="busy || draft.targets.length >= maxTargets" @click="draft.targets.push(newTarget())">添加目标</a-button>
      </div>
      <fieldset v-for="(row, index) in draft.targets" :key="row.key" class="route-target" :disabled="busy">
        <legend>目标 {{ index + 1 }}</legend>
        <div class="field-pair">
          <a-form-item label="目标客户端" :html-for="'route-provider-' + row.key" required>
            <a-select :id="'route-provider-' + row.key" v-model:value="row.provider" :options="providers"
              show-search option-filter-prop="label" :disabled="busy" />
          </a-form-item>
          <a-form-item label="目的协议" :html-for="'route-transport-' + row.key" required>
            <a-select :id="'route-transport-' + row.key" v-model:value="row.protocol" :options="protocols" :disabled="busy" />
          </a-form-item>
        </div>
        <MappingTargetAddress :id-prefix="'route-target-' + row.key" v-model:host="row.host" v-model:port="row.port" />
        <a-button v-if="draft.targets.length > 1" type="link" danger :disabled="busy" @click="draft.targets.splice(index, 1)">移除目标</a-button>
      </fieldset>
      <a-form-item label="启用路径">
        <a-switch v-model:checked="draft.enabled" aria-label="启用路径" :disabled="busy" />
      </a-form-item>
    </a-form>
    <template #footer>
      <a-button :disabled="busy" @click="emit('close')">取消</a-button>
      <a-button type="primary" :loading="busy" @click="save">保存路径</a-button>
    </template>
  </BusinessDrawer>
</template>

<style scoped>
.field-pair { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 0 12px; }
.targets-bar { display: flex; justify-content: space-between; align-items: center; gap: 12px; margin-block: 8px 12px; }
.targets-bar h3 { margin: 0; font-size: 14px; }
.targets-bar p { margin: 0; color: var(--console-muted); }
.route-target { min-width: 0; border: 1px solid var(--console-border); padding: 6px 12px; border-radius: 8px; margin-bottom: 12px; }
.route-target legend { width: auto; margin: 0 0 6px; padding: 0 4px; font-size: 14px; color: var(--console-text); }
@media (max-width: 480px) { .field-pair { grid-template-columns: minmax(0, 1fr); } }
</style>
