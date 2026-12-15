<script setup lang="ts">
import BusinessDrawer from '../../layout/BusinessDrawer.vue'
import { computed, reactive, ref, useId } from 'vue'
import { Switch as ASwitch } from 'ant-design-vue'
import type { Client } from '../../api'
import MqttClientEnrollment from '../../clients/mqtt/relay/MqttClientEnrollment.vue'
import MappingTargetAddress from '../../operations/mapping-editor/MappingTargetAddress.vue'
import { SERVER_PROVIDER, SERVER_PROVIDER_LABEL } from '../../operations/server-provider'
import { splitTarget, targetAuthority, type TargetAddress } from '../../operations/mapping-editor/mapping-target'
import { useConsole } from '../../store'
import { saveRoutePath, type RouteIngress, type RoutePath, type RouteTarget } from './route-ingress-api'
import { validRoutePath } from './route-form'
import HealthCheckEditor from '../health/HealthCheckEditor.vue'
import { createHealthDraft, healthDraftKey, healthSettings, type Transport } from '../health/check'

const props = defineProps<{ route: RouteIngress; path?: RoutePath; clients: Client[] }>()
const emit = defineEmits<{ changed: []; close: [] }>()
const state = useConsole()
const enrollingTarget = ref<TargetDraft>()
let nextTarget = 0
type TargetDraft = TargetAddress & Pick<RouteTarget, 'provider' | 'protocol'> & { key: number }
function newTarget(row?: RouteTarget): TargetDraft {
  const provider = row?.provider === SERVER_PROVIDER ? '' : row?.provider ?? ''
  return { key: ++nextTarget, provider, protocol: row?.protocol ?? 'tcp', ...splitTarget(row?.target ?? '') }
}
const connections = [{ label: SERVER_PROVIDER_LABEL, value: SERVER_PROVIDER }, { label: '通过客户端', value: 'client' }]
const direct = computed(() => draft.connection === SERVER_PROVIDER)
const draft = reactive({
  label: props.path?.label ?? '',
  path: props.path?.path ?? '/',
  enabled: props.path?.enabled ?? true,
  connection: (props.path ? props.path.targets[0]?.provider === SERVER_PROVIDER : !props.clients.length) ? SERVER_PROVIDER : 'client',
  targets: props.path?.targets.map(newTarget) ?? [newTarget()],
  health: createHealthDraft(props.path?.health_check),
})
const transport = computed<Transport>(() => {
  const first = draft.targets[0]?.protocol ?? 'tcp'
  return draft.targets.every(row => row.protocol === first) ? first : 'mixed'
})
function draftKey() {
  const targets = draft.targets.map(({ host, port, provider, protocol }) => {
    try {
      return [provider, protocol, targetAuthority({ host, port })]
    } catch {
      return [provider, protocol, host.trim(), port]
    }
  })
  return JSON.stringify([draft.label.trim(), draft.path.trim(), draft.enabled, draft.connection, targets, healthDraftKey(draft.health)])
}
const initialDraft = draftKey()
const dirty = computed(() => draftKey() !== initialDraft)
const providers = computed(() => props.clients.filter(device => device.id !== SERVER_PROVIDER).map(device => ({
  label: device.label + (device.online ? '' : '（离线）'), value: device.id,
})))
const mqttProfiles = computed(() => new Map(props.clients.flatMap(client =>
  client.access?.type === 'mqtt' ? [[client.id, client.access.profile_id]] : [],
)))
const protocols = [{ label: 'TCP', value: 'tcp' }, { label: 'UDP', value: 'udp' }]
const busy = ref(false)
const error = ref('')
const formId = 'route-path-form-' + useId()
const enabledId = 'route-path-enabled-' + useId()
const maxTargets = 8

async function save() {
  if (busy.value) return
  error.value = ''
  busy.value = true
  try {
    const label = draft.label.trim()
    const path = draft.path.trim()
    if (!label) throw new Error('请输入路径名称')
    if (new TextEncoder().encode(label).length > 120) throw new Error('请将路径名称缩短至 120 字节以内')
    if (!path) throw new Error('请输入 URL 路径，例如 / 或 /sensor/data')
    if (!validRoutePath(path)) throw new Error('请输入以 / 开头、不超过 128 字节的 URL 路径，例如 /sensor/data')
    const targets = draft.targets.map((row, index) => {
      const provider = direct.value ? SERVER_PROVIDER : row.provider
      if (!provider) throw new Error('请选择第 ' + (index + 1) + ' 个目标客户端')
      if (!row.host.trim()) throw new Error('请输入第 ' + (index + 1) + ' 个目标的目的地址')
      if (row.port == null) throw new Error('请为第 ' + (index + 1) + ' 个目标输入有效的目的端口')
      try {
        return { target: targetAuthority(row), provider, protocol: row.protocol }
      } catch (reason) {
        if (reason instanceof Error) throw new Error('第 ' + (index + 1) + ' 个目标：' + reason.message)
        throw reason
      }
    })
    if (new Set(targets.map(row => JSON.stringify([row.provider, row.protocol, row.target.toLowerCase()]))).size !== targets.length) {
      throw new Error('提供端、协议和目的地址不能重复')
    }
    const health_check = healthSettings(draft.health, transport.value)
    await saveRoutePath(props.route.id, { label, path, enabled: draft.enabled, targets, health_check }, props.path)
    emit('changed')
  } catch (reason) {
    error.value = reason instanceof Error ? reason.message : '路径保存失败'
  } finally {
    busy.value = false
  }
}

function enrolled(client: Client) {
  if (enrollingTarget.value) enrollingTarget.value.provider = client.id
  enrollingTarget.value = undefined
}
</script>

<template>
  <BusinessDrawer :title="path ? '编辑 URL 路径' : '添加 URL 路径'" :width="640" :busy="busy" :dirty="dirty"
    @close="!busy && emit('close')">
    <a-form :id="formId" layout="vertical" class="route-path-form" @submit="save">
      <a-alert v-if="error" type="error" show-icon :message="error" />
      <div class="field-pair">
        <a-form-item label="路径名称" html-for="route-path-label" required>
          <a-input id="route-path-label" v-model:value="draft.label" :maxlength="60" :disabled="busy" />
        </a-form-item>
        <a-form-item label="URL 路径" html-for="route-path-url" required>
          <a-input id="route-path-url" v-model:value="draft.path" :maxlength="128" placeholder="例如 /sensor/data" :disabled="busy" />
        </a-form-item>
      </div>
      <a-form-item label="连接方式" html-for="route-connection" required
        :extra="direct ? '服务器直接连接此路径下的全部目标。127.0.0.1 指向服务器自身。' : '此路径下的每个目标可分别选择客户端。'">
        <a-select id="route-connection" v-model:value="draft.connection" :options="connections" :disabled="busy" />
      </a-form-item>
      <section class="route-targets">
        <div class="targets-bar">
          <div>
            <h3>转发目标 <span>{{ draft.targets.length }} / {{ maxTargets }}</span></h3>
            <p>此路径收到的每条 WebSocket 消息都会转发到下方全部目标。</p>
          </div>
          <a-button :disabled="busy || draft.targets.length >= maxTargets" @click="draft.targets.push(newTarget())">添加目标</a-button>
        </div>
        <fieldset v-for="(row, index) in draft.targets" :key="row.key" class="route-target" :disabled="busy">
          <legend>目标 {{ index + 1 }}</legend>
          <div class="field-pair">
            <a-form-item v-if="!direct" label="目标客户端" :html-for="'route-provider-' + row.key"
              :extra="mqttProfiles.has(row.provider) ? `工作中继继承 MQTT 桥接 · ${mqttProfiles.get(row.provider)}` : undefined" required>
              <a-select :id="'route-provider-' + row.key" v-model:value="row.provider" :options="providers"
                show-search option-filter-prop="label" :disabled="busy" />
              <a-button v-if="state.can('clients.create')" type="link" class="add-mqtt-target" html-type="button"
                :disabled="busy" @click="enrollingTarget = row">添加 MQTT 目标</a-button>
            </a-form-item>
            <a-form-item label="目的协议" :html-for="'route-transport-' + row.key" required>
              <a-select :id="'route-transport-' + row.key" v-model:value="row.protocol" :options="protocols" :disabled="busy" />
            </a-form-item>
          </div>
          <MappingTargetAddress :id-prefix="'route-target-' + row.key" v-model:host="row.host" v-model:port="row.port" :disabled="busy" />
          <div v-if="draft.targets.length > 1" class="target-actions">
            <a-button type="text" danger :disabled="busy" @click="draft.targets.splice(index, 1)">移除目标</a-button>
          </div>
        </fieldset>
      </section>
      <HealthCheckEditor v-model="draft.health" :disabled="busy" :transport="transport" id-prefix="route-path-health" />
      <div class="route-path-toggle">
        <label :for="enabledId">启用路径</label>
        <ASwitch :id="enabledId" v-model:checked="draft.enabled" aria-label="启用路径" :disabled="busy" />
      </div>
    </a-form>
    <template #footer="{ requestClose }">
      <a-button :disabled="busy" @click="requestClose">取消</a-button>
      <a-button type="primary" html-type="submit" :form="formId" :loading="busy">保存路径</a-button>
    </template>
    <MqttClientEnrollment v-if="enrollingTarget && state.can('clients.create')"
      @close="enrollingTarget = undefined" @saved="enrolled" />
  </BusinessDrawer>
</template>

<style scoped>
.route-path-form { display: grid; gap: 20px; }
.route-path-form :deep(.ant-form-item) { min-inline-size: 0; margin: 0; }
.add-mqtt-target { padding-inline: 0; }
.field-pair { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 16px; }
.route-targets { min-inline-size: 0; display: grid; gap: 14px; }
.targets-bar { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 10px 16px; }
.targets-bar h3 { margin: 0; font-size: 15px; }
.targets-bar h3 span { margin-inline-start: 6px; color: var(--console-muted); font-size: 13px; font-weight: 500; }
.targets-bar p { margin: 4px 0 0; color: var(--console-muted); }
.route-target {
  display: grid;
  min-inline-size: 0;
  gap: 14px;
  margin: 0;
  padding: 4px 14px 14px;
  border: 1px solid var(--console-border);
  border-radius: 10px;
  background: var(--console-surface-muted);
}
.route-target legend { inline-size: auto; margin-block-end: 8px; padding-inline: 5px; font-size: 14px; color: var(--console-text); }
.target-actions { display: flex; justify-content: flex-end; }
.route-path-toggle { display: flex; align-items: center; gap: 14px; min-block-size: 36px; }
@media (max-width: 480px) {
  .field-pair { grid-template-columns: minmax(0, 1fr); }
  .route-target :deep(.target-address) { gap: 14px; }
}
</style>
