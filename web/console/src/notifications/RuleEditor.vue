<script setup lang="ts">
import { computed, defineAsyncComponent, onMounted, onUnmounted, reactive, ref, useId, watch } from 'vue'
import { Switch as ASwitch, Tabs as ATabs, TabPane as ATabPane } from 'ant-design-vue'
import BusinessDrawer from '../layout/BusinessDrawer.vue'
import { api, ApiError, type Client, type Mapping } from '../api'
import { eventLabels, previewRule, severityOptions, type Channel, type EventKind, type Rule, type RuleMessagePreview } from './api'
import RulePolicyFields from './RulePolicyFields.vue'
import { templateFormats } from './templates/presentation'
import { useDomainCertificates } from './domain-certificate-rule'
import { jobNames } from '../history/api'
import { domainCertificateEvent, isClientMetric, metricSetting, policyError, rulePolicy, within } from './rule-policy'
import { healthKeywords, useHealthRoutes } from './health-rule'

const props = defineProps<{
  existing: Rule | null
  channels: Channel[]
  devices: Client[]
  mappings: Mapping[]
  isAdmin: boolean
  eventTypes?: readonly EventKind[]
  initialEvent?: EventKind
  modal?: boolean
}>()
const emit = defineEmits<{ close: []; saved: [] }>()
const RenderedMessage = defineAsyncComponent(() => import('./templates/RenderedMessage.vue'))
const current = props.existing
const tab = ref('basic')
const busy = ref(false)
const error = ref('')
const previews = ref<RuleMessagePreview[]>()
const renderedPreviews = computed(() => previews.value?.map(item => {
  const kind = props.channels.find(channel => channel.id === item.channel_id)?.kind
  const format = kind ? templateFormats[kind] : item.kind === 'email' ? 'html' : 'markdown'
  return { item, kind, format } as const
}))
const previewBusy = ref(false)
const previewError = ref('')
let previewRequest: AbortController | undefined
const initialEvent = current?.event_type ?? props.initialEvent ?? props.eventTypes?.[0] ?? 'device_offline'
const resources = reactive<Partial<Record<EventKind, string>>>({ [initialEvent]: current?.resource ?? undefined })
const draft = reactive({
  name: current?.name ?? '', event_type: initialEvent,
  severity: current?.severity ?? 'warning',
  channel_ids: [...(current?.channel_ids ?? [])], enabled: current?.enabled ?? true,
  fire_after_secs: current?.fire_after_secs ?? (props.eventTypes && initialEvent !== 'device_offline' ? 60 : 0), recover_after_secs: current?.recover_after_secs ?? 15,
  mute_minutes: current?.mute_until ? Math.max(0, Math.ceil((current.mute_until * 1000 - Date.now()) / 60_000)) : 0,
})
const initialMute = draft.mute_minutes
const policy = ref(rulePolicy(draft.event_type, current?.policy))
const initialGroup = policy.value.group_by
const resourceFieldId = useId()
const endpointOptions = ref<{ value: string; label: string }[]>([])
const endpointLoading = ref(false)
async function loadEndpoints() {
  endpointLoading.value = true
  try {
    const response = await api<{ endpoints: { id: string; name: string; status: string }[] }>('/endpoints', 'GET')
    endpointOptions.value = response.endpoints.map(endpoint => ({
      value: endpoint.id,
      label: `${endpoint.name || '未命名 Endpoint'}${endpoint.status === 'offline' ? '（离线）' : ''}`,
    }))
  } catch {
    endpointOptions.value = []
  } finally {
    endpointLoading.value = false
  }
}
onMounted(() => { void loadEndpoints() })
const metricByEvent = new Map<EventKind, typeof policy.value.metric>()
let expiryDays = policy.value.certificate_expiry_days
const eventResource = computed({
  get: () => resources[draft.event_type],
  set: value => { resources[draft.event_type] = value },
})
const jobOptions = Object.entries(jobNames).map(([value, label]) => ({ value, label }))
// 原资源可能已移除，编辑时保留绑定，避免选择框直接显示内部编号。
function withCurrent(options: { value: string; label: string }[]) {
  const value = eventResource.value
  if (!value || options.some(option => option.value === value)) return options
  const label = current?.resource === value && current.resource_name || '资源不可用'
  return [...options, { value, label, disabled: true }]
}
watch(() => draft.event_type, (event, previous) => {
  metricByEvent.set(previous, policy.value.metric)
  if (previous === domainCertificateEvent) expiryDays = policy.value.certificate_expiry_days
  policy.value = rulePolicy(event, { ...policy.value, metric: metricByEvent.get(event) ?? null, certificate_expiry_days: expiryDays })
  if (!current && draft.fire_after_secs === (previous === 'device_offline' ? 0 : 60)) {
    draft.fire_after_secs = event === 'device_offline' ? 0 : 60
  }
})
const permittedEvents = Object.entries(eventLabels)
  .filter(([value]) => value !== 'channel_test' && (props.isAdmin || isClientMetric(value) ||
    ['device_offline', 'certificate_expiry', 'mapping_apply_failed', 'p2p_fallback', 'route_quota_threshold',
      'native_target_unhealthy', 'public_target_unhealthy', 'public_domain_certificate_expiry'].includes(value)))
  .filter(([value]) => !props.eventTypes || props.eventTypes.includes(value as EventKind))
  .map(([value, label]) => ({ value, label, search: label + ' ' + healthKeywords(value) }))
const { active: routeEvent, options: routeOptions, loading: loadingRoutes, hint: routeHint } =
  useHealthRoutes(() => draft.event_type, () => eventResource.value)
const healthEvent = computed(() => routeEvent.value || draft.event_type === 'native_target_unhealthy')
const { active: domainEvent, options: domainOptions, loading: loadingDomains, hint: domainHint } =
  useDomainCertificates(() => draft.event_type, () => eventResource.value, () => policy.value.certificate_expiry_days)
const expiryValid = computed(() => !domainEvent.value || within(policy.value.certificate_expiry_days ?? 0, 1, 90))
const clientMetric = computed(() => isClientMetric(draft.event_type))
const needsDevice = computed(() => clientMetric.value || ['device_offline', 'certificate_expiry'].includes(draft.event_type))
const needsEndpoint = computed(() => draft.event_type.startsWith('endpoint_'))
const deviceOptions = computed(() => props.devices.map(device => ({
  value: device.id, label: (device.label || '未命名客户端') + (clientMetric.value && !device.online ? '（离线）' : ''),
})))
const offlineConfirmation = computed(() => {
  const interval = props.devices.find(device => device.id === eventResource.value)?.control_heartbeat_secs
  const period = interval == null ? '默认心跳间隔下约 120 秒' : `当前设备约 ${interval * 12} 秒`
  return `连续 2 个周期（每周期 6 次）未收到心跳后确认离线（${period}），再开始计算额外等待。`
})
const mappingScopes = {
  p2p_fallback: {
    name: 'XTCP 映射', filter: (mapping: Mapping) => mapping.kind === 'xtcp',
    hint: '直连失败并成功切换到中继时告警。',
  },
  mapping_apply_failed: {
    name: '原生映射', filter: (mapping: Mapping) => mapping.port !== undefined,
    hint: '启用的原生映射没有发布监听时告警。',
  },
  native_target_unhealthy: {
    name: '原生映射', filter: (mapping: Mapping) => ['tcp', 'udp'].includes(mapping.kind) && mapping.port != null,
    hint: '仅监控已开启健康检查的 TCP、UDP 端口映射。',
  },
  route_quota_threshold: {
    name: '映射', filter: () => true,
    hint: '任一方向已预留额度达到 90% 时告警，降到 85% 以下后恢复。',
  },
}
const mappingScope = computed(() => {
  const event = draft.event_type
  if (event in mappingScopes) {
    return mappingScopes[event as keyof typeof mappingScopes]
  }
  return undefined
})
const mappingOptions = computed(() => {
  if (!mappingScope.value) return []
  return props.mappings.filter(mappingScope.value.filter)
    .map(mapping => {
      const name = mapping.label || '未命名映射'
      const label = healthEvent.value ? name + ' · ' + mapping.kind.toUpperCase() + ' ' + mapping.port : name
      return { value: mapping.path, label }
    })
})
const channelOptions = computed(() => props.channels.map(channel => ({
  value: channel.id, label: channel.enabled ? channel.name : channel.name + '（已停用）',
})))
const resource = computed(() => {
  if (needsDevice.value || needsEndpoint.value || domainEvent.value || routeEvent.value || mappingScope.value) return eventResource.value || null
  return draft.event_type === 'job_failed' ? eventResource.value || null : null
})
const submission = computed(() => ({
  name: draft.name.trim(), event_type: draft.event_type, severity: draft.severity, resource: resource.value,
  channel_ids: [...draft.channel_ids].sort(), enabled: draft.enabled, fire_after_secs: draft.fire_after_secs,
  recover_after_secs: draft.recover_after_secs,
  policy: { ...policy.value, group_by: policy.value.cooldown_secs > 0 ? policy.value.group_by : initialGroup },
}))
const draftSignature = () => JSON.stringify({ ...submission.value, mute_minutes: draft.mute_minutes })
const initialDraft = draftSignature()
const dirty = computed(() => draftSignature() !== initialDraft)
const requiresChannel = computed(() => !metricSetting(draft.event_type))
const validChannelSelection = computed(() =>
  draft.channel_ids.length <= 8 && (!requiresChannel.value || draft.channel_ids.length >= 1),
)
const canPreview = computed(() => draft.channel_ids.length > 0 && validChannelSelection.value && expiryValid.value)
const previewInput = computed(() => ({
  event_type: draft.event_type, severity: draft.severity, resource: resource.value, channel_ids: [...draft.channel_ids],
  ...(domainEvent.value ? { certificate_expiry_days: policy.value.certificate_expiry_days } : {}),
}))

watch(previewInput, () => {
  previewRequest?.abort()
  previews.value = undefined
  previewError.value = ''
}, { flush: 'sync' })
onUnmounted(() => previewRequest?.abort())

async function preview() {
  if (!canPreview.value || previewBusy.value) return
  const controller = new AbortController()
  previewRequest = controller
  previewBusy.value = true
  previewError.value = ''
  try {
    const result = await previewRule(previewInput.value, controller.signal)
    if (!controller.signal.aborted) previews.value = result.previews
  } catch (reason) {
    if (!controller.signal.aborted) previewError.value = reason instanceof ApiError ? reason.message : '无法生成消息预览，请稍后重试'
  } finally {
    if (previewRequest === controller) {
      previewRequest = undefined
      previewBusy.value = false
    }
  }
}

async function save() {
  if (busy.value) return
  error.value = ''
  if (!draft.name.trim()) {
    tab.value = 'basic'
    error.value = '请输入规则名称'
    return
  }
  if (new TextEncoder().encode(draft.name.trim()).length > 120 || /\p{Cc}/u.test(draft.name.trim())) {
    tab.value = 'basic'
    error.value = '请输入不超过 120 字节的单行规则名称'
    return
  }
  if (!permittedEvents.some(option => option.value === draft.event_type)) {
    tab.value = 'basic'
    error.value = '请选择可配置的告警事件'
    return
  }
  if (!validChannelSelection.value) {
    tab.value = 'delivery'
    error.value = requiresChannel.value ? '请选择一至八个渠道' : '最多可选择八个渠道'
    return
  }
  const integers = [draft.fire_after_secs, draft.recover_after_secs, draft.mute_minutes]
  if (integers.some(value => !Number.isInteger(value) || value < 0) ||
    draft.fire_after_secs > 86_400 || draft.recover_after_secs > 86_400 || draft.mute_minutes > 10_080) {
    tab.value = 'policy'
    error.value = '请填写有效的等待时间和静默时长'
    return
  }
  const validation = policyError(draft.event_type, policy.value)
  if (validation) {
    tab.value = expiryValid.value ? 'policy' : 'basic'
    error.value = validation
    return
  }
  const muteUntil = current && draft.mute_minutes === initialMute ? current.mute_until
    : draft.mute_minutes === 0 ? 0 : Math.floor(Date.now() / 1000) + draft.mute_minutes * 60
  busy.value = true
  try {
    await api('/alert-rules' + (current ? '/' + encodeURIComponent(current.id) : ''), current ? 'PUT' : 'POST', {
      ...submission.value, mute_until: muteUntil, revision: current?.revision,
    })
    emit('saved')
  } catch (reason) {
    error.value = reason instanceof ApiError ? reason.message : '无法保存告警规则，请稍后重试'
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <BusinessDrawer :title="current ? '编辑告警规则' : '新建告警规则'" :description="current?.name" :modal="modal" :dirty="dirty"
    :width="640" :busy="busy" @close="emit('close')">
    <a-alert v-if="error" class="rule-error" :message="error" type="error" show-icon />
    <a-form class="rule-form" layout="vertical" :model="draft" :disabled="busy" @finish="save">
      <a-tabs v-model:active-key="tab">
        <a-tab-pane key="basic" tab="基本信息">
          <a-form-item label="规则名称" name="name" required><a-input v-model:value="draft.name" :maxlength="120" /></a-form-item>
          <a-form-item label="告警事件" name="event_type" required>
            <a-select v-model:value="draft.event_type" :options="permittedEvents" option-filter-prop="search" show-search />
          </a-form-item>
          <a-form-item v-if="needsDevice" :label="clientMetric ? '客户端范围' : '设备范围'" :html-for="resourceFieldId"
            :extra="clientMetric ? '留空时对当前账号的所有客户端分别判断。每 15 秒采样一次，离线或缺失的读数不计入平均值。' : '留空时适用于当前账号的所有设备。'">
            <a-select :id="resourceFieldId" v-model:value="eventResource" :options="withCurrent(deviceOptions)"
              :placeholder="clientMetric ? '所有客户端' : '所有设备'" allow-clear show-search option-filter-prop="label" />
          </a-form-item>
          <a-form-item v-else-if="needsEndpoint" label="Endpoint 范围" :html-for="resourceFieldId"
            extra="留空时覆盖所有已登记 Endpoint。">
            <a-select :id="resourceFieldId" v-model:value="eventResource" :options="withCurrent(endpointOptions)"
              :loading="endpointLoading" placeholder="所有 Endpoint" allow-clear show-search option-filter-prop="label" />
          </a-form-item>
          <a-form-item v-else-if="domainEvent" label="业务证书范围" :html-for="resourceFieldId" :extra="domainHint">
            <a-select :id="resourceFieldId" v-model:value="eventResource" :options="withCurrent(domainOptions)" :loading="loadingDomains" placeholder="所有业务证书"
              show-search option-filter-prop="label" allow-clear />
          </a-form-item>
          <a-form-item v-else-if="routeEvent" label="业务路由范围" :html-for="resourceFieldId" :extra="routeHint">
            <a-select :id="resourceFieldId" v-model:value="eventResource" :options="withCurrent(routeOptions)" :loading="loadingRoutes"
              placeholder="所有业务路由" option-filter-prop="label" show-search allow-clear />
          </a-form-item>
          <a-form-item v-else-if="mappingScope" :label="mappingScope.name + '范围'" :html-for="resourceFieldId"
            :extra="`留空时覆盖当前账号下的所有${mappingScope.name}。${mappingScope.hint}`">
            <a-select :id="resourceFieldId" v-model:value="eventResource" :options="withCurrent(mappingOptions)" :placeholder="'所有' + mappingScope.name"
              option-filter-prop="label" show-search allow-clear />
          </a-form-item>
          <a-form-item v-else-if="draft.event_type === 'job_failed'" label="任务范围" :html-for="resourceFieldId" extra="留空时适用于所有定时任务。">
            <a-select :id="resourceFieldId" v-model:value="eventResource" :options="withCurrent(jobOptions)" placeholder="所有定时任务" allow-clear />
          </a-form-item>
          <a-form-item v-if="domainEvent" label="提前告警天数" required :validate-status="expiryValid ? undefined : 'error'"
            :help="expiryValid ? undefined : '请填写 1 至 90 的整数'" extra="本规则独立生效。剩余有效期不超过该天数或证书已过期时触发。">
            <a-input-number v-model:value="policy.certificate_expiry_days" aria-label="提前告警天数" :min="1" :max="90" :precision="0" />
          </a-form-item>
          <a-alert v-if="healthEvent" class="rule-error" type="info" show-icon message="按目标健康检查结果告警"
            :description="'检查可发现目标端口不通、TLS 或 WebSocket 握手失败、HTTP 502/503 等异常。'
              + (routeEvent ? '' : 'UDP 可检查回包。') + '请在对应' + (routeEvent ? '业务路由' : '原生映射') + '中配置检查方式和连续失败次数。'" />
          <div class="rule-fields">
            <a-form-item label="严重级别" name="severity" required><a-select v-model:value="draft.severity" :options="severityOptions" /></a-form-item>
            <a-form-item label="启用规则" name="enabled"><a-switch v-model:checked="draft.enabled" /></a-form-item>
          </div>
        </a-tab-pane>
        <a-tab-pane key="delivery" tab="投递渠道">
          <a-form-item label="投递渠道" name="channel_ids" :required="requiresChannel"
            :extra="requiresChannel ? (channels.length ? undefined : '此类告警需要投递渠道，请先在通知渠道中添加。') : '留空时，告警仅记录在运维监控中。'">
            <a-select v-model:value="draft.channel_ids" :options="channelOptions" mode="multiple"
              :placeholder="requiresChannel ? '选择一至八个渠道' : '可选，最多八个渠道'" />
          </a-form-item>
          <a-form-item>
            <a-button html-type="button" :disabled="!canPreview || busy" :loading="previewBusy" @click="preview">
              预览消息
            </a-button>
            <a-alert v-if="previewError" class="preview" :message="previewError" type="error" show-icon />
            <div v-if="renderedPreviews" class="preview" aria-live="polite">
              <section v-for="{ item, kind, format } in renderedPreviews" :key="item.channel_id" class="preview-item">
                <h4>{{ item.channel_name }}</h4>
                <RenderedMessage :content="item" :format="format" :channel-kind="kind" phase="fault" :severity="draft.severity" />
              </section>
            </div>
          </a-form-item>
        </a-tab-pane>
        <a-tab-pane key="policy" tab="触发与恢复">
          <a-alert v-if="domainEvent" class="rule-error" type="info" show-icon message="证书续期后自动解除到期告警"
            description="续期或更换证书后，剩余有效期超过预警天数并持续满足恢复时间时发送恢复通知。移除证书也会解除告警。" />
          <a-alert v-if="healthEvent" class="rule-error" type="info" show-icon message="任一目标异常时触发，全部目标健康后恢复"
            description="目标连续检查失败达到阈值后开始计算触发持续时间。设为 0 秒可在确认异常后立即告警。停用或移除检查将解除告警。" />
          <div class="rule-fields">
            <a-form-item :label="draft.event_type === 'device_offline' ? '离线后额外等待（秒）' : '触发持续时间（秒）'"
              name="fire_after_secs" required :extra="draft.event_type === 'device_offline' ? offlineConfirmation : '条件连续满足此时长后发送告警。'">
              <a-input-number v-model:value="draft.fire_after_secs" :min="0" :max="86400" :precision="0" />
            </a-form-item>
            <a-form-item label="恢复持续时间（秒）" name="recover_after_secs" required extra="恢复条件连续满足此时长后发送恢复通知。">
              <a-input-number v-model:value="draft.recover_after_secs" :min="0" :max="86400" :precision="0" />
            </a-form-item>
          </div>
          <a-form-item label="静默时长（分钟）" name="mute_minutes" required extra="静默期间仍记录告警，设置为 0 可立即解除静默。">
            <a-input-number v-model:value="draft.mute_minutes" :min="0" :max="10080" :precision="0" />
          </a-form-item>
          <RulePolicyFields v-model="policy" :event="draft.event_type" :fire-after="draft.fire_after_secs"
            :recover-after="draft.recover_after_secs" />
        </a-tab-pane>
      </a-tabs>
    </a-form>
    <template #footer="{ requestClose }">
      <a-button :disabled="busy" @click="requestClose">取消</a-button>
      <a-button type="primary" :loading="busy" @click="save">保存</a-button>
    </template>
  </BusinessDrawer>
</template>

<style scoped>
.rule-error { margin-block-end: 16px; }
.rule-fields { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); column-gap: 20px; }
.rule-form :deep(.ant-form-item) { margin-block-end: 20px; }
.rule-form :deep(.ant-input-number) { inline-size: min(100%, 144px); }
.preview { margin-block-start: 16px; }
.preview-item + .preview-item { margin-block-start: 16px; }
.preview-item h4 { margin-block: 0 8px; overflow-wrap: anywhere; }

@media (max-width: 560px) {
  .rule-fields { grid-template-columns: minmax(0, 1fr); }
}
</style>
