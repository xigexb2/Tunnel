<!--
  FRP 兼容客户端配置页，管理监听地址、认证材料和业务端口授权。
  创建时间：2026-12-11T22:31:44+08:00
  版本：0.0.1
  作者：xigexb
-->
<script setup lang="ts">
import { message, Switch } from 'ant-design-vue'
import { computed, onMounted, onScopeDispose, ref } from 'vue'
import { api, ApiError } from '../api'
import type { PortGroup } from '../ingress/api'
import {
  generateFrpCompatTlsCertificate, getFrpCompatSettings, saveFrpCompatSettings, type FrpCompatSettings,
} from './api'
import CompatRuntimeStatus from './CompatRuntimeStatus.vue'
import { useCompatApplication } from './compat-application'
import CompatTlsCertificateDialog from './CompatTlsCertificateDialog.vue'
import FrpCredentialReveal from './FrpCredentialReveal.vue'
import FrpSecretField from './FrpSecretField.vue'
import {
  createFrpDraft, createFrpUpdate, frpCredentials, frpListeners, parseFrpPorts, validateFrpCredential,
  type FrpCredential, type FrpRevealableCredential, type FrpSecretEdits,
} from './frp-form'

const lifetime = new AbortController()
const settings = ref<FrpCompatSettings>()
const draft = ref<ReturnType<typeof createFrpDraft>>()
const credentials = ref<FrpSecretEdits>({})
const groups = ref<PortGroup[]>([])
const loading = ref(false)
const loadingGroups = ref(false)
const saving = ref(false)
const readingFile = ref(false)
const conflict = ref(false)
const applying = useCompatApplication(settings, getFrpCompatSettings, conflict)
const error = ref('')
const portsError = ref('')
const groupsError = ref('')
const revealing = ref<FrpRevealableCredential>()
const generationOpen = ref(false)
const generating = ref(false)
const generationError = ref('')

/** 对应 frpc 可接入的两种报文格式及自动识别模式。 */
const wireOptions = [
  { value: 'auto', label: '自动识别 v1 / v2' },
  { value: 'v1', label: '仅 v1' },
  { value: 'v2', label: '仅 v2' },
]

/** 有读写请求或在导入文件时暂停提交，避免遗漏即将读入的材料。 */
const busy = computed(() => applying.value || loading.value || saving.value || readingFile.value || generating.value)
const disabled = computed(() => busy.value || conflict.value)
const editingCertificate = computed(() => credentials.value.tls_cert_pem !== undefined
  || credentials.value.tls_key_pem !== undefined)
// 已配置的旧 KCP 地址可在迁移后清空；新部署的 KCP 与原生工作中继共享端口。
const listeners = computed(() => frpListeners.filter(field => {
  if (field.key === 'control') return draft.value?.legacy_tcp_listener
  if (field.key === 'kcp') return Boolean(settings.value?.kcp)
  return true
}))

/** 包含本地凭据编辑才启用同配置下的保存。 */
const dirty = computed(() => settings.value != null && (
  JSON.stringify(draft.value) !== JSON.stringify(createFrpDraft(settings.value))
  || Object.values(credentials.value).some(value => value !== undefined)
))

/** 保留已选但已删除的端口组标识，允许管理员明确移除。 */
const groupOptions = computed(() => {
  const options = groups.value.map(group => ({
    value: group.id,
    label: group.enabled ? group.name : group.name + '（已停用）',
  }))
  const known = new Set(options.map(option => option.value))
  for (const id of draft.value?.allow_port_groups ?? []) {
    if (!known.has(id)) options.push({ value: id, label: '端口组 ' + id })
  }
  return options
})

/** 接受服务端的最新版本和摘要，释放已保存的凭据草稿。 */
function accept(next: FrpCompatSettings) {
  settings.value = next
  draft.value = createFrpDraft(next)
  credentials.value = {}
  conflict.value = false
  portsError.value = ''
}

/** 加载配置摘要，查看运行状态时保留表单草稿及其提交版本。 */
async function load(preserveDraft = false) {
  if (busy.value) return
  loading.value = true
  error.value = ''
  try {
    const next = await getFrpCompatSettings(lifetime.signal)
    if (preserveDraft && dirty.value && draft.value) {
      conflict.value = next.revision !== draft.value.revision
      if (!conflict.value) settings.value = next
    } else {
      accept(next)
    }
  } catch (reason) {
    if (!lifetime.signal.aborted) {
      error.value = reason instanceof Error ? reason.message : '无法读取 FRP 设置，请重试。'
    }
  } finally {
    loading.value = false
  }
}

/** 从现有端口资源列表读取完整分组，只请求一条端口记录。 */
async function loadGroups() {
  if (loadingGroups.value) return
  loadingGroups.value = true
  groupsError.value = ''
  try {
    const result = await api<{ groups: PortGroup[] }>(
      '/port-resources/entries?page=1&page_size=1', 'GET', undefined, lifetime.signal,
    )
    groups.value = result.groups
  } catch (reason) {
    if (!lifetime.signal.aborted) {
      groupsError.value = reason instanceof Error ? reason.message : '无法读取端口组，请重试。'
    }
  } finally {
    loadingGroups.value = false
  }
}

/** 提交当前版本的改动。遇到版本冲突时保留草稿，避免覆盖并发修改。 */
async function save() {
  if (!draft.value || disabled.value || !dirty.value) return
  error.value = ''
  portsError.value = ''
  let ports: string[]
  try {
    ports = parseFrpPorts(draft.value.allow_ports)
  } catch (reason) {
    portsError.value = reason instanceof Error ? reason.message : '请输入有效的端口或端口区间。'
    return
  }
  const input = createFrpUpdate(draft.value, ports, credentials.value)
  if (!input.control) {
    error.value = '请输入控制监听地址。'
    return
  }
  for (const field of frpCredentials) {
    const value = input[field.key]
    if (typeof value !== 'string') continue
    const feedback = validateFrpCredential(field, value)
    if (feedback) {
      error.value = feedback
      return
    }
  }
  saving.value = true
  try {
    accept(await saveFrpCompatSettings(input, lifetime.signal))
    if (applying.value) message.info('FRP 设置已保存，正在应用')
    else message.success('FRP 设置已保存')
  } catch (reason) {
    if (!lifetime.signal.aborted) {
      if (reason instanceof ApiError && reason.status === 409) conflict.value = true
      error.value = reason instanceof Error ? reason.message : '无法保存 FRP 设置，请重试。'
    }
  } finally {
    saving.value = false
  }
}

/** 读取配置摘要中的凭据状态。 */
function configured(field: FrpCredential) {
  return settings.value?.[`${field.key}_configured`] === true
}

/** 按需打开指定凭据的查看弹窗。 */
function reveal(field: FrpCredential) {
  if (!disabled.value && field.key !== 'tls_key_pem') revealing.value = field
}

/** 打开生成弹窗并清空上一次操作提示。 */
function openGeneration() {
  generationError.value = ''
  generationOpen.value = true
}

/** 应用生成后的版本号，避免覆盖尚未提交的表单编辑。 */
async function generateCertificate(names: string[]) {
  if (!draft.value || disabled.value || editingCertificate.value) return
  generating.value = true
  generationError.value = ''
  try {
    const next = await generateFrpCompatTlsCertificate(
      { revision: draft.value.revision, subject_alt_names: names }, lifetime.signal,
    )
    settings.value = next
    draft.value.revision = next.revision
    generationOpen.value = false
    message.success('FRP 服务端证书已生成')
  } catch (reason) {
    if (!lifetime.signal.aborted) {
      if (reason instanceof ApiError && reason.status === 409) {
        conflict.value = true
        generationOpen.value = false
        return
      }
      generationError.value = reason instanceof Error ? reason.message : '无法生成 FRP 服务端证书，请重试。'
    }
  } finally {
    generating.value = false
  }
}

onMounted(() => {
  void load()
  void loadGroups()
})
onScopeDispose(() => lifetime.abort())
</script>

<template>
  <div class="frp-settings" :aria-busy="busy">
    <a-spin v-if="!draft && !error" aria-label="正在读取 FRP 设置" />
    <a-alert v-else-if="!draft" type="error" :message="error" show-icon>
      <template #action><a-button size="small" @click="load()">重新加载</a-button></template>
    </a-alert>
    <a-form v-else layout="vertical" :model="draft" :disabled="disabled" @finish="save">
      <section class="frp-card" aria-labelledby="frp-listeners-title">
        <div class="frp-card-heading">
          <h2 id="frp-listeners-title">连接入口</h2>
          <a-button size="small" :loading="loading" :disabled="disabled" @click="load(true)">刷新运行状态</a-button>
        </div>
        <CompatRuntimeStatus v-if="settings" :settings="settings" />
        <div class="frp-grid">
          <a-form-item label="启用 FRP" html-for="frp-enabled">
            <Switch id="frp-enabled" v-model:checked="draft.enabled" :disabled="disabled" aria-label="启用 FRP" />
          </a-form-item>
          <a-form-item label="FRP 协议版本" html-for="frp-wire-protocol">
            <a-select id="frp-wire-protocol" v-model:value="draft.wire_protocol" :options="wireOptions" />
          </a-form-item>
        </div>
        <a-form-item v-if="settings?.legacy_tcp_listener" label="保留旧版独立 TCP 入口" html-for="frp-legacy-control"
          extra="已有客户端切换到共享入口后即可关闭。">
          <Switch id="frp-legacy-control" v-model:checked="draft.legacy_tcp_listener" :disabled="disabled" />
        </a-form-item>
        <div class="frp-grid">
          <a-form-item v-for="field in listeners" :key="field.key" :label="field.label"
            :html-for="'frp-listener-' + field.key" :required="field.key === 'control'">
            <a-input :id="'frp-listener-' + field.key" v-model:value="draft[field.key]"
              :placeholder="field.key === 'control' ? '0.0.0.0:9657' : undefined"
              :required="field.key === 'control'" autocomplete="off" spellcheck="false" />
          </a-form-item>
          <a-form-item label="HTTP / HTTPS 子域名后缀" html-for="frp-subdomain">
            <a-input id="frp-subdomain" v-model:value="draft.subdomain_host" placeholder="frp.example.com"
              autocomplete="off" spellcheck="false" />
          </a-form-item>
        </div>
        <div class="frp-grid">
          <a-form-item label="Yamux（TCP 复用）" html-for="frp-tcp-mux">
            <Switch id="frp-tcp-mux" v-model:checked="draft.tcp_mux" :disabled="disabled" aria-label="Yamux（TCP 复用）" />
          </a-form-item>
          <a-form-item label="TCPMUX 转发 CONNECT 请求" html-for="frp-tcpmux-passthrough">
            <Switch id="frp-tcpmux-passthrough" v-model:checked="draft.tcpmux_passthrough" :disabled="disabled"
              aria-label="TCPMUX 转发 CONNECT 请求" />
          </a-form-item>
          <a-form-item label="心跳超时（秒）" html-for="frp-heartbeat-timeout" extra="留空使用传输默认值，0 表示关闭。">
            <a-input-number id="frp-heartbeat-timeout" v-model:value="draft.heartbeat_timeout_secs"
              :min="0" :max="86400" :precision="0" />
          </a-form-item>
        </div>
      </section>

      <section class="frp-card" aria-labelledby="frp-port-access-title">
        <h2 id="frp-port-access-title">业务端口授权</h2>
        <p>已登记且启用的业务端口，命中任一所选端口组或端口区间即可使用。两项留空时，客户端无法注册业务端口。</p>
        <a-form-item label="允许的端口组" html-for="frp-allow-port-groups">
          <a-select id="frp-allow-port-groups" v-model:value="draft.allow_port_groups" mode="multiple"
            :options="groupOptions" :loading="loadingGroups" :disabled="disabled || loadingGroups || !!groupsError"
            placeholder="选择端口组" show-search option-filter-prop="label" />
          <a-alert v-if="groupsError" class="frp-field-alert" type="warning" :message="groupsError" show-icon>
            <template #action><a-button size="small" :disabled="disabled" @click="loadGroups">重试</a-button></template>
          </a-alert>
        </a-form-item>
        <a-form-item label="允许的端口和区间" html-for="frp-allow-ports" :validate-status="portsError ? 'error' : undefined">
          <a-textarea id="frp-allow-ports" :value="draft.allow_ports" :rows="3" spellcheck="false"
            :aria-invalid="portsError ? 'true' : undefined" aria-describedby="frp-allow-ports-help"
            placeholder="16022, 18080-18099" @update:value="draft.allow_ports = $event; portsError = ''" />
          <template #extra>
            <span id="frp-allow-ports-help" :class="{ 'frp-field-error': portsError }" role="status">
              {{ portsError || '用换行、空格或逗号分隔多项。区间包含起始和结束端口。' }}
            </span>
          </template>
        </a-form-item>
      </section>

      <section class="frp-card" aria-labelledby="frp-auth-title">
        <h2 id="frp-auth-title">客户端认证</h2>
        <div v-if="settings?.auth_token_configured || settings?.auth_oidc_json_configured" class="frp-grid">
          <FrpSecretField v-for="field in frpCredentials.slice(0, 2).filter(field => configured(field))" :key="field.key"
            v-model="credentials[field.key]" :field="field" :configured="configured(field)"
            :disabled="disabled" @reveal="reveal(field)" />
          <a-form-item v-if="settings?.auth_oidc_json_configured" label="旧版 OIDC 主体（sub）" html-for="frp-oidc-subject">
            <a-input id="frp-oidc-subject" v-model:value="draft.auth_oidc_subject" autocomplete="off" spellcheck="false" />
          </a-form-item>
        </div>
        <div class="frp-grid">
          <a-form-item label="验证心跳（HeartBeats）" html-for="frp-auth-heartbeats">
            <Switch id="frp-auth-heartbeats" v-model:checked="draft.auth_heartbeats" :disabled="disabled" aria-label="验证心跳" />
          </a-form-item>
          <a-form-item label="验证新工作连接（NewWorkConns）" html-for="frp-auth-new-work">
            <Switch id="frp-auth-new-work" v-model:checked="draft.auth_new_work_conns" :disabled="disabled" aria-label="验证新工作连接" />
          </a-form-item>
        </div>
      </section>

      <section class="frp-card" aria-labelledby="frp-tls-title">
        <h2 id="frp-tls-title">TLS</h2>
        <a-form-item label="强制控制连接使用 TLS" html-for="frp-tls-force">
          <Switch id="frp-tls-force" v-model:checked="draft.tls_force" :disabled="disabled" aria-label="强制控制连接使用 TLS" />
        </a-form-item>
        <div class="frp-grid">
          <FrpSecretField v-for="field in frpCredentials.slice(2)" :key="field.key"
            v-model="credentials[field.key]" :field="field" :configured="configured(field)"
            :disabled="disabled" @reading="readingFile = $event" @reveal="reveal(field)" />
        </div>
        <a-button :disabled="disabled || editingCertificate" @click="openGeneration">生成服务端证书</a-button>
      </section>

      <a-alert v-if="error || conflict" type="error" show-icon role="alert"
        :message="conflict ? 'FRP 设置已被更新。重新加载将放弃当前草稿。' : error">
        <template v-if="conflict" #action>
          <a-button size="small" :disabled="busy" @click="load()">放弃草稿并重新加载</a-button>
        </template>
      </a-alert>
      <a-space wrap>
        <a-button type="primary" html-type="submit" :loading="saving" :disabled="disabled || !dirty">保存 FRP 设置</a-button>
      </a-space>
    </a-form>

    <FrpCredentialReveal v-if="revealing && settings" :field="revealing" :revision="settings.revision"
      @close="revealing = undefined" @conflict="conflict = true" />
    <CompatTlsCertificateDialog v-if="generationOpen" :busy="generating" :error="generationError"
      @generate="generateCertificate" @cancel="generationOpen = false" />
  </div>
</template>

<style scoped>
.frp-settings > form { display: grid; justify-items: start; gap: 16px; }
.frp-settings > form > .ant-alert, .frp-card { inline-size: 100%; }
.frp-card {
  min-inline-size: 0;
  padding: clamp(16px, 3vw, 24px);
  border: 1px solid var(--console-border);
  border-radius: 12px;
  background: var(--console-surface);
}
.frp-card h2 { margin: 0 0 16px; font-size: 16px; font-weight: 650; }
.frp-card-heading { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: flex-start; gap: 8px; }
.frp-card > .compat-runtime-status { margin-block-end: 16px; }
.frp-card p { margin: 0 0 16px; color: var(--console-muted); }
.frp-card :deep(.ant-form-item) { margin-block-end: 16px; min-inline-size: 0; }
.frp-card :deep(.ant-input-number) { inline-size: 100%; }
.frp-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 225px), 1fr)); gap: 0 16px; }
.frp-field-alert { margin-block-start: 6px; }
.frp-field-error { color: var(--console-danger, #cf1322); }
</style>
