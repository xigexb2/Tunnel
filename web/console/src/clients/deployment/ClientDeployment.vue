<!--
  预览、复制和下载当前客户端的配置及证书部署包。
  author: xigexb
  data: 2026-12-12T13:36:03+08:00
  since: 0.0.2
-->
<script setup lang="ts">
import { message } from 'ant-design-vue'
import { computed, nextTick, onMounted, onScopeDispose, ref, useId, watch } from 'vue'
import { ApiError } from '../../api'
import { deploymentApi, maskedConfiguration, saveAttachment } from './api'
import type { ClientKind, DeploymentDraft, DeploymentOptions, DeploymentPreview, DeploymentProxy, FrpTransport } from './api'
import FrpInstanceCertificate from './FrpInstanceCertificate.vue'
import FrpProxyFields from './FrpProxyFields.vue'

const props = defineProps<{ clientId: string; clientType: ClientKind; canManage: boolean; mqtt?: boolean }>()
const emit = defineEmits<{ mqttCertificate: [] }>()
const id = useId()
const client = computed(() => deploymentApi(props.clientId))
const options = ref<DeploymentOptions>()
const preview = ref<DeploymentPreview>()
const host = ref('')
const port = ref<number | null>(null)
const webPort = ref<number | null>(null)
const legacy = ref(-1)
const transport = ref<FrpTransport>('tcp')
const tlsMode = ref<'tls' | 'plain'>('tls')
const proxies = ref<DeploymentProxy[]>([])
const showSecrets = ref(false)
const password = ref('')
const secretFile = ref<string | null>()
const busy = ref(false)
const error = ref('')
const downloadError = ref('')
const textField = ref<HTMLTextAreaElement>()
const certificatePanel = ref<InstanceType<typeof FrpInstanceCertificate>>()
const lifetime = new AbortController()
let active: AbortController | undefined

const kind = computed(() => legacy.value >= 0 ? 'neutrino' : props.clientType)
const kindLabel = { native: '原生客户端', frp: 'FRP 客户端', neutrino: '中微子穿透客户端' }
const profiles = computed(() => [
  { label: kindLabel[props.clientType], value: -1 },
  ...(options.value?.legacy_neutrino ?? []).map(item => ({
    label: '已有中微子绑定 · ' + (item.client_id || '自动分配 ID') + ' (' + (item.index + 1) + ')',
    value: item.index,
  })),
])
const transportNames = { tcp: 'TCP / TLS', websocket: 'WebSocket', wss: 'WSS', kcp: 'KCP', quic: 'QUIC' }
const transports = computed(() => (options.value?.frp_transports ?? []).map(value => ({ value, label: transportNames[value] })))
const tlsModes = computed(() => [
  ...(options.value?.neutrino_tls ? [{ value: 'tls', label: 'TLS' }] : []),
  ...(options.value?.neutrino_plain ? [{ value: 'plain', label: '明文 TCP' }] : []),
])
const unavailable = computed(() => (kind.value === 'frp' && !transports.value.length)
  || (kind.value === 'neutrino' && !tlsModes.value.length))
const files = computed(() => preview.value?.files.filter(file => file !== preview.value?.filename) ?? [])
const displayed = computed(() => showSecrets.value ? preview.value?.config : maskedConfiguration(preview.value?.config ?? ''))
const draft = computed<DeploymentDraft>(() => ({
  host: host.value.trim() || undefined,
  port: port.value ?? undefined,
  web_port: kind.value === 'native' ? webPort.value ?? undefined : undefined,
  transport: kind.value === 'frp' ? transport.value : undefined,
  proxies: kind.value === 'frp' ? proxies.value : undefined,
  tls: kind.value === 'neutrino' ? tlsMode.value === 'tls' : undefined,
  legacy_index: legacy.value < 0 ? undefined : legacy.value,
  revision: kind.value === 'neutrino' ? options.value?.neutrino_revision : undefined,
}))

/** 编辑参数或切换实例时取消旧请求，立即清除已读取的秘密。 */
function clearPreview() {
  active?.abort()
  active = undefined
  busy.value = false
  preview.value = undefined
  showSecrets.value = false
  password.value = ''
  secretFile.value = undefined
  downloadError.value = ''
  error.value = ''
}

watch(draft, clearPreview, { deep: true, flush: 'sync' })
watch([kind, transport, tlsMode], () => { port.value = null })

/** 只加载公开选项，部署密钥在用户发起预览时读取。 */
async function load() {
  clearPreview()
  options.value = undefined
  legacy.value = -1
  busy.value = true
  try {
    const result = await client.value.options(lifetime.signal)
    if (lifetime.signal.aborted) return
    options.value = result
    tlsMode.value = result.neutrino_tls ? 'tls' : 'plain'
    transport.value = result.frp_transports[0] ?? 'tcp'
  } catch (reason) {
    if (!lifetime.signal.aborted) error.value = reason instanceof Error ? reason.message : '读取部署选项失败'
  } finally {
    busy.value = false
  }
}

/** 生成当前表单对应的配置；过期响应不能覆盖较新的输入。 */
async function generate() {
  if (busy.value || !options.value || unavailable.value) return
  clearPreview()
  if (kind.value === 'frp' && proxies.value.some(proxy =>
    !proxy.name.trim() || !proxy.local_host.trim() || !proxy.local_port || proxy.remote_port === null)) {
    error.value = '请填全代理名称、目标主机、目标端口和对外端口'
    return
  }
  const current = new AbortController()
  active = current
  busy.value = true
  try {
    const result = await client.value.preview(draft.value, current.signal)
    if (!current.signal.aborted) preview.value = result
  } catch (reason) {
    if (!current.signal.aborted) error.value = reason instanceof Error ? reason.message : '生成配置失败'
  } finally {
    if (active === current) { active = undefined; busy.value = false }
  }
}

/** 复制完整配置；浏览器未提供剪贴板权限时选中完整文本。 */
async function copyConfig() {
  const current = preview.value
  if (!current) return
  try {
    await navigator.clipboard.writeText(current.config)
    if (preview.value === current) message.success('已复制完整配置')
  } catch {
    if (preview.value !== current) return
    showSecrets.value = true
    await nextTick()
    textField.value?.focus()
    textField.value?.select()
    message.info('请复制已选中的完整配置')
  }
}

/** 密码仅在当前下载请求期间保留。 */
function closePassword() {
  secretFile.value = undefined
  password.value = ''
  downloadError.value = ''
}

/** 下载单个附件或部署包，只有包含 JKS 时才需要设置密码。 */
async function download(file?: string, jksPassword?: string) {
  if (busy.value || !preview.value) return
  const needsPassword = kind.value === 'neutrino' && tlsMode.value === 'tls'
    && (!file || file.endsWith('.jks'))
  if (needsPassword && !jksPassword) {
    secretFile.value = file ?? null
    return
  }
  const current = new AbortController()
  active = current
  busy.value = true
  error.value = ''
  downloadError.value = ''
  try {
    const blob = await client.value.download(draft.value, file, jksPassword, current.signal)
    current.signal.throwIfAborted()
    saveAttachment(blob, file ?? (kind.value + '-' + props.clientId + '.zip'))
    closePassword()
    // 首次获取实例证书会触发签发，及时显示实际生效的指纹。
    if (kind.value === 'frp' && (!file || file === 'frpc-cert.pem' || file === 'frpc-key.pem')) {
      await certificatePanel.value?.inspect()
    }
  } catch (reason) {
    if (current.signal.aborted) return
    const detail = reason instanceof Error ? reason.message : '下载文件失败'
    // 设置或证书已变更，关闭密码框并撤下过期的预览和下载入口。
    if (reason instanceof ApiError && reason.status === 409) {
      clearPreview()
      options.value = undefined
      error.value = detail
    } else if (secretFile.value !== undefined) downloadError.value = detail
    else error.value = detail
  } finally {
    if (active === current) { active = undefined; busy.value = false }
  }
}

onMounted(load)
onScopeDispose(() => { lifetime.abort(); clearPreview() })
</script>

<template>
  <section class="deployment" aria-label="客户端配置与证书">
    <a-alert v-if="error" type="error" show-icon :message="error">
      <template #action><a-button size="small" :loading="busy" @click="load">刷新入口</a-button></template>
    </a-alert>
    <a-spin v-if="!options && busy" />
    <template v-if="options">
      <a-form layout="vertical" class="form">
        <div class="fields">
          <a-form-item v-if="profiles.length > 1" label="配置类型" :html-for="id + '-profile'">
            <a-select :id="id + '-profile'" v-model:value="legacy" :options="profiles" />
          </a-form-item>
          <a-form-item v-if="!mqtt || kind !== 'native'" label="网关域名或 IP" :html-for="id + '-host'">
            <a-input :id="id + '-host'" v-model:value="host" :placeholder="options.host" :maxlength="253" />
          </a-form-item>
          <a-form-item v-if="!mqtt || kind !== 'native'" label="对外接入端口" :html-for="id + '-port'">
            <a-input-number :id="id + '-port'" v-model:value="port" :min="1" :max="65535" :precision="0" placeholder="使用入口配置" />
          </a-form-item>
          <a-form-item v-if="kind === 'native' && !mqtt" label="HTTP/3 领证端口" :html-for="id + '-web-port'">
            <a-input-number :id="id + '-web-port'" v-model:value="webPort" :min="1" :max="65535" :precision="0"
              :placeholder="String(options.web_port)" />
          </a-form-item>
          <a-form-item v-if="kind === 'frp'" label="接入传输" :html-for="id + '-transport'">
            <a-select :id="id + '-transport'" v-model:value="transport" :options="transports" :disabled="!transports.length" />
          </a-form-item>
          <a-form-item v-if="kind === 'neutrino'" label="接入方式" :html-for="id + '-tls'">
            <a-select :id="id + '-tls'" v-model:value="tlsMode" :options="tlsModes" :disabled="!tlsModes.length" />
          </a-form-item>
        </div>
        <FrpProxyFields v-if="kind === 'frp'" v-model="proxies" />
      </a-form>
      <a-alert v-if="unavailable" type="warning" show-icon message="当前协议没有启用的接入方式，请检查系统兼容客户端设置。" />
      <a-alert v-if="kind === 'native' && !mqtt" type="info" show-icon
        message="原生客户端部署包只包含公开的 root.pem。客户端启动后会使用配置中的登记密钥通过 HTTP/3 自动申请设备证书，并将身份保存在 data/ 中。"
        description="如果需要预签发证书文件，请在“原生证书轮换”页下载客户端证书 ZIP。请勿把服务端 root.key 放到客户端。" />
      <a-space v-if="mqtt && kind === 'native'" wrap>
        <span>部署包沿用所选中继的 Broker 连接方式。隧道内的业务数据始终使用 PQC TLS 加密。</span>
        <a-button type="primary" @click="emit('mqttCertificate')">打开 MQTT 证书部署包</a-button>
      </a-space>
      <a-space v-else wrap>
        <a-button type="primary" :loading="busy && !preview" :disabled="busy || unavailable" @click="generate">预览配置</a-button>
        <template v-if="preview">
          <a-button :disabled="busy" @click="copyConfig">复制完整配置</a-button>
          <a-button :disabled="busy" @click="download(preview.filename)">下载配置</a-button>
          <a-button :disabled="busy" @click="download()">下载部署包</a-button>
        </template>
      </a-space>
      <template v-if="preview">
        <div class="preview-heading">
          <label :for="id + '-configuration'">{{ preview.filename }}</label>
          <a-button size="small" :aria-pressed="showSecrets" @click="showSecrets = !showSecrets">
            {{ showSecrets ? '隐藏密钥' : '显示密钥' }}
          </a-button>
        </div>
        <textarea :id="id + '-configuration'" ref="textField" class="configuration" :value="displayed" readonly spellcheck="false" rows="12" />
        <div v-if="files.length" class="materials">
          <strong>配套文件</strong>
          <a-space wrap><a-button v-for="file in files" :key="file" :disabled="busy"
            :aria-label="'下载 ' + file" @click="download(file)">{{ file }}</a-button></a-space>
        </div>
      </template>
      <!-- 权限变化时卸载旧弹窗，释放已选择的证书与私钥文件。 -->
      <FrpInstanceCertificate v-if="kind === 'frp'" :key="canManage ? 'edit' : 'read'" ref="certificatePanel" :client-id="clientId"
        :can-manage="canManage" @changed="clearPreview" />
    </template>
    <a-modal v-if="secretFile !== undefined" :open="true" title="设置 JKS 信任库密码"
      :closable="!busy" :keyboard="!busy" :confirm-loading="busy" ok-text="下载" cancel-text="取消"
      :ok-button-props="{ disabled: !password }" :cancel-button-props="{ disabled: busy }"
      @cancel="closePassword" @ok="download(secretFile ?? undefined, password)">
      <a-alert v-if="downloadError" type="error" show-icon :message="downloadError" />
      <a-form layout="vertical">
        <a-form-item label="JKS 密码" :html-for="id + '-password'" extra="启动客户端时，将 STORE_PASS 环境变量设为此密码。">
          <a-input-password :id="id + '-password'" v-model:value="password" autocomplete="new-password" :maxlength="1024" :disabled="busy" />
        </a-form-item>
      </a-form>
    </a-modal>
  </section>
</template>

<style scoped>
.deployment { display: grid; gap: 14px; }
.fields { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(175px, 100%), 1fr)); gap: 12px; }
.fields :deep(.ant-form-item) { margin-bottom: 6px; }
.fields :deep(.ant-input-number) { width: 100%; }
.preview-heading { display: flex; align-items: center; gap: 10px; }
.preview-heading label { font-weight: 600; }
.configuration {
  width: 100%; resize: vertical; padding: 10px 12px; overflow: auto;
  font-family: monospace; white-space: pre; color: var(--console-text); background: var(--console-surface-muted);
  border: 1px solid var(--console-border); border-radius: 6px;
}
.materials { display: grid; gap: 8px; }
</style>
