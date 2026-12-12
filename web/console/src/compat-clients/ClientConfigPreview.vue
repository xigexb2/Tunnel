<!--
  从已保存的入口与凭据生成客户端配置，支持查看、复制与下载。
  创建时间：2026-12-11T22:35:41+08:00
  版本：0.0.1
  作者：xigexb
-->
<script setup lang="ts">
import { message } from 'ant-design-vue'
import { computed, nextTick, onScopeDispose, ref, watch } from 'vue'
import { validPort } from '../operations/mapping-editor/mapping-target'
import { validAddress } from '../security/source-rules'
import {
  revealFrpCompatSettings, revealNeutrinoCompatSettings,
  type FrpCompatSettings, type NeutrinoCompatSettings, type NeutrinoCredential,
} from './api'
import { frpSharesHttps, renderFrpcConfig, renderNeutrinoClientConfig, type FrpTransport } from './client-config'

/** 每个页签传入最近一次从服务端取得的配置摘要。 */
const props = defineProps<({ kind: 'frp'; settings: FrpCompatSettings }
  | { kind: 'neutrino'; settings: NeutrinoCompatSettings }) & { disabled?: boolean }>()

const isOpen = ref(false)
const loading = ref(false)
const error = ref('')
const revisionConflict = ref(false)
const host = ref('')
const port = ref<number | null>(null)
const frpTransport = ref<FrpTransport>('tcp')
const caFile = ref('')
const localHost = ref('127.0.0.1')
const localPort = ref<number | null>(22)
const remotePort = ref<number | null>(0)
const proxyProtocol = ref<'tcp' | 'udp'>('tcp')
const token = ref<string | null>(null)
const oidcClientId = ref('')
const oidcSecret = ref('')
const oidcAudience = ref('')
const oidcEndpoint = ref('')
const neutrinoTransport = ref<'plain' | 'tls'>('plain')
const credentials = ref<NeutrinoCredential[]>([])
const credentialIndex = ref(0)
const truststorePassword = ref('')
const preview = ref<HTMLTextAreaElement>()
const previewButton = ref<{ focus: () => void }>()
const closeButton = ref<{ focus: () => void }>()
const selectEscapes = new WeakSet<KeyboardEvent>()
let request: AbortController | undefined

/** 上游客户端在工作目录读取的文件名。 */
const filename = computed(() => props.kind === 'frp' ? 'frpc.toml' : 'app.yml')

/** 代理协议独立于 frpc 到网关的控制连接传输。 */
const proxyOptions = [{ value: 'tcp', label: 'TCP' }, { value: 'udp', label: 'UDP' }]

/** 仅显示已配置的 FRP 入口，共享 HTTPS 的控制入口不支持 WSS。 */
const frpOptions = computed(() => {
  if (props.kind !== 'frp') return []
  const options = [{ value: 'tcp', label: 'TCP' }, { value: 'websocket', label: 'WebSocket' }]
  if (!frpSharesHttps(props.settings)) options.push({ value: 'wss', label: 'WSS' })
  if (props.settings.kcp) options.push({ value: 'kcp', label: 'KCP' })
  if (props.settings.quic) options.push({ value: 'quic', label: 'QUIC' })
  return options
})

/** 与运行时一致，已配置 TLS 材料时默认使用 9656 端口。 */
const neutrinoTlsAddress = computed(() => {
  if (props.kind !== 'neutrino') return null
  const settings = props.settings
  return settings.tls_cert_pem_configured && settings.tls_key_pem_configured
    ? (settings.tls_listen ?? '0.0.0.0:9656') : null
})

/** 若已保存中微子 TLS 材料，允许在明文和 TLS 之间选择。 */
const neutrinoOptions = computed(() => [
  { value: 'plain', label: '明文 TCP' },
  ...(neutrinoTlsAddress.value ? [{ value: 'tls', label: 'TLS' }] : []),
])

/** 用提供端、客户端 ID 和凭据序号区分选项，完整 License Key 只显示在选中配置内。 */
const credentialOptions = computed(() => credentials.value.map((credential, index) => ({
  value: index,
  label: `${index + 1}. ${credential.provider_id} · ${credential.client_id || '自动分配客户端 ID'}`,
})))

/** 选中传输对应的已保存监听端口，导出时允许指定实际可达的端口。 */
const listenerPort = computed(() => {
  let listener: string | null
  if (props.kind === 'frp') {
    const transport = frpTransport.value
    listener = transport === 'kcp' || transport === 'quic' ? props.settings[transport] : props.settings.control
  } else {
    listener = neutrinoTransport.value === 'tls' ? neutrinoTlsAddress.value : props.settings.plain_listen
  }
  return listener ? Number(listener.slice(listener.lastIndexOf(':') + 1)) : null
})

/** 接受域名、IPv4 和带可选中括号的 IPv6，排除通配监听地址与 URL。 */
function clientHost(input: string) {
  const value = input.trim().replace(/^\[(.+)\]$/, '$1')
  if (!value || /[\s/?#@%\\]/u.test(value)) return ''
  if (value.includes(':')) return validAddress(value) && new URL(`http://[${value}]`).hostname !== '[::]' ? value : ''
  try {
    const normalized = new URL(`http://${value}`).hostname
    const valid = /^(?=.{1,253}\.?$)[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*\.?$/i
    return valid.test(normalized) && normalized !== '0.0.0.0' ? normalized : ''
  } catch {
    return ''
  }
}

/** frpc 要求与身份提供方交换凭据的令牌端点为绝对 HTTP 或 HTTPS 地址。 */
const oidcEndpointValid = computed(() => {
  const value = oidcEndpoint.value.trim()
  if (!/^https?:\/\//i.test(value)) return false
  try {
    return Boolean(new URL(value).hostname)
  } catch {
    return false
  }
})

/** 输入校验完成后才给出可复制和可下载的当前配置。 */
const contents = computed(() => {
  if (!isOpen.value || loading.value || error.value || revisionConflict.value) return ''
  const serverHost = clientHost(host.value)
  const serverPort = port.value ?? undefined
  if (!serverHost || !validPort(serverPort)) return ''
  if (props.kind === 'neutrino') {
    const credential = credentials.value[credentialIndex.value]
    return credential ? renderNeutrinoClientConfig({
      host: serverHost, port: serverPort, tls: neutrinoTransport.value === 'tls', truststorePassword: truststorePassword.value,
    }, credential) : ''
  }
  const proxyHost = clientHost(localHost.value)
  const proxyPort = localPort.value ?? undefined
  const requestedPort = remotePort.value ?? undefined
  if (!proxyHost || !validPort(proxyPort) || (requestedPort !== 0 && !validPort(requestedPort))) return ''
  if (!props.settings.auth_oidc_json_configured && token.value === null) return ''
  return renderFrpcConfig(props.settings, {
    host: serverHost, port: serverPort, transport: frpTransport.value, caFile: caFile.value.trim(),
    localHost: proxyHost, localPort: proxyPort, remotePort: requestedPort, proxyProtocol: proxyProtocol.value,
    oidc: {
      clientId: oidcClientId.value.trim(), clientSecret: oidcSecret.value,
      audience: oidcAudience.value.trim(), tokenEndpoint: oidcEndpoint.value.trim(),
    },
  }, token.value)
})

/** OIDC 样例可预览，填写官方客户端要求的两项字段后导出。 */
const canExport = computed(() => Boolean(contents.value && (
  props.kind !== 'frp' || !props.settings.auth_oidc_json_configured
  || (oidcClientId.value.trim() && oidcEndpointValid.value)
)))

/** 按需读取已保存的凭据，略过复位前或来自旧设置版本的响应。 */
async function loadCredentials() {
  request?.abort()
  const pending = new AbortController()
  request = pending
  error.value = ''
  revisionConflict.value = false
  loading.value = true
  try {
    const settings = props.settings
    if (props.kind === 'frp') {
      if (!props.settings.auth_token_configured && !props.settings.auth_oidc_json_configured) return
      const response = await revealFrpCompatSettings(pending.signal)
      if (pending.signal.aborted) return
      if (response.revision !== settings.revision) {
        revisionConflict.value = true
        return
      }
      token.value = response.auth_token
      if (response.auth_oidc_json) {
        const policy = JSON.parse(response.auth_oidc_json) as { audience?: unknown }
        if (typeof policy.audience === 'string') oidcAudience.value = policy.audience
      }
    } else if (props.settings.credentials_configured) {
      const response = await revealNeutrinoCompatSettings(pending.signal)
      if (pending.signal.aborted) return
      if (response.revision !== settings.revision) {
        revisionConflict.value = true
        return
      }
      credentials.value = response.credentials ?? []
    }
  } catch (reason) {
    if (!pending.signal.aborted) error.value = reason instanceof Error ? reason.message : '读取客户端凭据失败。'
  } finally {
    if (request === pending) loading.value = false
  }
}

/** 重试按钮会随加载状态移除，先将焦点移到弹窗内保留的按钮。 */
function retryCredentials() {
  closeButton.value?.focus()
  void loadCredentials()
}

/** 初始化本次导出的选项，沿用控制台主机名与已保存入口端口。 */
function openPreview() {
  host.value = clientHost(window.location.hostname)
  frpTransport.value = 'tcp'
  caFile.value = props.kind === 'frp' && props.settings.tls_cert_pem_configured ? './frp-ca.pem' : ''
  localHost.value = '127.0.0.1'
  localPort.value = 22
  remotePort.value = 0
  proxyProtocol.value = 'tcp'
  neutrinoTransport.value = neutrinoTlsAddress.value ? 'tls' : 'plain'
  port.value = listenerPort.value
  isOpen.value = true
  // 让取消操作在读取凭据及弹窗入场期间也可通过键盘触发。
  void nextTick(() => {
    if (isOpen.value) closeButton.value?.focus()
  })
  void loadCredentials()
}

/** 取消当前读取，关闭弹窗并移除预览持有的全部凭据与输入。 */
function closePreview() {
  isOpen.value = false
  request?.abort()
  request = undefined
  loading.value = false
  error.value = ''
  revisionConflict.value = false
  token.value = null
  credentials.value = []
  credentialIndex.value = 0
  oidcClientId.value = ''
  oidcSecret.value = ''
  oidcAudience.value = ''
  oidcEndpoint.value = ''
  truststorePassword.value = ''
}

/** 关闭动画结束后，把焦点还给预览入口。 */
function restoreFocus() {
  previewButton.value?.focus()
}

/** 切换入口时恢复该入口的端口，允许随后手动覆盖。 */
watch([listenerPort, frpTransport, neutrinoTransport], ([next]) => { port.value = next })
/** 保存或重载得到另一版设置时立即丢弃可能过期的凭据。 */
watch(() => props.settings.revision, closePreview)
onScopeDispose(closePreview)

/** 在下拉选项更新展开状态前，记录应由下拉框消费的 Escape。 */
function rememberSelectEscape(event: KeyboardEvent) {
  if (event.target instanceof Element && event.target.closest('[role="combobox"][aria-expanded="true"]')) {
    selectEscapes.add(event)
  }
}

/** 先让下拉框处理 Escape，再拦截冒泡，保留预览内容。 */
function consumeSelectEscape(event: KeyboardEvent) {
  if (selectEscapes.has(event)) event.stopPropagation()
}

/** 优先使用系统剪贴板，HTTP 控制台可从已选中的文本复制。 */
async function copyConfig() {
  if (!canExport.value) return
  const value = contents.value
  try {
    await navigator.clipboard.writeText(value)
    message.success('客户端配置已复制')
  } catch {
    if (!isOpen.value || contents.value !== value) return
    preview.value?.focus()
    preview.value?.select()
    try {
      if (document.execCommand('copy')) {
        message.success('客户端配置已复制')
        return
      }
    } catch {
      // 剪贴板不可用时保留选区，允许手动复制。
    }
    message.info('已选中配置，请使用系统复制快捷键。')
  }
}

/** 将当前预览保存为 UTF-8 文本文件并释放临时下载地址。 */
function downloadConfig() {
  if (!canExport.value) return
  const value = contents.value
  const url = URL.createObjectURL(new Blob([value], { type: 'text/plain;charset=utf-8' }))
  const link = document.createElement('a')
  link.href = url
  link.download = filename.value
  document.body.append(link)
  link.click()
  link.remove()
  window.setTimeout(() => URL.revokeObjectURL(url), 1000)
}
</script>

<template>
  <a-button ref="previewButton" html-type="button" :disabled="disabled" @click="openPreview">客户端配置预览</a-button>
  <a-modal :open="isOpen" :title="filename + ' 客户端配置预览'" :width="760" centered
    :after-close="restoreFocus" :focus-trigger-after-close="false"
    :body-style="{ maxBlockSize: 'min(72dvh, calc(100dvh - 164px))', overflowY: 'auto' }" @cancel="closePreview">
    <a-alert v-if="revisionConflict" type="error" message="设置已变更，请关闭预览并重新加载设置。" show-icon />
    <a-alert v-else-if="error" type="error" :message="error" show-icon>
      <template #action><a-button size="small" @click="retryCredentials">重试</a-button></template>
    </a-alert>
    <a-spin v-else-if="loading" aria-label="正在读取客户端凭据" />
    <a-alert v-else-if="kind === 'neutrino' && !credentials.length" type="info" show-icon message="请先保存至少一条中微子凭据。" />
    <a-alert v-else-if="kind === 'frp' && token === null && !settings.auth_oidc_json_configured"
      type="info" show-icon message="请先保存 FRP Token 或 OIDC 策略。" />
    <a-form v-else-if="isOpen" layout="vertical" autocomplete="off" :disabled="false">
      <div class="config-grid" @keydown.esc.capture="rememberSelectEscape" @keydown.esc="consumeSelectEscape">
        <a-form-item label="服务端地址（客户端可达）" :html-for="`${kind}-export-host`" required
          :validate-status="clientHost(host) ? undefined : 'error'" :help="clientHost(host) ? undefined : '请输入客户端可达的域名或 IP。'">
          <a-input :id="`${kind}-export-host`" v-model:value="host" placeholder="tunnel.example.com" spellcheck="false" />
        </a-form-item>
        <a-form-item label="连接端口" :html-for="`${kind}-export-port`" required>
          <a-input-number :id="`${kind}-export-port`" v-model:value="port" :min="1" :max="65535" :precision="0" />
        </a-form-item>
        <template v-if="kind === 'frp'">
          <a-form-item label="控制连接传输" html-for="frp-export-transport">
            <a-select id="frp-export-transport" v-model:value="frpTransport" :options="frpOptions" />
          </a-form-item>
          <a-form-item label="服务端信任证书路径（PEM）" html-for="frp-export-ca"
            extra="在 frpc 工作目录放置信任证书或填写其绝对路径。">
            <a-input id="frp-export-ca" v-model:value="caFile" placeholder="./frp-ca.pem" spellcheck="false" />
          </a-form-item>
          <template v-if="settings.auth_oidc_json_configured">
            <a-form-item label="OIDC 客户端 ID" html-for="frp-export-oidc-id" required>
              <a-input id="frp-export-oidc-id" v-model:value="oidcClientId" spellcheck="false" />
            </a-form-item>
            <a-form-item label="OIDC 客户端密钥" html-for="frp-export-oidc-secret">
              <a-input-password id="frp-export-oidc-secret" v-model:value="oidcSecret" autocomplete="new-password" />
            </a-form-item>
            <a-form-item label="OIDC 受众" html-for="frp-export-oidc-audience">
              <a-input id="frp-export-oidc-audience" v-model:value="oidcAudience" spellcheck="false" />
            </a-form-item>
            <a-form-item label="OIDC 令牌端点" html-for="frp-export-oidc-endpoint" required
              :validate-status="oidcEndpoint && !oidcEndpointValid ? 'error' : undefined"
              extra="填写身份提供方的 HTTP 或 HTTPS 令牌端点。">
              <a-input id="frp-export-oidc-endpoint" v-model:value="oidcEndpoint" placeholder="https://" spellcheck="false" />
            </a-form-item>
          </template>
          <a-form-item label="示例代理协议" html-for="frp-export-proxy-type">
            <a-select id="frp-export-proxy-type" v-model:value="proxyProtocol" :options="proxyOptions" />
          </a-form-item>
          <a-form-item label="业务端口" html-for="frp-export-remote-port" extra="0 由服务端从已授权的可用端口中分配。">
            <a-input-number id="frp-export-remote-port" v-model:value="remotePort" :min="0" :max="65535" :precision="0" />
          </a-form-item>
          <a-form-item label="本地服务地址" html-for="frp-export-local-host" required
            :validate-status="clientHost(localHost) ? undefined : 'error'" :help="clientHost(localHost) ? undefined : '请输入本地服务的域名或 IP。'">
            <a-input id="frp-export-local-host" v-model:value="localHost" spellcheck="false" />
          </a-form-item>
          <a-form-item label="本地服务端口" html-for="frp-export-local-port" required>
            <a-input-number id="frp-export-local-port" v-model:value="localPort" :min="1" :max="65535" :precision="0" />
          </a-form-item>
        </template>
        <template v-else>
          <a-form-item label="控制连接传输" html-for="neutrino-export-transport">
            <a-select id="neutrino-export-transport" v-model:value="neutrinoTransport" :options="neutrinoOptions" />
          </a-form-item>
          <a-form-item label="客户端凭据" html-for="neutrino-export-credential">
            <a-select id="neutrino-export-credential" v-model:value="credentialIndex" :options="credentialOptions" />
          </a-form-item>
          <a-form-item v-if="neutrinoTransport === 'tls'" class="config-full" label="JKS 信任库密码（可选）"
            html-for="neutrino-export-password" extra="留空时，启动客户端前设置 STORE_PASS 环境变量。">
            <a-input-password id="neutrino-export-password" v-model:value="truststorePassword" autocomplete="new-password" />
          </a-form-item>
        </template>
      </div>
      <textarea v-if="contents" ref="preview" class="ant-input config-preview" :value="contents" readonly rows="10"
        :aria-label="filename + ' 配置内容'" spellcheck="false" />
      <p v-if="contents && kind === 'neutrino'" class="config-launch">
        在配置文件所在目录启动客户端，TLS 连接还需将 <code>neutrino-trust.jks</code> 放在同一目录。
        <code>java -jar ./neutrino-proxy-client.jar --config="$PWD/app.yml"</code>
      </p>
    </a-form>
    <template #footer>
      <div class="config-actions">
        <a-button ref="closeButton" @click="closePreview">关闭</a-button>
        <a-button :disabled="!canExport" @click="copyConfig">复制配置</a-button>
        <a-button type="primary" :disabled="!canExport" @click="downloadConfig">下载 {{ filename }}</a-button>
      </div>
    </template>
  </a-modal>
</template>

<style scoped>
.config-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 255px), 1fr)); gap: 0 16px; }
.config-grid :deep(.ant-input-number) { inline-size: 100%; }
.config-full { grid-column: 1 / -1; }
.config-actions { display: flex; justify-content: flex-end; flex-wrap: wrap; gap: 8px; }
.config-preview { inline-size: 100%; font-family: ui-monospace, SFMono-Regular, Consolas, monospace; }
.config-launch { margin: 8px 0 0; color: var(--console-muted); overflow-wrap: anywhere; }
.config-launch > code:last-child { display: block; }
</style>
