<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import { Checkbox } from 'ant-design-vue'
import { ApiError } from '../../../api'
import BusinessDrawer from '../../../layout/BusinessDrawer.vue'
import { saveMqttRelay, securityOptions, type MqttRelay, type MqttRelayCredential, type MqttRelayInput } from './api'
import MqttTlsIdentityFields from './MqttTlsIdentityFields.vue'
import { brokerTlsIdentity, newTlsIdentity, type TlsIdentityDraft } from './tls-identity'

const props = defineProps<{ relay?: MqttRelay; readonly?: boolean }>()
const emit = defineEmits<{ close: []; saved: [relay: MqttRelay] }>()
const relay = props.relay
const originalSecurity = relay?.security ?? 'pqc'
const busy = ref(false)
const error = ref('')
const request = new AbortController()
onBeforeUnmount(() => request.abort())

let nextCredentialKey = 0
const draft = ref({
  label: relay?.label ?? '',
  host: relay?.host ?? '',
  port: relay?.port ?? 8883,
  security: originalSecurity,
  namespace: relay?.namespace ?? '',
  server_name: relay?.server_name ?? '',
  enabled: relay?.enabled ?? true,
  allow_shared: relay?.allow_shared ?? false,
  caMode: relay?.has_ca ? 'keep' : originalSecurity === 'tls' ? 'public' : 'custom',
  ca: '',
  username: relay?.server.username ?? '',
  password: '',
  tls: newTlsIdentity(),
  clients: relay?.clients.map(row => ({
    key: nextCredentialKey++, ref: row.ref, username: row.username, password: '', tls: newTlsIdentity(),
  })) ?? [],
})
const encrypted = computed(() => draft.value.security !== 'plain')
const pqc = computed(() => draft.value.security === 'pqc')
const sameSecurity = computed(() => originalSecurity === draft.value.security)
const keepCa = computed(() => sameSecurity.value && Boolean(relay?.has_ca))

// 切换连接方式会改变证书要求，清除未提交的材料。只自动替换默认端口。
watch(() => draft.value.security, (next, previous) => {
  const value = draft.value
  if (value.port === (previous === 'plain' ? 1883 : 8883)) value.port = next === 'plain' ? 1883 : 8883
  value.caMode = keepCa.value ? 'keep' : next === 'tls' ? 'public' : 'custom'
  value.ca = ''
  value.tls = newTlsIdentity()
  for (const client of value.clients) client.tls = newTlsIdentity()
  error.value = ''
})
watch(() => draft.value.caMode, () => { draft.value.ca = '' })

function tlsDraft({ mode, certificate, key }: TlsIdentityDraft) {
  return mode === 'replace' ? [mode, certificate.trim(), key.trim()] : mode
}

function draftKey() {
  const value = draft.value
  return JSON.stringify({
    label: value.label.trim(), host: value.host.trim().replace(/^\[(.+)\]$/, '$1'), port: value.port,
    namespace: value.namespace.trim(), serverName: value.server_name.trim().replace(/^\[(.+)\]$/, '$1'),
    enabled: value.enabled, allowShared: value.allow_shared, security: value.security,
    caMode: value.caMode, ca: value.caMode === 'custom' ? value.ca.trim() : '',
    username: value.username.trim(), password: value.password, tls: tlsDraft(value.tls),
    clients: value.clients.map(row => [row.ref.trim(), row.username.trim(), row.password, tlsDraft(row.tls)]),
  })
}
const initial = draftKey()
const dirty = computed(() => !props.readonly && draftKey() !== initial)
const disabled = computed(() => Boolean(props.readonly || busy.value))
const title = computed(() => props.readonly ? '查看 MQTT 中继' : relay ? '编辑 MQTT 中继' : '添加 MQTT 中继')
const caOptions = computed(() => [
  ...(keepCa.value ? [{ label: '保留已配置的 CA', value: 'keep' }] : []),
  ...(!pqc.value ? [{ label: '公共根证书', value: 'public' }] : []),
  { label: keepCa.value ? '替换 CA 证书' : '私有 CA 证书', value: 'custom' },
])
const keepServerPassword = computed(() => keepsPassword(draft.value.username, relay?.server))

function addCredential() {
  draft.value.clients.push({ key: nextCredentialKey++, ref: '', username: '', password: '', tls: newTlsIdentity() })
}

function payload(): MqttRelayInput {
  const value = draft.value
  const label = value.label.trim()
  const host = value.host.trim().replace(/^\[(.+)\]$/, '$1')
  const namespace = value.namespace.trim()
  const serverName = value.server_name.trim().replace(/^\[(.+)\]$/, '$1')
  const username = value.username.trim()
  if (!label) throw new Error('请输入中继名称')
  if ([...label].length > 60 || /\p{Cc}/u.test(label)) throw new Error('中继名称须为 1 至 60 个字符，且不能包含控制字符')
  if (!host || /[\s/@?#]/u.test(host)) throw new Error('请输入 Broker 域名或 IP 地址')
  if (!Number.isInteger(value.port) || value.port < 1 || value.port > 65535) throw new Error('请输入有效的 Broker 端口')
  if (!/^[A-Za-z0-9_-]{1,80}$/.test(namespace)) throw new Error('主题命名空间须为 1 至 80 位字母、数字、短横线或下划线')
  if (!serverName || /[\s/@?#]/u.test(serverName)) throw new Error('请输入 Tunnel 服务端证书中的域名或 IP 地址')
  validateCredential(username, value.password, keepServerPassword.value, '服务端认证')

  const refs = new Set<string>()
  const clients = value.clients.map((row, index) => {
    const ref = row.ref.trim()
    const username = row.username.trim()
    const name = `第 ${index + 1} 条客户端凭据`
    if (!/^[a-z0-9_-]{1,80}$/.test(ref)) throw new Error(`${name}的标识须使用小写字母、数字、短横线或下划线`)
    if (refs.has(ref)) throw new Error(`${name}的标识已使用`)
    refs.add(ref)
    validateCredential(username, row.password, keepClientPassword(row), name)
    return { ref, username, password: row.password || undefined,
      tls_identity: encrypted.value ? brokerTlsIdentity(row.tls, name) : undefined }
  })

  const ca = encrypted.value && value.caMode === 'custom' ? value.ca.trim() : ''
  if (pqc.value && value.enabled && !ca && !(value.caMode === 'keep' && keepCa.value)) {
    throw new Error('启用 MQTT 中继须填写 ML-DSA-87 Broker CA 证书')
  }
  if (value.security === 'tls' && value.caMode === 'custom' && !ca) throw new Error('请填写私有 CA 证书或选择公共根证书')
  if (ca && !ca.startsWith('-----BEGIN CERTIFICATE-----')) throw new Error('请输入 PEM 格式的 Broker CA 证书')
  if (new TextEncoder().encode(ca).byteLength > 128 * 1024) throw new Error('Broker CA 证书不能超过 128 KiB')
  return {
    label, host, port: value.port, namespace, server_name: serverName,
    security: value.security, enabled: value.enabled, allow_shared: value.allow_shared,
    ca_pem: ca || (encrypted.value && keepCa.value && value.caMode !== 'keep' ? null : undefined),
    server: { username, password: value.password || undefined,
      tls_identity: encrypted.value ? brokerTlsIdentity(value.tls, '服务端认证') : undefined },
    clients,
  }
}

function keepsPassword(username: string, saved?: MqttRelayCredential) {
  return Boolean(saved?.has_password && saved.username === username.trim())
}

function keepClientPassword(client: { ref: string; username: string }) {
  return keepsPassword(client.username, relay?.clients.find(row => row.ref === client.ref.trim()))
}

function validateCredential(username: string, password: string, keepPassword: boolean, name: string) {
  if (!username) throw new Error(`请输入${name}的用户名`)
  const encoder = new TextEncoder()
  if (encoder.encode(username).byteLength > 256 || /\p{Cc}/u.test(username)) {
    throw new Error(`${name}的用户名不能超过 256 字节或包含控制字符`)
  }
  if (!password && !keepPassword) throw new Error(`请输入${name}的密码。更换用户名时需填写新账号的密码。`)
  if (!password) return
  const bytes = encoder.encode(password).byteLength
  if (bytes > 1024 || /\p{Cc}/u.test(password)) throw new Error(`${name}的密码须为 1 至 1024 字节，且不能包含控制字符`)
}

async function save() {
  if (disabled.value) return
  error.value = ''
  let input: MqttRelayInput
  try {
    input = payload()
  } catch (reason) {
    error.value = reason instanceof Error ? reason.message : '请检查表单'
    return
  }
  busy.value = true
  try {
    const saved = await saveMqttRelay(input, relay?.id, request.signal)
    if (!request.signal.aborted) emit('saved', saved)
  } catch (reason) {
    if (!request.signal.aborted) error.value = reason instanceof ApiError ? reason.message : '保存 MQTT 中继失败'
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <BusinessDrawer :title="title" :busy="busy" :dirty="dirty" @close="emit('close')">
    <a-alert v-if="error" type="error" show-icon :message="error" />
    <a-form :model="draft" layout="vertical" :disabled="disabled" @finish="save">
      <a-form-item label="名称" required>
        <a-input v-model:value="draft.label" aria-label="中继名称" :maxlength="120" />
      </a-form-item>
      <a-form-item label="Broker 连接方式" required extra="仅控制与 Broker 的连接。隧道内的业务数据始终使用 PQC TLS 加密。">
        <a-select v-model:value="draft.security" aria-label="Broker 连接方式" :options="securityOptions" />
      </a-form-item>
      <div class="editor-columns">
        <a-form-item label="Broker 地址" required>
          <a-input v-model:value="draft.host" aria-label="Broker 地址" placeholder="broker.example.com" :maxlength="253" />
        </a-form-item>
        <a-form-item label="Broker 端口" required>
          <a-input-number v-model:value="draft.port" aria-label="Broker 端口" :min="1" :max="65535" :precision="0" />
        </a-form-item>
      </div>
      <a-form-item label="主题命名空间" required extra="填写该 Broker 分配给中继的主题前缀。">
        <a-input v-model:value="draft.namespace" aria-label="主题命名空间" placeholder="tunnel-prod" :maxlength="80" />
      </a-form-item>
      <a-form-item label="Tunnel TLS 服务名" required extra="填 Tunnel 服务端证书中的域名或 IP 地址。">
        <a-input v-model:value="draft.server_name" aria-label="Tunnel TLS 服务名" :maxlength="253" />
      </a-form-item>
      <a-form-item v-if="encrypted && !readonly && caOptions.length > 1" label="Broker CA 信任来源">
        <a-select v-model:value="draft.caMode" aria-label="Broker CA 信任来源" :options="caOptions" />
      </a-form-item>
      <a-form-item v-if="encrypted && !readonly && draft.caMode === 'custom'" :label="pqc ? 'ML-DSA-87 Broker CA 证书' : 'Broker 私有 CA 证书'"
        :required="!pqc || draft.enabled" :extra="pqc ? 'Broker 须支持 TLS 1.3、ML-KEM-1024 和 AES-256-GCM。' : '填写签发 Broker 证书的私有根证书。'">
        <a-textarea v-model:value="draft.ca" aria-label="Broker CA 证书" :rows="5" :maxlength="131072"
          :spellcheck="false" placeholder="粘贴 PEM 格式的 CA 证书" />
      </a-form-item>
      <p v-if="readonly && encrypted" class="editor-muted">{{ relay?.has_ca ? '已配置 Broker CA' : pqc ? '缺少 ML-DSA-87 Broker CA' : '使用公共根证书' }}</p>

      <h3>服务端认证</h3>
      <div class="editor-columns credential-columns">
        <a-form-item label="Broker 用户名" required>
          <a-input v-model:value="draft.username" aria-label="服务端 Broker 用户名" autocomplete="off" :maxlength="256" />
        </a-form-item>
        <a-form-item v-if="!readonly" label="Broker 密码" :required="!keepServerPassword">
          <a-input-password v-model:value="draft.password" aria-label="服务端 Broker 密码" autocomplete="new-password"
            :maxlength="1024" :placeholder="keepServerPassword ? '留空保留已保存的密码' : undefined" />
        </a-form-item>
      </div>
      <MqttTlsIdentityFields v-if="encrypted" v-model="draft.tls" label="服务端认证" :pqc="pqc" :stored="sameSecurity && relay?.server.has_tls_identity"
        :readonly="readonly" />
      <a-form-item>
        <Checkbox v-model:checked="draft.allow_shared">允许客户端共用服务端认证</Checkbox>
      </a-form-item>

      <div class="editor-heading">
        <h3>独立客户端凭据</h3>
        <a-button v-if="!readonly" :disabled="disabled || draft.clients.length >= 32" @click="addCredential">添加凭据</a-button>
      </div>
      <p v-if="!draft.clients.length" class="editor-muted">暂无独立客户端凭据</p>
      <div v-for="(client, index) in draft.clients" :key="client.key" class="client-credential">
        <div class="editor-heading">
          <strong>客户端凭据 {{ index + 1 }}</strong>
          <a-button v-if="!readonly" type="text" danger :disabled="disabled"
            :aria-label="`移除第 ${index + 1} 条凭据`" @click="draft.clients.splice(index, 1)">移除</a-button>
        </div>
        <div class="editor-columns credential-columns">
          <a-form-item label="凭据标识" required>
            <a-input v-model:value="client.ref" :aria-label="`第 ${index + 1} 条客户端凭据标识`" :maxlength="80" />
          </a-form-item>
          <a-form-item label="Broker 用户名" required>
            <a-input v-model:value="client.username" :aria-label="`第 ${index + 1} 条 Broker 用户名`" autocomplete="off" :maxlength="256" />
          </a-form-item>
        </div>
        <a-form-item v-if="!readonly" label="Broker 密码" :required="!keepClientPassword(client)">
          <a-input-password v-model:value="client.password" :aria-label="`第 ${index + 1} 条 Broker 密码`" autocomplete="new-password"
            :maxlength="1024" :placeholder="keepClientPassword(client) ? '留空保留已保存的密码' : undefined" />
        </a-form-item>
        <MqttTlsIdentityFields v-if="encrypted" v-model="client.tls" :label="`第 ${index + 1} 条客户端凭据`" :pqc="pqc"
          :stored="sameSecurity && relay?.clients.find(row => row.ref === client.ref.trim())?.has_tls_identity" :readonly="readonly" />
      </div>
      <a-form-item class="enabled-field">
        <Checkbox v-model:checked="draft.enabled">启用 MQTT 中继</Checkbox>
      </a-form-item>
    </a-form>
    <template #footer="{ requestClose }">
      <a-button :disabled="busy" @click="requestClose">{{ readonly ? '关闭' : '取消' }}</a-button>
      <a-button v-if="!readonly" type="primary" :loading="busy" @click="save">{{ relay ? '保存' : '添加' }}</a-button>
    </template>
  </BusinessDrawer>
</template>

<style scoped>
.editor-columns { display: grid; grid-template-columns: minmax(0, 2fr) minmax(0, 1fr); gap: 12px; }
.credential-columns { grid-template-columns: repeat(2, minmax(0, 1fr)); }
.editor-columns :deep(.ant-input-number) { inline-size: 100%; }
.editor-heading { display: flex; align-items: center; justify-content: space-between; gap: 8px; margin-block-end: 12px; }
.editor-heading h3 { margin: 0; }
.editor-muted { color: var(--console-muted); }
.client-credential { margin-block-end: 12px; padding: 12px; border: 1px solid var(--console-border); border-radius: 8px; }
.client-credential :deep(.ant-form-item:last-child) { margin-block-end: 0; }
.enabled-field { margin-block-start: 16px; }
@media (max-width: 560px) { .editor-columns { grid-template-columns: minmax(0, 1fr); gap: 0; } }
</style>
