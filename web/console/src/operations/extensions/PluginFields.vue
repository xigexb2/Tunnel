<!--
  业务插件表单。按插件协议展示必要字段，确认时只取当前类型的配置。
  创建时间：2026-12-15T22:42:56+08:00
  版本：0.0.3
  作者：xigexb
-->
<script setup lang="ts">
import { computed, reactive, ref, useId } from 'vue'
import { Switch as ASwitch } from 'ant-design-vue'
import { listenersOverlap } from './extension-address'
import { pluginLabels, type Plugin, type PluginType } from './model'
import KeyValueRows from './KeyValueRows.vue'

const props = defineProps<{ source?: Plugin; listeners: string[]; readonly: boolean; disabled: boolean }>()
const id = useId()
const types = Object.keys(pluginLabels) as PluginType[]
const options = types.map(value => ({ value, label: pluginLabels[value] + ' · ' + value }))
/** 随类型解释数据的实际走向，避免将插件的专用 TLS 与公网证书混用。 */
const help: Record<PluginType, string> = {
  static_file: '把客户端目录发布成只读 HTTP 站点，支持首页、目录浏览和密码访问。',
  unix_domain_socket: '将 TCP 流转到本机已有的 Unix 流套接字，适用于 Linux 和 macOS。',
  http_proxy: '通过 HTTP 代理访问指定目标，支持普通 HTTP 请求和 CONNECT。',
  socks5: '按白名单转发 TCP 连接，需要时再开放回连或 UDP 关联。',
  http2http: '接收 HTTP 请求，改写 Host 和请求头后转到固定的 HTTP 服务。',
  http2https: '接收 HTTP 请求，校验上游的证书和域名后通过 HTTPS 转发。',
  https2http: '在本机终止 HTTPS，将请求转发给 HTTP 应用。',
  https2https: '在本机终止 HTTPS，再通过独立的 HTTPS 连接访问上游。',
  tls2raw: '在本机终止 TLS，把解密后的原始字节流发送给指定 TCP 服务。',
}
const targets = ref<InstanceType<typeof KeyValueRows>>()
const headers = ref<InstanceType<typeof KeyValueRows>>()
const form = reactive<Plugin>(props.source ? { ...props.source } : { type: 'static_file', listen: suggest('static_file') })
const initial = JSON.stringify(form)
const dirty = computed(() => JSON.stringify(form) !== initial || !!targets.value?.dirty || !!headers.value?.dirty)
const disabled = computed(() => props.disabled || props.readonly)
const proxy = computed(() => form.type === 'socks5' || form.type === 'http_proxy')
const reverse = computed(() => form.type.startsWith('http') && !proxy.value)
const secureEntry = computed(() => form.type.startsWith('https2') || form.type === 'tls2raw')
const secureOrigin = computed(() => form.type.endsWith('2https'))

/** 依次避开当前草稿内已分配的监听，实际绑定结果以客户端确认为准。 */
function suggest(type: PluginType) {
  let port = 18090 + types.indexOf(type)
  while (props.listeners.some(item => listenersOverlap(item, '0.0.0.0:' + port))) port++
  return '0.0.0.0:' + port
}

/** 自动填写仅用于新增条目，用户自定义的监听地址保持不变。 */
function selectType(type: PluginType) {
  if (!props.source && form.listen === suggest(form.type)) form.listen = suggest(type)
  form.type = type
}

/** 只提交当前分支字段，切换类型时未确认的输入留在弹窗中供切回使用。 */
function read(): Plugin {
  const result: Plugin = { type: form.type, listen: form.listen.trim() }
  if (form.type === 'static_file') {
    result.local_path = form.local_path?.trim() ?? ''
    if (form.strip_prefix != null) result.strip_prefix = form.strip_prefix
    if (form.directory_listing != null) result.directory_listing = form.directory_listing
  }
  if (form.type === 'static_file' || form.type === 'http_proxy') {
    if (form.http_user) result.http_user = form.http_user
    if (form.http_password_file) result.http_password_file = form.http_password_file.trim()
  }
  if (form.type === 'unix_domain_socket') result.unix_path = form.unix_path?.trim() ?? ''
  if (form.type === 'socks5') {
    result.username = form.username ?? ''
    result.password_file = form.password_file?.trim() ?? ''
    if (form.allow_bind != null) result.allow_bind = form.allow_bind
    if (form.allow_udp != null) result.allow_udp = form.allow_udp
  }
  if (proxy.value) result.allowed_targets = targets.value!.read()
  if (reverse.value || form.type === 'tls2raw') result.upstream = form.upstream?.trim() ?? ''
  if (reverse.value) {
    if (form.rewrite_host) result.rewrite_host = form.rewrite_host.trim()
    const values = headers.value!.read()
    if (form.request_headers || Object.keys(values).length) result.request_headers = values
  }
  if (secureEntry.value) {
    result.tls_cert_file = form.tls_cert_file?.trim() ?? ''
    result.tls_key_file = form.tls_key_file?.trim() ?? ''
  }
  if (secureOrigin.value) {
    result.tls_server_name = form.tls_server_name?.trim() ?? ''
    result.tls_ca_file = form.tls_ca_file?.trim() ?? ''
  }
  return result
}

defineExpose({ dirty, read })
</script>

<template>
  <div class="plugin-grid">
    <a-form-item label="插件类型" :html-for="id + '-type'" required class="full" :extra="help[form.type]">
      <a-select :id="id + '-type'" :value="form.type" :options="options" :disabled="disabled"
        @update:value="selectType($event as PluginType)" />
    </a-form-item>
    <a-form-item label="本机监听地址" :html-for="id + '-listen'" required extra="填写当前主机地址或 0.0.0.0 / ::，端口不能为零。容器使用 host 网络时可直接绑定宿主机。">
      <a-input :id="id + '-listen'" v-model:value="form.listen" :disabled="disabled" placeholder="0.0.0.0:18090" />
    </a-form-item>
    <a-form-item v-if="form.type === 'static_file'" label="发布目录" :html-for="id + '-local'" required
      extra="相对于 plugin-assets/files 目录。">
      <a-input :id="id + '-local'" v-model:value="form.local_path" :disabled="disabled" placeholder="site" />
    </a-form-item>
    <a-form-item v-if="form.type === 'unix_domain_socket'" label="套接字路径" :html-for="id + '-socket'" required
      extra="相对于 plugin-assets/sockets 目录。">
      <a-input :id="id + '-socket'" v-model:value="form.unix_path" :disabled="disabled" placeholder="app.sock" />
    </a-form-item>
    <a-form-item v-if="reverse || form.type === 'tls2raw'" label="上游地址" :html-for="id + '-upstream'" required
      extra="填写私网或回环 IP 和端口。">
      <a-input :id="id + '-upstream'" v-model:value="form.upstream" :disabled="disabled"
        :placeholder="secureOrigin ? '127.0.0.1:8443' : form.type === 'tls2raw' ? '127.0.0.1:6379' : '127.0.0.1:8000'" />
    </a-form-item>
    <template v-if="form.type === 'static_file'">
      <a-form-item label="移除路径前缀" :html-for="id + '-prefix'" extra="例如将 /docs/ 映射到发布目录。">
        <a-input :id="id + '-prefix'" v-model:value="form.strip_prefix" :disabled="disabled" placeholder="/docs" />
      </a-form-item>
      <a-form-item label="允许目录浏览" :html-for="id + '-listing'" extra="仅在目录没有 index.html 时列出文件。">
        <a-switch :id="id + '-listing'" v-model:checked="form.directory_listing" :disabled="disabled" />
      </a-form-item>
    </template>
    <template v-if="form.type === 'static_file' || proxy">
      <p class="full">{{ form.type === 'static_file' ? '用户名和密码文件同时填写可开启认证，同时留空则免认证。' : '访问代理时需要验证用户名和密码。' }}密码文件相对于 plugin-assets/secrets 目录。</p>
      <a-form-item label="用户名" :html-for="id + '-user'" :required="proxy || !!form.http_password_file">
        <a-input v-if="form.type === 'socks5'" :id="id + '-user'" v-model:value="form.username" :disabled="disabled" placeholder="operator" />
        <a-input v-else :id="id + '-user'" v-model:value="form.http_user" :disabled="disabled" placeholder="reader" />
      </a-form-item>
      <a-form-item label="密码文件" :html-for="id + '-password'" :required="proxy || !!form.http_user">
        <a-input v-if="form.type === 'socks5'" :id="id + '-password'" v-model:value="form.password_file" :disabled="disabled" placeholder="socks.pass" />
        <a-input v-else :id="id + '-password'" v-model:value="form.http_password_file" :disabled="disabled"
          :placeholder="proxy ? 'proxy.pass' : 'site.pass'" />
      </a-form-item>
    </template>
    <template v-if="form.type === 'socks5'">
      <a-form-item label="允许回连（BIND）" :html-for="id + '-bind'" extra="仅接受来自指定回环地址和端口的连接。">
        <a-switch :id="id + '-bind'" v-model:checked="form.allow_bind" :disabled="disabled" />
      </a-form-item>
      <a-form-item label="允许 UDP 关联" :html-for="id + '-udp'" extra="应用还需访问临时分配的本机 UDP 端口。">
        <a-switch :id="id + '-udp'" v-model:checked="form.allow_udp" :disabled="disabled" />
      </a-form-item>
    </template>
    <p v-if="secureEntry || secureOrigin" class="full">
      插件 TLS 使用后量子套件。证书和密钥均填写相对于 plugin-assets/secrets 的文件路径。
    </p>
    <template v-if="secureEntry">
      <a-form-item label="入口证书链" :html-for="id + '-cert'" required extra="ML-DSA-87 证书，叶证书在前。">
        <a-input :id="id + '-cert'" v-model:value="form.tls_cert_file" :disabled="disabled" placeholder="edge.pem" />
      </a-form-item>
      <a-form-item label="入口私钥文件" :html-for="id + '-key'" required extra="未加密的 PKCS#8 PEM 私钥。">
        <a-input :id="id + '-key'" v-model:value="form.tls_key_file" :disabled="disabled" placeholder="edge.key" />
      </a-form-item>
    </template>
    <template v-if="secureOrigin">
      <a-form-item label="上游证书名称" :html-for="id + '-sni'" required extra="须匹配上游证书中的名称。">
        <a-input :id="id + '-sni'" v-model:value="form.tls_server_name" :disabled="disabled" placeholder="origin.test" />
      </a-form-item>
      <a-form-item label="上游 CA 文件" :html-for="id + '-ca'" required extra="校验上游证书的信任根。">
        <a-input :id="id + '-ca'" v-model:value="form.tls_ca_file" :disabled="disabled" placeholder="origin-ca.pem" />
      </a-form-item>
    </template>
    <a-form-item v-if="reverse" label="改写 Host" :html-for="id + '-host'" class="full" extra="留空沿用请求中的 Host。">
      <a-input :id="id + '-host'" v-model:value="form.rewrite_host" :disabled="disabled" placeholder="app.test" />
    </a-form-item>
  </div>
  <KeyValueRows v-show="proxy" ref="targets" kind="targets" :source="source?.allowed_targets" :disabled="disabled" :readonly="readonly" />
  <KeyValueRows v-show="reverse" ref="headers" kind="headers" :source="source?.request_headers" :disabled="disabled" :readonly="readonly" />
</template>

<style scoped>
.plugin-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); column-gap: 16px; }
.full { grid-column: 1 / -1; }
p { margin: 0 0 12px; color: var(--console-muted); overflow-wrap: anywhere; }
.plugin-grid :deep(.ant-form-item) { margin-block-end: 16px; }
@media (max-width: 540px) { .plugin-grid { grid-template-columns: minmax(0, 1fr); } }
</style>
