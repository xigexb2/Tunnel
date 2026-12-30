<!--
  插件与虚拟网络的表单入口。弹窗独立编辑单项，确认后才替换外层配置草稿。
  创建时间：2026-12-15T22:45:10+08:00
  版本：0.0.3
  作者：xigexb
-->
<script setup lang="ts">
import { computed, nextTick, ref, watch } from 'vue'
import BusinessDrawer from '../../layout/BusinessDrawer.vue'
import { pluginLabels, type ExtensionProfile, type Plugin } from './model'
import { validateProfile } from './validation'
import PluginFields from './PluginFields.vue'
import NetworkFields from './NetworkFields.vue'

const props = defineProps<{ modelValue: ExtensionProfile; readonly: boolean; disabled: boolean }>()
const emit = defineEmits<{ 'update:modelValue': [profile: ExtensionProfile]; editing: [active: boolean] }>()
type Group = keyof ExtensionProfile
type Action = { group: Group; index: number; remove: boolean }
const sections = [
  { key: 'plugins', title: '业务插件', item: '插件', hint: '发布静态文件、转发本机套接字，或配置 HTTP、SOCKS5 和 TLS 代理。' },
  { key: 'virtual_networks', title: '虚拟网络', item: '虚拟网络', hint: '通过已授权的 STCP 映射连接两台客户端，用虚拟 IP 互访。' },
] as const
/** 弹窗报错沿用表单的字段名，文件编辑器仍可按原始配置键定位。 */
const fieldNames: Record<string, string> = {
  listen: '本机监听地址', local_path: '发布目录', strip_prefix: '移除路径前缀', unix_path: '套接字路径',
  http_user: '用户名', username: '用户名', http_password_file: '密码文件', password_file: '密码文件',
  allowed_targets: '允许的目标', upstream: '上游地址', rewrite_host: '改写 Host', request_headers: '改写请求头',
  tls_cert_file: '入口证书链', tls_key_file: '入口私钥文件', tls_server_name: '上游证书名称', tls_ca_file: '上游 CA 文件',
  local_ip: '本机虚拟 IP', destination_ip: '对端虚拟 IP', key_file: '共享密钥文件', path: 'STCP 映射路径',
}
const action = ref<Action>()
const pluginFields = ref<InstanceType<typeof PluginFields>>()
const networkFields = ref<InstanceType<typeof NetworkFields>>()
const dirty = computed(() => pluginFields.value?.dirty || networkFields.value?.dirty || false)
const error = ref('')
const errorBox = ref<HTMLElement>()
const isPlugin = computed(() => action.value?.group === 'plugins')
const title = computed(() => {
  const operation = action.value?.remove ? '删除' : props.readonly ? '查看' : action.value?.index === -1 ? '添加' : '编辑'
  return operation + (isPlugin.value ? '插件' : '虚拟网络')
})
const listeners = computed(() => [
  ...props.modelValue.plugins.map(item => item.listen),
  ...props.modelValue.virtual_networks.flatMap(item => item.listen ? [item.listen] : []),
])

/** 显示本机实际接入点和用途，列表不展示口令、请求头或证书内容。 */
function destination(item: Plugin) {
  if (item.type === 'static_file') return '目录 ' + item.local_path
  if (item.type === 'unix_domain_socket') return '套接字 ' + item.unix_path
  if (item.type === 'http_proxy' || item.type === 'socks5') return Object.keys(item.allowed_targets ?? {}).length + ' 个允许的目标'
  return '上游 ' + item.upstream
}

/** 仅在列表或删除确认框中使用相同的可读摘要。 */
function rows(group: Group) {
  if (group === 'plugins') return props.modelValue.plugins.map(item => ({
    key: item.listen, name: pluginLabels[item.type], point: item.listen, detail: destination(item),
  }))
  return props.modelValue.virtual_networks.map(item => ({
    key: item.local_ip, name: item.role === 'provider' ? '提供端' : '访问端',
    point: item.local_ip + ' ↔ ' + item.destination_ip, detail: item.listen ? '监听 ' + item.listen : 'STCP ' + item.path,
  }))
}

const removal = computed(() => action.value?.remove ? rows(action.value.group)[action.value.index] : undefined)

/** 打开单项编辑时暂停外层的自动替换，索引由当前草稿确定。 */
function open(group: Group, index = -1, remove = false) {
  if (action.value || props.disabled || (props.readonly && (index < 0 || remove))) return
  error.value = ''
  emit('editing', true)
  action.value = { group, index, remove }
}

/** 仅丢弃尚未确认的单项编辑，保留已确认的外层草稿。 */
function close() {
  action.value = undefined
  emit('editing', false)
}

/** 校验包含其他插件和网络的完整草稿，避免新增监听与已有条目冲突。 */
function confirm() {
  if (!action.value || props.disabled || props.readonly) return
  const { index, group, remove } = action.value
  const profile = {
    plugins: [...props.modelValue.plugins],
    virtual_networks: [...props.modelValue.virtual_networks],
  }
  try {
    if (remove) profile[group].splice(index, 1)
    else if (group === 'plugins' && pluginFields.value) {
      profile.plugins[index < 0 ? profile.plugins.length : index] = pluginFields.value.read()
    } else if (group === 'virtual_networks' && networkFields.value) {
      profile.virtual_networks[index < 0 ? profile.virtual_networks.length : index] = networkFields.value.read()
    } else return
    emit('update:modelValue', validateProfile(profile))
    close()
  } catch (reason) {
    error.value = reason instanceof Error
      ? reason.message.replace(/ ([a-z_]+)(?= |$)/g, (whole, key: string) =>
        Object.hasOwn(fieldNames, key) ? '「' + fieldNames[key] + '」(' + key + ')' : whole)
      : '请检查填写的配置。'
    void nextTick(() => errorBox.value?.focus())
  }
}

// 权限变化后不再保留可以确认的编辑弹窗。
watch(() => props.readonly, () => { if (action.value) close() })
</script>

<template>
  <section v-for="section in sections" :key="section.key" class="extension-section" :aria-label="section.title">
    <header>
      <h3>{{ section.title }} <span>{{ modelValue[section.key].length }} / 16</span></h3>
      <a-button v-if="!readonly" :disabled="disabled || modelValue[section.key].length >= 16" @click="open(section.key)">
        添加{{ section.item }}
      </a-button>
    </header>
    <p v-if="!modelValue[section.key].length">{{ section.hint }}</p>
    <ul v-else>
      <li v-for="(row, index) in rows(section.key)" :key="row.key">
        <div class="description">
          <strong>{{ row.name }}</strong>
          <code>{{ row.point }}</code>
          <span>{{ row.detail }}</span>
        </div>
        <div class="actions">
          <a-button type="link" :disabled="disabled" @click="open(section.key, index)">{{ readonly ? '查看' : '编辑' }}</a-button>
          <a-button v-if="!readonly" type="link" danger :disabled="disabled" @click="open(section.key, index, true)">删除</a-button>
        </div>
      </li>
    </ul>
  </section>
  <BusinessDrawer v-if="action" modal :title="title" :width="action.remove ? 460 : 640" :dirty="dirty && !readonly" @close="close">
    <div v-if="error" ref="errorBox" tabindex="-1" class="form-error">
      <a-alert type="error" show-icon :message="error" />
    </div>
    <template v-if="removal">
      <p class="remove-entry">确认从草稿中删除「{{ removal.name }} · {{ removal.point }}」？</p>
      <p>保存整份配置后，客户端才会停用该条目。</p>
    </template>
    <a-form v-else class="extension-fields" layout="vertical" :model="{ action }" @finish="confirm">
      <PluginFields v-if="isPlugin" ref="pluginFields" :source="modelValue.plugins[action.index]" :listeners="listeners"
        :disabled="disabled" :readonly="readonly" />
      <NetworkFields v-else ref="networkFields" :source="modelValue.virtual_networks[action.index]" :listeners="listeners"
        :disabled="readonly || disabled" />
    </a-form>
    <template #footer="{ requestClose }">
      <a-button @click="requestClose">{{ readonly ? '关闭' : '取消' }}</a-button>
      <a-button v-if="!readonly" type="primary" :danger="action.remove" :disabled="disabled" @click="confirm">
        {{ action.remove ? '确认删除' : '确认' }}
      </a-button>
    </template>
  </BusinessDrawer>
</template>

<style scoped>
.extension-section { padding: 16px; border: 1px solid var(--console-border); border-radius: 10px; }
.extension-section + .extension-section { margin-top: 14px; }
header, li { display: flex; gap: 8px; align-items: center; justify-content: space-between; flex-wrap: wrap; }
h3 { font-size: 15px; font-weight: 600; margin: 0; }
h3 span, .description span, p { color: var(--console-muted); font-size: 13px; font-weight: 400; }
h3 span { margin-inline-start: 6px; }
p { margin: 8px 0 0; line-height: 1.65; }
ul { list-style: none; padding: 0; margin: 12px 0 0; }
li { border-top: 1px solid var(--console-border); padding-block: 12px; }
li:last-child { padding-block-end: 0; }
.description { min-width: 0; display: flex; flex-wrap: wrap; align-items: baseline; gap: 4px 10px; flex: 1 1 240px; }
.description span { flex-basis: 100%; }
.description, .remove-entry, .form-error { overflow-wrap: anywhere; }
.remove-entry { color: var(--console-text); font-size: 15px; }
code { font-size: 13px; color: var(--console-accent-text); }
.actions { display: flex; margin-inline-start: auto; }
.actions .ant-btn { padding-inline: 8px; }
.form-error { margin-block-end: 16px; }
.extension-fields :deep(.ant-form-item-extra) { font-size: 13px; color: var(--console-muted); overflow-wrap: anywhere; }
@media (max-width: 540px) {
  .extension-section { padding: 12px; }
  .actions .ant-btn { min-height: 40px; }
}
</style>
