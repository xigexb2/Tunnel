<script setup lang="ts">
import { computed, reactive, ref } from 'vue'
import { Checkbox, InputPassword, Switch, Tabs, TabPane } from 'ant-design-vue'
import BusinessDrawer from '../../layout/BusinessDrawer.vue'
import { maxProxyQuickImport, proxyProtocols, type DownloadProxy, type ProxyImport, type ProxyInput, type ProxyProtocol } from './api'

const props = defineProps<{
  row?: DownloadProxy
  choices: DownloadProxy[]
  busy: boolean
  error?: string
}>()
const emit = defineEmits<{ close: []; save: [config: ProxyInput]; import: [payload: ProxyImport] }>()
const mode = ref<'standard' | 'quick'>('standard')
const existing = props.row
const initialExpiry = existing?.expires_at ?? null
const initialDate = asDateText(initialExpiry)
const expiresInput = ref(initialDate)
const expiryDays = ref<number>()
const dayExpiry = ref<number>()
const importText = ref('')
const feedback = ref('')
const draft = reactive({
  name: existing?.name ?? '',
  protocol: existing?.protocol ?? 'http' as ProxyProtocol,
  host: existing?.host ?? '',
  port: existing?.port ?? 8080 as number | undefined,
  username: existing?.username ?? '',
  password: '',
  clearPassword: false,
  enabled: existing?.enabled ?? true,
  fallback: existing?.fallback_id ?? undefined,
})
const expiresAt = computed(() => {
  if (dayExpiry.value !== undefined) return dayExpiry.value
  if (expiresInput.value === initialDate) return initialExpiry
  return expiresInput.value ? new Date(expiresInput.value + 'T23:59:59').getTime() / 1000 : null
})
const values = computed(() => ({
  name: draft.name.trim(), protocol: draft.protocol, host: draft.host.trim(), port: draft.port ?? undefined,
  username: draft.username.trim() || null, enabled: draft.enabled, fallback_id: draft.fallback ?? null,
  expires_at: expiresAt.value,
}))
const initial = { ...values.value }
const passwordChange = computed(() => draft.clearPassword ? null : draft.password || undefined)
const formDirty = computed(() => {
  const value = values.value
  return value.name !== initial.name || value.protocol !== initial.protocol || hostKey(value.host) !== hostKey(initial.host)
    || value.port !== initial.port || value.username !== initial.username || value.enabled !== initial.enabled
    || value.fallback_id !== initial.fallback_id || value.expires_at !== initial.expires_at || passwordChange.value !== undefined
})
const dirty = computed(() => formDirty.value || importLines.value.length > 0)

function asDateText(unix?: number | null) {
  if (!unix) return ''
  const date = new Date(unix * 1000)
  const format = (value: number) => String(value).padStart(2, '0')
  return [date.getFullYear(), format(date.getMonth() + 1), format(date.getDate())].join('-')
}

const backupItems = computed(() => props.choices.filter(item => item.id !== existing?.id).map(item => ({
  value: item.id, label: item.name,
})))
const importLines = computed(() => importText.value.split(/\r?\n/).map(line => line.trim()).filter(Boolean))

function hostKey(host: string) {
  if (!host.includes(':')) return host.toLowerCase()
  const address = host.replace(/^\[(.+)\]$/, '$1')
  try {
    return new URL('http://[' + address + ']').hostname
  } catch {
    return host
  }
}

function dateChanged(value: string) {
  expiresInput.value = value
  expiryDays.value = undefined
  dayExpiry.value = undefined
}

function setDays(value?: number) {
  expiryDays.value = typeof value === 'number' ? value : undefined
  dayExpiry.value = expiryDays.value ? Math.floor(Date.now() / 1000) + expiryDays.value * 86400 : undefined
  expiresInput.value = asDateText(dayExpiry.value)
}

function clearExpiry() {
  setDays()
}

function save() {
  feedback.value = ''
  if (props.busy) return
  if (mode.value === 'quick') {
    if (!importLines.value.length) return
    if (importLines.value.length > maxProxyQuickImport) {
      feedback.value = '每次最多可导入 ' + maxProxyQuickImport + ' 个代理。'
      return
    }
    const invalid = importLines.value.findIndex(line => !validProxyUrl(line))
    if (invalid >= 0) {
      feedback.value = '第 ' + (invalid + 1) + ' 行的代理地址格式有误。'
      return
    }
    emit('import', { urls: importLines.value })
    return
  }
  if (!formDirty.value) return
  const value = values.value
  if (!value.name) feedback.value = '请输入代理名称。'
  else if (!value.host) feedback.value = '请输入代理主机地址。'
  else if (!value.port || !Number.isInteger(value.port) || value.port < 1 || value.port > 65535) {
    feedback.value = '请输入 1 至 65535 的整数端口。'
  } else if ((draft.password || existing?.has_password) && !draft.clearPassword && !value.username) {
    feedback.value = '请填写代理认证用户名。'
  }
  if (feedback.value || !value.port) return
  if (value.expires_at !== null && value.expires_at !== initialExpiry
    && (!Number.isFinite(value.expires_at) || value.expires_at <= Date.now() / 1000)) {
    feedback.value = '请选择将来的到期日期。'
    return
  }
  const config: ProxyInput = {
    ...value, port: value.port,
  }
  if (passwordChange.value !== undefined) config.password = passwordChange.value
  emit('save', config)
}

function validProxyUrl(value: string) {
  try {
    const url = new URL(value)
    const protocol = url.protocol.slice(0, -1)
    return proxyProtocols.some(item => item.value === protocol) && Boolean(url.hostname)
      && !/[\s\\]/u.test(value) && (url.pathname === '' || url.pathname === '/')
      && !url.search && !url.hash
  } catch {
    return false
  }
}
</script>

<template>
  <BusinessDrawer :title="row ? '编辑代理' : '添加代理'" :busy="busy" :dirty="dirty" @close="emit('close')">
    <Tabs v-if="!row" v-model:active-key="mode">
      <TabPane key="standard" tab="标准添加" />
      <TabPane key="quick" tab="快捷添加" />
    </Tabs>
    <a-alert v-if="feedback || error" type="error" show-icon :message="feedback || error" />
    <a-form :model="draft" layout="vertical" @finish="save">
      <template v-if="mode === 'standard'">
        <a-form-item label="名称" html-for="download-proxy-name" required>
          <a-input id="download-proxy-name" v-model:value="draft.name" :maxlength="120" :disabled="busy" />
        </a-form-item>
        <a-form-item label="协议" html-for="download-proxy-protocol" required>
          <a-select id="download-proxy-protocol" v-model:value="draft.protocol" :options="[...proxyProtocols]" :disabled="busy" />
        </a-form-item>
        <div class="two-column endpoint-fields">
          <a-form-item label="主机" html-for="download-proxy-host" required>
            <a-input id="download-proxy-host" v-model:value="draft.host" placeholder="域名或 IP 地址" :maxlength="253"
              :disabled="busy" autocomplete="off" />
          </a-form-item>
          <a-form-item label="端口" html-for="download-proxy-port" required>
            <a-input-number id="download-proxy-port" v-model:value="draft.port" :min="1" :max="65535" :precision="0" :disabled="busy" />
          </a-form-item>
        </div>
        <div class="two-column">
          <a-form-item label="用户名（可选）" html-for="download-proxy-username">
            <a-input id="download-proxy-username" v-model:value="draft.username" :disabled="busy" autocomplete="off" />
          </a-form-item>
          <a-form-item label="密码（可选）" html-for="download-proxy-password"
            :extra="row?.has_password ? '留空保留已保存的密码。' : undefined">
            <InputPassword id="download-proxy-password" v-model:value="draft.password" :disabled="busy || draft.clearPassword"
              autocomplete="new-password" />
            <Checkbox v-if="row?.has_password" v-model:checked="draft.clearPassword" :disabled="busy">清除已保存的密码</Checkbox>
          </a-form-item>
        </div>

        <a-form-item label="有效期" html-for="download-proxy-expiry" extra="日期按本地时区计算，留空表示长期有效。">
          <div class="expiry-presets">
            <a-button v-for="days in [7, 30, 90, 180]" :key="days" size="small" :disabled="busy"
              :type="expiryDays === days ? 'primary' : 'default'" @click="setDays(days)">{{ days }} 天</a-button>
            <a-button size="small" type="link" :disabled="busy || !expiresInput" @click="clearExpiry">长期有效</a-button>
          </div>
          <div class="two-column">
            <a-input-number aria-label="自定义有效期天数" :value="expiryDays" :min="1" :max="3650" :precision="0"
              placeholder="自定义有效期天数" :disabled="busy" @change="setDays" />
            <a-input id="download-proxy-expiry" :value="expiresInput" type="date" :disabled="busy" @update:value="dateChanged" />
          </div>
        </a-form-item>

        <a-form-item label="备用代理" html-for="download-proxy-backup" extra="代理连接或下载失败时，系统会沿备用代理继续尝试。">
          <a-select id="download-proxy-backup" v-model:value="draft.fallback" :options="backupItems" allow-clear show-search
            option-filter-prop="label" placeholder="选择备用代理（可选）" :disabled="busy" />
        </a-form-item>
        <a-form-item label="启用代理" html-for="download-proxy-enabled">
          <Switch id="download-proxy-enabled" v-model:checked="draft.enabled" :disabled="busy" />
        </a-form-item>
      </template>
      <a-form-item v-else label="代理列表" html-for="download-proxy-import" required
        extra="每行一个代理地址，支持 HTTP、HTTPS、SOCKS5 和 SOCKS5H。">
        <a-textarea id="download-proxy-import" v-model:value="importText" :rows="8" :disabled="busy" autocomplete="off"
          placeholder="socks5://user:pass@proxy.example.com:1080" />
      </a-form-item>
    </a-form>
    <template #footer="{ requestClose }">
      <a-button :disabled="busy" @click="requestClose">取消</a-button>
      <a-button type="primary" :loading="busy" :disabled="busy || (mode === 'quick' ? !importLines.length : !formDirty)" @click="save">
        {{ mode === 'quick' ? '导入 ' + importLines.length + ' 个代理' : (row ? '保存' : '创建') }}
      </a-button>
    </template>
  </BusinessDrawer>
</template>

<style scoped>
.two-column { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px; }
.endpoint-fields { grid-template-columns: minmax(0, 2fr) minmax(0, 1fr); }
.two-column :deep(.ant-input-number) { inline-size: 100%; }
.expiry-presets { display: flex; flex-wrap: wrap; gap: 8px; margin-block-end: 8px; }
@media (max-width: 540px) { .two-column { grid-template-columns: 1fr; } }
</style>
