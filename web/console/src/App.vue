<script setup lang="ts">
import { computed, defineAsyncComponent, onMounted, onUnmounted, reactive, ref, watch } from 'vue'
import { message, Modal } from 'ant-design-vue'
import zhCN from 'ant-design-vue/es/locale/zh_CN'
import { api, type Device, type Mapping } from './api'
import { useConsole } from './store'
import TunnelMetrics from './TunnelMetrics.vue'
import ProxyDiagnostics from './operations/ProxyDiagnostics.vue'
import VisitorOperations from './operations/VisitorOperations.vue'
import PrivateAccessKey from './operations/PrivateAccessKey.vue'
import NativePortField from './ingress/NativePortField.vue'
import NativeProxyProtocolField from './ingress/NativeProxyProtocolField.vue'

const MappingBandwidth = defineAsyncComponent(() => import('./operations/MappingBandwidth.vue'))
const DeviceBandwidth = defineAsyncComponent(() => import('./operations/DeviceBandwidth.vue'))
const NativeRouteBackends = defineAsyncComponent(() => import('./operations/NativeRouteBackends.vue'))
const PortResources = defineAsyncComponent(() => import('./ingress/PortResources.vue'))
const SecurityGroups = defineAsyncComponent(() => import('./ingress/SecurityGroups.vue'))
const ProtocolCatalog = defineAsyncComponent(() => import('./operations/ProtocolCatalog.vue'))
const PublicIngress = defineAsyncComponent(() => import('./ingress/PublicIngress.vue'))
const TrafficHistory = defineAsyncComponent(() => import('./history/TrafficHistory.vue'))
const AuditHistory = defineAsyncComponent(() => import('./history/AuditHistory.vue'))
const JobOperations = defineAsyncComponent(() => import('./history/JobOperations.vue'))
const RotationCenter = defineAsyncComponent(() => import('./rotation/RotationCenter.vue'))
const NotificationCenter = defineAsyncComponent(() => import('./notifications/NotificationCenter.vue'))

const state = useConsole()
const panel = ref('mappings')
const rotationDevice = ref<string>()
const dialog = ref<'mapping' | 'device' | 'password' | 'account' | null>(null)
const error = ref('')
const busy = ref(false)
const loginForm = reactive({ username: 'admin', password: '' })
const newAccount = reactive({ username: '', password: '', role: 'operator' })
const filter = ref('')
const credentials = ref<{ id: string; token: string } | null>(null)
const privateKey = ref<{ path: string; value: string } | null>(null)
const invite = reactive({ label: '', role: 'provider' })
const change = reactive({ current: '', password: '' })
const canConfigure = computed(() => state.account?.role === 'admin' || state.account?.role === 'operator')
const isAdmin = computed(() => state.account?.role === 'admin')
const titles = {
  mappings: '穿透映射', devices: '设备与证书', accounts: '账号与权限',
  visitors: '访问者', diagnostics: '代理诊断', ports: '端口资源', security: '安全组',
  protocols: '协议目录',
  public: '公网域名与路由',
  traffic: '历史流量', audit: '审计记录', jobs: '任务调度',
  rotation: '证书与凭据轮换',
  notifications: '告警与通知',
}
const mapping = reactive<Mapping>({ path: '', label: '', kind: 'tcp', provider: '', target: '', enabled: true })
const ingress = ref<'wss' | 'native'>('wss')
const udpMode = ref<'session' | 'request'>('session')
const udpPolicy = reactive({ responses: 1, timeout_ms: 3000 })
const mappingDetail = ref<Mapping>()
const deviceBandwidth = ref<Device>()
watch(() => state.account?.username, () => {
  mappingDetail.value = undefined
  deviceBandwidth.value = undefined
})
const detailMetrics = computed(() => mappingDetail.value
  ? state.status.route_metrics?.[mappingDetail.value.path]
  : undefined)
const native = computed(() => state.status.native)
const ingressOptions = computed(() => [
  { label: 'WSS 路径', value: 'wss' },
  { label: '原生端口', value: 'native', disabled: !native.value },
])
const portHint = computed(() => native.value
  ? `监听 ${native.value.address}，可用端口 ${native.value.ports.map(([first, last]) => first === last ? first : `${first}–${last}`).join('、')}`
  : '服务端未开启原生端口入口')
function publicPort(port: number) {
  const address = native.value?.address
  if (!address) return String(port)
  return address.includes(':') ? `[${address}]:${port}` : `${address}:${port}`
}
const editingMapping = ref(false)
const originalNativeMapping = ref<Mapping>()
const currentNativePort = computed(() => {
  const original = originalNativeMapping.value
  return original?.provider === mapping.provider && original.kind === mapping.kind ? original.port : undefined
})
watch(() => [mapping.provider, mapping.kind], () => {
  if (dialog.value === 'mapping' && ingress.value === 'native') mapping.port = currentNativePort.value
}, { flush: 'sync' })
const isPrivate = (kind: Mapping['kind']) => kind === 'stcp' || kind === 'sudp' || kind === 'xtcp'
const kindOptions = computed(() => {
  const available: Mapping['kind'][] = ingress.value === 'native'
    ? ['tcp', 'udp']
    : ['tcp', 'udp', 'stcp', 'sudp', 'xtcp']
  return available.map(value => ({ label: value.toUpperCase(), value,
    disabled: editingMapping.value && value !== mapping.kind && (isPrivate(value) || isPrivate(mapping.kind)) }))
})
function selectIngress(value: 'wss' | 'native') {
  if (value === 'native' && isPrivate(mapping.kind)) mapping.kind = 'tcp'
}
const visibleMappings = computed(() => state.mappings.filter(row =>
  [row.label, row.path, row.target, row.kind, row.port?.toString() ?? '']
    .some(value => value.toLowerCase().includes(filter.value.trim().toLowerCase()))))
const options = (role: Device['role']) => state.devices.filter(device => device.role === role).map(device => ({ value: device.id, label: device.label }))
const label = (id: string) => state.devices.find(device => device.id === id)?.label ?? id
let timer: ReturnType<typeof setInterval> | undefined
let pendingRefresh: Promise<void> | undefined

async function refresh(afterMutation = false) {
  if (pendingRefresh) {
    if (!afterMutation) return pendingRefresh
    await pendingRefresh.catch(() => undefined)
  }
  pendingRefresh ??= state.refresh().finally(() => { pendingRefresh = undefined })
  return pendingRefresh
}

function report(reason: unknown) {
  error.value = reason instanceof Error ? reason.message : '操作失败，请重试'
}

function selectPanel(event: { key: string | number }) {
  rotationDevice.value = undefined
  panel.value = String(event.key)
}

onMounted(() => {
  void refresh().catch(report)
  timer = setInterval(() => {
    if (state.phase === 'ready' && !busy.value) void refresh().catch(() => {})
  }, 4_000)
})
onUnmounted(() => { clearInterval(timer) })

async function perform(action: () => Promise<void>) {
  if (busy.value) return
  error.value = ''
  busy.value = true
  try { await action() } catch (reason) { report(reason) } finally { busy.value = false }
}

function login() {
  return perform(async () => {
    await api('/login', 'POST', loginForm)
    loginForm.password = ''
    await refresh()
  })
}

function logout() {
  return perform(async () => {
    await api('/logout', 'POST')
    credentials.value = null
    privateKey.value = null
    panel.value = 'mappings'
    state.clear()
  })
}

function submit() {
  return perform(async () => {
    if (dialog.value === 'mapping') {
      if (!mapping.label.trim() || !mapping.path.trim() || !mapping.provider || !mapping.target.trim()) {
        throw new Error('请填写名称、映射标识、提供端和内网目标')
      }
      const payload: Mapping = {
        label: mapping.label.trim(), path: mapping.path.trim(), kind: mapping.kind,
        provider: mapping.provider, target: mapping.target.trim(), enabled: mapping.enabled,
      }
      if (ingress.value === 'native') {
        if (mapping.port == null || !Number.isInteger(mapping.port)) {
          throw new Error('请输入有效的监听端口')
        }
        const port = mapping.port
        if (native.value && !native.value.ports.some(([first, last]) => first <= port && port <= last)) {
          throw new Error('端口不在服务端允许范围内')
        }
        payload.port = port
        if (payload.kind === 'tcp') payload.proxy_protocol = mapping.proxy_protocol ?? undefined
        if (payload.kind === 'udp' && udpMode.value === 'request') {
          if (!Number.isInteger(udpPolicy.responses) || !Number.isInteger(udpPolicy.timeout_ms)) {
            throw new Error('请填写响应次数和超时')
          }
          payload.udp_policy = { ...udpPolicy }
        }
      } else {
        if (!mapping.visitor) throw new Error('请选择访问端')
        payload.visitor = mapping.visitor
      }
      if (editingMapping.value) {
        await api('/mappings' + payload.path, 'PUT', payload)
        message.success('映射已更新')
      } else {
        const created = await api<{ access_key?: string }>('/mappings', 'POST', payload)
        if (created.access_key) privateKey.value = { path: payload.path, value: created.access_key }
        message.success('映射已创建')
      }
    } else if (dialog.value === 'device') {
      credentials.value = await api('/devices', 'POST', invite)
      invite.label = ''
    } else if (dialog.value === 'account') {
      await api('/accounts', 'POST', newAccount)
      Object.assign(newAccount, { username: '', password: '', role: 'operator' })
      message.success('账号已创建')
    } else if (dialog.value === 'password' || state.phase === 'change') {
      await api('/password', 'POST', change)
      Object.assign(change, { current: '', password: '' })
      state.clear()
      message.success('密码已更改，请重新登录')
    }
    dialog.value = null
    await refresh(true)
  })
}

function openMapping(row?: Mapping) {
  error.value = ''
  editingMapping.value = row !== undefined
  originalNativeMapping.value = row?.port == null ? undefined : row
  ingress.value = row?.port == null ? 'wss' : 'native'
  udpMode.value = row?.udp_policy ? 'request' : 'session'
  Object.assign(udpPolicy, row?.udp_policy ?? { responses: 1, timeout_ms: 3000 })
  Object.assign(mapping, {
    path: row?.path ?? '', label: row?.label ?? '', kind: row?.kind ?? 'tcp',
    provider: row?.provider ?? '', visitor: row?.visitor, port: row?.port,
    proxy_protocol: row?.proxy_protocol ?? null,
    target: row?.target ?? '', enabled: row?.enabled ?? true,
  })
  dialog.value = 'mapping'
}

function rotatePrivateKey(row: Mapping) {
  Modal.confirm({
    title: '轮换私有访问密钥？',
    content: '已建立的中继连接将断开。访问端更换密钥文件后可重新连接。',
    okText: '轮换密钥',
    cancelText: '取消',
    onOk: () => perform(async () => {
      const updated = await api<{ access_key: string }>('/private-access/rotate', 'POST', { path: row.path })
      mappingDetail.value = undefined
      privateKey.value = { path: row.path, value: updated.access_key }
    }),
  })
}

function removeMapping(row: Mapping) {
  Modal.confirm({
    title: '删除映射「' + row.label + '」？',
    content: '路径 ' + row.path + ' 将停止接入，并断开现有连接。',
    okText: '删除映射',
    okType: 'danger',
    cancelText: '取消',
    onOk: () => perform(async () => {
      await api('/mappings' + row.path, 'DELETE')
      await refresh(true)
      message.success('映射已删除')
    }),
  })
}

async function retryMapping(row: Mapping) {
  mappingDetail.value = undefined
  await toggle(row, true)
}

function toggle(row: Mapping, enabled = !row.enabled) {
  return perform(async () => {
    await api('/mappings' + row.path, 'PATCH', { enabled })
    await refresh(true)
  })
}

function openRotation(row: Device) {
  rotationDevice.value = row.id
  panel.value = 'rotation'
}
</script>

<template>
  <a-config-provider :locale="zhCN" :theme="{ token: { colorPrimary: '#1767db', borderRadius: 8 } }">
    <main v-if="state.phase !== 'ready'" class="entry">
      <section class="login">
        <div class="brand"><span class="mark">X</span> xigexb-tunnel</div>
        <h1>穿透控制台</h1>
        <a-alert v-if="error" :message="error" type="error" show-icon />
        <a-form v-if="state.phase === 'login'" name="login" :model="loginForm" layout="vertical" @finish="login">
          <a-form-item label="账号" name="username">
            <a-input v-model:value="loginForm.username" autocomplete="username" />
          </a-form-item>
          <a-form-item label="密码" name="password">
            <a-input-password v-model:value="loginForm.password" autocomplete="current-password" autofocus />
          </a-form-item>
          <a-button type="primary" html-type="submit" block :loading="busy" :disabled="!loginForm.username || !loginForm.password">登录控制台</a-button>
        </a-form>
        <a-form v-else-if="state.phase === 'change'" name="first-password" :model="change" layout="vertical" @finish="submit">
          <a-alert message="首次登录需要修改密码" type="info" show-icon />
          <a-form-item label="当前密码" name="current"><a-input-password v-model:value="change.current" autocomplete="current-password" /></a-form-item>
          <a-form-item label="新密码" name="password"><a-input-password v-model:value="change.password" autocomplete="new-password" /></a-form-item>
          <a-button type="primary" html-type="submit" block :loading="busy" :disabled="!change.current || !change.password">更新密码</a-button>
          <a-button type="link" block @click="logout">返回登录</a-button>
        </a-form>
        <a-spin v-else-if="state.phase === 'loading'" />
        <a-button v-else @click="perform(refresh)">重新连接</a-button>
      </section>
    </main>
    <div v-else class="shell">
      <aside>
        <div class="brand"><span class="mark">X</span> xigexb-tunnel</div>
        <a-menu :selected-keys="[panel]" mode="inline" @select="selectPanel">
          <a-menu-item key="mappings">穿透映射</a-menu-item>
          <a-menu-item key="public">公网域名与路由</a-menu-item>
          <a-menu-item key="visitors">访问者</a-menu-item>
          <a-menu-item key="devices">设备与证书</a-menu-item>
          <a-menu-item key="rotation">证书轮换</a-menu-item>
          <a-menu-item v-if="isAdmin" key="ports">端口资源</a-menu-item>
          <a-menu-item key="security">安全组</a-menu-item>
          <a-menu-item key="protocols">协议目录</a-menu-item>
          <a-menu-item key="diagnostics">代理诊断</a-menu-item>
          <a-menu-item key="traffic">历史流量</a-menu-item>
          <a-menu-item key="audit">审计记录</a-menu-item>
          <a-menu-item v-if="isAdmin" key="jobs">任务调度</a-menu-item>
          <a-menu-item key="notifications">告警与通知</a-menu-item>
          <a-menu-item v-if="isAdmin" key="accounts">账号与权限</a-menu-item>
        </a-menu>
      </aside>
      <main class="workspace">
        <header class="topbar">
          <span>{{ state.account?.username }}</span>
          <a-space>
            <a-button type="text" @click="dialog = 'password'">修改密码</a-button>
            <a-button type="text" @click="logout">退出</a-button>
          </a-space>
        </header>
        <div class="content">
          <div class="page-title">
            <h1>{{ titles[panel as keyof typeof titles] }}</h1>
            <a-button v-if="canConfigure && ['mappings', 'devices', 'accounts'].includes(panel)" type="primary" @click="panel === 'mappings' ? openMapping() : dialog = panel === 'devices' ? 'device' : 'account'">
              {{ panel === 'mappings' ? '新建映射' : panel === 'devices' ? '注册设备' : '新建账号' }}
            </a-button>
          </div>
          <a-alert v-if="error" :message="error" type="error" show-icon closable @close="error = ''" />
          <TunnelMetrics v-if="panel === 'mappings' || panel === 'diagnostics'" :status="state.status" />
          <section v-if="panel === 'mappings'" class="table-panel">
            <div class="tools"><a-input-search v-model:value="filter" aria-label="筛选映射" placeholder="搜索名称、路径、端口或目标" allow-clear /></div>
            <vxe-table :data="visibleMappings" stripe :row-config="{ keyField: 'path' }" empty-text="暂无匹配的映射">
              <vxe-column field="label" title="名称" min-width="130" />
              <vxe-column title="入口" min-width="170">
                <template #default="{ row }">
                  <a-tag>{{ row.port == null ? 'WSS' : '原生' }}</a-tag>
                  <code>{{ row.port == null ? row.path : publicPort(row.port) }}</code>
                </template>
              </vxe-column>
              <vxe-column field="kind" title="类型" width="82"><template #default="{ row }">{{ row.kind.toUpperCase() }}</template></vxe-column>
              <vxe-column field="target" title="内网目标" min-width="150" />
              <vxe-column title="设备" min-width="150">
                <template #default="{ row }">{{ label(row.provider) }}{{ row.visitor ? ' / ' + label(row.visitor) : '' }}</template>
              </vxe-column>
              <vxe-column title="状态" width="105">
                <template #default="{ row }">
                  <a-tag v-if="!row.enabled">已停用</a-tag>
                  <a-tag v-else-if="row.listening === false" color="orange">监听失败</a-tag>
                  <a-tag v-else color="green">{{ row.port == null ? '已启用' : '监听中' }}</a-tag>
                </template>
              </vxe-column>
              <vxe-column title="操作" min-width="225">
                <template #default="{ row }">
                  <a-button type="link" @click="mappingDetail = row">详情</a-button>
                  <a-button v-if="canConfigure" type="link" :disabled="busy" @click="openMapping(row)">编辑</a-button>
                  <a-button v-if="canConfigure" type="link" :disabled="busy" @click="toggle(row)">{{ row.enabled ? '停用' : '启用' }}</a-button>
                  <a-button v-if="canConfigure" type="link" danger :disabled="busy" @click="removeMapping(row)">删除</a-button>
                </template>
              </vxe-column>
            </vxe-table>
          </section>
          <section v-else-if="panel === 'devices'" class="table-panel">
            <vxe-table :data="state.devices" stripe :row-config="{ keyField: 'id' }" empty-text="注册第一个设备后即可创建映射">
              <vxe-column field="label" title="设备名称" min-width="140" />
              <vxe-column field="id" title="设备 ID" min-width="220" show-overflow />
              <vxe-column title="角色" width="100"><template #default="{ row }">{{ row.role === 'provider' ? '提供端' : '访问端' }}</template></vxe-column>
              <vxe-column title="连接" width="90"><template #default="{ row }"><a-tag :color="row.online ? 'green' : 'default'">{{ row.online ? '在线' : '离线' }}</a-tag></template></vxe-column>
              <vxe-column title="流量限速" width="120"><template #default="{ row }">
                <a-button v-if="row.role === 'provider'" type="link" @click="deviceBandwidth = row">默认限速</a-button>
                <span v-else>—</span>
              </template></vxe-column>
              <vxe-column title="证书" width="140"><template #default="{ row }"><a-button type="link" @click="openRotation(row)">轮换与记录</a-button></template></vxe-column>
            </vxe-table>
          </section>
          <VisitorOperations v-else-if="panel === 'visitors'" :can-configure="canConfigure" :devices="state.devices" :mappings="state.mappings" />
          <ProxyDiagnostics v-else-if="panel === 'diagnostics'" :devices="state.devices" />
          <PortResources v-else-if="panel === 'ports' && isAdmin" :accounts="state.accounts" :native-enabled="Boolean(native)" />
          <SecurityGroups v-else-if="panel === 'security'" :can-configure="canConfigure" :mappings="state.mappings" />
          <ProtocolCatalog v-else-if="panel === 'protocols'" :is-admin="isAdmin" />
          <PublicIngress v-else-if="panel === 'public' && state.account" :account="state.account"
            :accounts="state.accounts" :devices="state.devices" :can-configure="canConfigure" />
          <TrafficHistory v-else-if="panel === 'traffic' && state.account" :account="state.account" :accounts="state.accounts" :devices="state.devices" />
          <AuditHistory v-else-if="panel === 'audit'" />
          <JobOperations v-else-if="panel === 'jobs' && isAdmin" />
          <NotificationCenter v-else-if="panel === 'notifications'" :can-configure="canConfigure" :is-admin="isAdmin"
            :devices="state.devices" :mappings="state.mappings" />
          <RotationCenter v-else-if="panel === 'rotation'" :key="rotationDevice ?? 'rotation'" :devices="state.devices"
            :initial-device="rotationDevice" :can-configure="canConfigure" :is-admin="isAdmin" />
          <section v-else-if="panel === 'accounts' && isAdmin" class="table-panel">
            <vxe-table :data="state.accounts" stripe :row-config="{ keyField: 'username' }">
              <vxe-column field="username" title="账号" min-width="140" />
              <vxe-column title="角色" width="140"><template #default="{ row }">{{ row.role === 'admin' ? '管理员' : row.role === 'operator' ? '操作员' : '只读' }}</template></vxe-column>
              <vxe-column title="登录状态" width="150"><template #default="{ row }"><a-tag :color="row.must_change ? 'orange' : 'green'">{{ row.must_change ? '待首次改密' : '已启用' }}</a-tag></template></vxe-column>
            </vxe-table>
          </section>
        </div>
      </main>
    </div>
    <DeviceBandwidth v-if="deviceBandwidth" :key="deviceBandwidth.id" :device="deviceBandwidth"
      :can-configure="canConfigure" @close="deviceBandwidth = undefined" />
    <a-modal :open="mappingDetail !== undefined" :title="mappingDetail?.label ?? '映射详情'" :footer="null" @cancel="mappingDetail = undefined">
      <a-descriptions v-if="mappingDetail" :column="1" size="small" bordered>
        <a-descriptions-item label="外部入口">{{ mappingDetail.port == null ? mappingDetail.path : publicPort(mappingDetail.port) }}</a-descriptions-item>
        <a-descriptions-item label="内网目标">{{ mappingDetail.target }}</a-descriptions-item>
        <a-descriptions-item v-if="mappingDetail.port != null && mappingDetail.kind === 'tcp'" label="PROXY protocol">
          {{ mappingDetail.proxy_protocol ?? '关闭' }}
        </a-descriptions-item>
        <a-descriptions-item v-if="mappingDetail.port != null && mappingDetail.kind === 'tcp'" label="TCP 负载组">
          <NativeRouteBackends :key="mappingDetail.path" :mapping="mappingDetail" :devices="state.devices" :can-configure="canConfigure" />
        </a-descriptions-item>
        <a-descriptions-item label="流量限速">
          <MappingBandwidth :key="mappingDetail.path" :mapping="mappingDetail" :can-configure="canConfigure" />
        </a-descriptions-item>
        <a-descriptions-item v-if="mappingDetail.udp_policy" label="UDP 回包预算">
          <template v-if="!mappingDetail.udp_policy.responses || !mappingDetail.udp_policy.timeout_ms">只转发请求</template>
          <template v-else>{{ mappingDetail.udp_policy.responses }} 个响应 / {{ mappingDetail.udp_policy.timeout_ms }} 毫秒</template>
        </a-descriptions-item>
        <a-descriptions-item v-if="mappingDetail.enabled && mappingDetail.listening === false" label="状态">
          {{ native ? '端口尚未绑定' : '服务端未开启原生入口' }}
          <a-button v-if="native && canConfigure" type="link" :disabled="busy" @click="retryMapping(mappingDetail)">重试监听</a-button>
        </a-descriptions-item>
        <a-descriptions-item label="活跃会话">{{ detailMetrics?.active ?? 0 }}</a-descriptions-item>
        <a-descriptions-item label="累计建连 / 失败">{{ detailMetrics?.established ?? '0' }} / {{ detailMetrics?.failed ?? '0' }}</a-descriptions-item>
        <a-descriptions-item label="上行 / 下行字节">{{ detailMetrics?.upload ?? '0' }} / {{ detailMetrics?.download ?? '0' }}</a-descriptions-item>
        <a-descriptions-item v-if="mappingDetail.kind === 'udp' || mappingDetail.kind === 'sudp'" label="上行 / 下行数据报">{{ detailMetrics?.datagrams_up ?? '0' }} / {{ detailMetrics?.datagrams_down ?? '0' }}</a-descriptions-item>
        <a-descriptions-item v-if="isPrivate(mappingDetail.kind)" label="访问密钥">
          <a-button v-if="canConfigure" type="link" :disabled="busy" @click="rotatePrivateKey(mappingDetail)">轮换密钥</a-button>
          <span v-else>由配置人员管理</span>
        </a-descriptions-item>
      </a-descriptions>
    </a-modal>
    <a-modal :open="dialog !== null" :title="dialog === 'mapping' ? (editingMapping ? '编辑穿透映射' : '新建穿透映射') : dialog === 'device' ? '注册设备' : dialog === 'account' ? '新建账号' : '修改密码'" :confirm-loading="busy" ok-text="保存" @cancel="dialog = null" @ok="submit">
      <a-alert v-if="error" :message="error" type="error" show-icon />
      <a-form v-if="dialog === 'mapping'" :model="mapping" layout="vertical" @finish="submit">
        <a-form-item label="名称" name="label"><a-input v-model:value="mapping.label" maxlength="60" /></a-form-item>
        <a-form-item label="外部入口">
          <a-select aria-label="外部入口" v-model:value="ingress" :options="ingressOptions" :disabled="editingMapping" @change="selectIngress" />
        </a-form-item>
        <a-form-item :label="ingress === 'wss' ? 'WSS 路径' : '映射标识'" name="path">
          <a-input v-model:value="mapping.path" placeholder="/ssh" :readonly="editingMapping" />
        </a-form-item>
        <a-form-item label="业务类型" :extra="isPrivate(mapping.kind) ? '私有访问需要已授权的访问设备和密钥。' : undefined">
          <a-select aria-label="业务类型" v-model:value="mapping.kind" :options="kindOptions" />
        </a-form-item>
        <a-form-item label="提供端"><a-select aria-label="提供端" v-model:value="mapping.provider" :options="options('provider')" /></a-form-item>
        <a-form-item v-if="ingress === 'wss'" label="访问端"><a-select aria-label="访问端" v-model:value="mapping.visitor" :options="options('visitor')" /></a-form-item>
        <NativePortField v-else v-model="mapping.port" :provider="mapping.provider" :kind="mapping.kind"
          :current-port="currentNativePort" :hint="portHint" />
        <NativeProxyProtocolField v-if="ingress === 'native'" v-model="mapping.proxy_protocol" :available="mapping.kind === 'tcp'"
          :original="originalNativeMapping" :disabled="busy" />
        <template v-if="ingress === 'native' && mapping.kind === 'udp'">
          <a-form-item label="UDP 转发策略">
            <a-select aria-label="UDP 转发策略" v-model:value="udpMode" :options="[{ label: '按来源复用会话', value: 'session' }, { label: '按请求限制响应', value: 'request' }]" />
          </a-form-item>
          <div v-if="udpMode === 'request'" class="udp-budget">
            <a-form-item label="最多响应次数" extra="填 0 只转发请求">
              <a-input-number aria-label="最多响应次数" v-model:value="udpPolicy.responses" :min="0" :max="1024" :precision="0" />
            </a-form-item>
            <a-form-item label="响应超时（毫秒）" extra="填 0 只转发请求">
              <a-input-number aria-label="响应超时（毫秒）" v-model:value="udpPolicy.timeout_ms" :min="0" :max="60000" :precision="0" />
            </a-form-item>
          </div>
        </template>
        <a-form-item label="内网目标" name="target"><a-input v-model:value="mapping.target" placeholder="127.0.0.1:22" /></a-form-item>
      </a-form>
      <a-form v-else-if="dialog === 'device'" :model="invite" layout="vertical" @finish="submit">
        <a-form-item label="设备名称"><a-input v-model:value="invite.label" maxlength="60" /></a-form-item>
        <a-form-item label="角色"><a-select v-model:value="invite.role" :options="[{ label: '提供端', value: 'provider' }, { label: '访问端', value: 'visitor' }]" /></a-form-item>
      </a-form>
      <a-form v-else-if="dialog === 'account'" :model="newAccount" layout="vertical" @finish="submit">
        <a-form-item label="账号"><a-input v-model:value="newAccount.username" placeholder="3 至 40 位小写字母、数字、短横线或下划线" /></a-form-item>
        <a-form-item label="角色"><a-select v-model:value="newAccount.role" :options="[{ label: '操作员', value: 'operator' }, { label: '只读', value: 'viewer' }]" /></a-form-item>
        <a-form-item label="临时密码"><a-input-password v-model:value="newAccount.password" autocomplete="new-password" /></a-form-item>
      </a-form>
      <a-form v-else :model="change" layout="vertical" @finish="submit">
        <a-form-item label="当前密码"><a-input-password v-model:value="change.current" autocomplete="current-password" /></a-form-item>
        <a-form-item label="新密码"><a-input-password v-model:value="change.password" autocomplete="new-password" /></a-form-item>
      </a-form>
    </a-modal>
    <a-modal :open="credentials !== null" title="一次性注册授权" :cancel-button-props="{ style: { display: 'none' } }" ok-text="已保存" @cancel="credentials = null" @ok="credentials = null">
      <p>将令牌保存到客户端上的临时文件，10 分钟内使用。</p>
      <a-input :value="credentials?.token" aria-label="一次性注册令牌" readonly />
    </a-modal>
    <PrivateAccessKey v-model="privateKey" />
  </a-config-provider>
</template>
