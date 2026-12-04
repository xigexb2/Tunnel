import { computed, onMounted, reactive, ref, watch } from 'vue'
import { message } from 'ant-design-vue'
import { ApiError, api, type Client, type Mapping, type MappingConfigVersion } from './api'
import { canMaintainPlatform, type DelegatedPlatformRole } from './accounts/platform-roles'
import { credentialApi } from './accounts/credential-api'
import { useLoginCaptcha } from './accounts/useLoginCaptcha'
import { createClient, defaultAccess } from './clients/mqtt/access'
import { followConsoleEvents } from './console-events'
import type { ConfigurationFilters } from './history/configuration/api'
import { defaultAdapter, splitTarget, targetAuthority, targetSettings, type MappingDraftInput, type TargetAddress, type TargetProtocol } from './operations/mapping-editor/mapping-target'
import { useConsole } from './store'
import { useConsoleNavigation } from './useConsoleNavigation'

function preserveMappingDraft(reason: unknown): never {
  if (reason instanceof ApiError && reason.status === 409) {
    throw new Error(`${reason.message}。当前编辑内容已保留。关闭后重新打开可读取最新版本。`)
  }
  throw reason
}

export function useConsoleWorkspace() {
  const state = useConsole()
  const dialog = ref<'mapping' | 'device' | 'password' | 'account' | null>(null)
  const error = ref('')
  const busy = ref(false)
  const loginForm = reactive({ username: 'admin', password: '' })
  const loginCaptchaState = useLoginCaptcha(() => loginForm.username, () => state.phase === 'login')
  const newAccount = reactive<{ username: string; password: string; role: DelegatedPlatformRole }>({
    username: '', password: '', role: 'operator',
  })
  const createdClient = ref<Pick<Client, 'id' | 'label'>>()
  const newDevice = reactive({ label: '', access: defaultAccess() })
  const change = reactive({ current: '', password: '' })
  const isAdmin = computed(() => !state.project && state.account?.role === 'admin')
  const canMaintain = computed(() => !state.project && canMaintainPlatform(state.account?.role))
  const { panel, visiblePanels, configurationFilters, rotationDevice, selectPanel, navigate, resetLocation } = useConsoleNavigation({
    ready: () => state.phase === 'ready' && state.permissionsReady,
    canOpen: panel => {
      if (panel === 'systemSettings') return isAdmin.value
      if (panel === 'notificationTemplates') return state.can('page.notifications') && state.can('notifications.manage')
      return state.can('page.' + panel) && (panel !== 'securityManagement' || isAdmin.value)
        && (panel !== 'monitoring' || !state.project)
    },
  })
  const titles = {
    overview: '运行概览', monitoring: '运维监控',
    mappings: '穿透映射', clients: '客户端列表', accounts: '账号与权限',
    diagnostics: '代理诊断', ports: '端口资源', security: '安全组',
    targetPresets: '常用目标',
    protocols: '协议目录',
    public: '域名与证书',
    traffic: '历史流量', audit: '审计记录', configurationHistory: '配置记录', jobs: '任务调度',
    rotation: '证书轮换',
    notifications: '通知渠道', notificationTemplates: '通知模板',
    securityManagement: '安全管理', systemSettings: '系统设置',
  }
  const mapping = reactive<MappingDraftInput>({ path: '', label: '', kind: 'tcp', provider: '', target: '', enabled: true })
  const mappingTargetAddress = reactive<TargetAddress>({ host: '' })
  const mappingTargetProtocol = ref<TargetProtocol>('tcp')
  const mappingTargetIdleMs = ref<number | undefined>(30000)
  const mappingTargetAdapter = ref(defaultAdapter())
  const ingress = ref<'visitor' | 'native'>('native')
  const mappingProvider = computed(() => state.devices.find(device => device.id === mapping.provider))
  const mqttMappingAccess = computed(() => {
    const access = mappingProvider.value?.access
    return ingress.value === 'native' && access?.type === 'mqtt' ? access : undefined
  })
  const udpMode = ref<'session' | 'request'>('session')
  const udpPolicy = reactive({ responses: 1, timeout_ms: 3000 })
  const mappingDetailPath = ref<string>()
  const mappingDetailTab = ref<'overview' | 'access'>('overview')
  const mappingVersionsPath = ref<string>()
  const disablingMappingPath = ref<string>()
  const versionMapping = computed(() => state.mappings.find(row => row.path === mappingVersionsPath.value))
  const disablingMapping = computed(() => state.mappings.find(row => row.path === disablingMappingPath.value))
  const mappingDetail = computed({
    get: () => state.mappings.find(row => row.path === mappingDetailPath.value),
    set: (row: Mapping | undefined) => {
      mappingDetailTab.value = 'overview'
      mappingDetailPath.value = row?.path
    },
  })
  watch([panel, () => state.account?.username, () => state.project], () => {
    dialog.value = null
    mappingDetail.value = undefined
    mappingVersionsPath.value = undefined
    disablingMappingPath.value = undefined
    createdClient.value = undefined
  })
  const detailMetrics = computed(() => mappingDetail.value
    ? state.status.route_metrics?.[mappingDetail.value.path]
    : undefined)
  const native = computed(() => state.status.native)
  const portHint = computed(() => native.value
    ? `监听 ${native.value.address}，可用端口 ${native.value.ports.map(([first, last]) => first === last ? first : `${first}–${last}`).join('、')}`
    : '服务端未开启原生端口入口')
  function publicPort(port: number) {
    const address = native.value?.address
    if (!address) return String(port)
    return address.includes(':') ? `[${address}]:${port}` : `${address}:${port}`
  }
  const editingMapping = ref(false)
  const nestedMappingEditor = ref(false)
  const editingRevision = ref<string>()
  const originalNativeMapping = ref<Mapping>()
  const initialMappingDraft = ref('')
  const mappingDraft = () => JSON.stringify([
    mapping, mappingTargetAddress, mappingTargetProtocol.value, mappingTargetIdleMs.value,
    mappingTargetAdapter.value, udpMode.value, udpPolicy,
  ])
  const dialogDirty = computed(() => {
    if (dialog.value === 'mapping') return mappingDraft() !== initialMappingDraft.value
    if (dialog.value === 'device') return Boolean(newDevice.label || newDevice.access.type !== 'direct')
    if (dialog.value === 'account') return Boolean(newAccount.username || newAccount.password || newAccount.role !== 'operator')
    return dialog.value === 'password' && Boolean(change.current || change.password)
  })
  const canSubmitDialog = computed(() => {
    if (dialog.value === 'mapping') return state.can(editingMapping.value ? 'mappings.edit' : 'mappings.create')
    if (dialog.value === 'device') return state.can('clients.create')
    if (dialog.value === 'account') return state.can('accounts.manage')
    return dialog.value === 'password' || state.phase === 'change'
  })
  watch([dialog, () => state.phase, canSubmitDialog], ([active, phase, allowed]) => {
    if (active !== 'account' || !allowed) Object.assign(newAccount, { username: '', password: '', role: 'operator' })
    if (active !== 'password' && phase !== 'change') Object.assign(change, { current: '', password: '' })
  })
  const currentNativePort = computed(() => {
    const original = originalNativeMapping.value
    return original?.provider === mapping.provider && original.kind === mapping.kind ? original.port : undefined
  })
  watch(() => mapping.kind, (kind, previous) => {
    if (ingress.value === 'native' && mappingTargetProtocol.value === previous && (kind === 'tcp' || kind === 'udp')) {
      mappingTargetProtocol.value = kind
    }
  }, { flush: 'sync' })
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
  const clientOptions = computed(() => state.devices.map(device => ({ value: device.id, label: device.label })))
  const label = (id: string) => state.devices.find(device => device.id === id)?.label ?? id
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

  function showConfigurationHistory(filters: ConfigurationFilters) {
    mappingDetail.value = undefined
    navigate('configurationHistory', filters)
  }

  async function selectProject(id: string | undefined) {
    if (id === state.project) return
    dialog.value = null
    error.value = ''
    state.selectProject(id)
    await refresh(true).catch(report)
  }

  onMounted(() => void refresh().catch(report))
  watch(
    [() => state.phase, () => state.project, () => state.permissionsReady, () => state.canReadSnapshot],
    ([phase, project, permissionsReady, canReadSnapshot], _, cleanup) => {
      if (phase !== 'ready' || !permissionsReady) return
      if (!canReadSnapshot) {
        const interval = setInterval(() => {
          if (!busy.value && !pendingRefresh) void refresh().catch(() => undefined)
        }, 30_000)
        cleanup(() => clearInterval(interval))
        return
      }
      const stream = new AbortController()
      cleanup(() => stream.abort())
      followConsoleEvents(stream.signal, {
        refresh: () => refresh(),
        refreshReady: () => !busy.value && !pendingRefresh,
        current: () => {
          if (state.phase !== 'ready' || state.project !== project || !state.canReadSnapshot) return
          state.status = { ...state.status }
          state.statusObservedAt = Date.now()
        },
        snapshot: snapshot => {
          if (state.phase !== 'ready' || state.project !== project || !state.canReadSnapshot) return
          Object.assign(state, { status: snapshot.status, devices: snapshot.clients, mappings: snapshot.mappings, statusObservedAt: Date.now() })
        },
      })
    },
  )

  async function perform(action: () => Promise<void>) {
    if (busy.value) return
    error.value = ''
    busy.value = true
    try { await action() } catch (reason) { report(reason) } finally { busy.value = false }
  }

  function login() {
    const { captchaLoading, captchaRequired, captchaSubmission, retryCaptcha } = loginCaptchaState
    const captcha = captchaSubmission()
    if (captchaLoading.value || (captchaRequired.value && (!captcha || !/^\d{6}$/.test(captcha.answer)))) return
    return perform(async () => {
      const { username, password } = loginForm
      try {
        await credentialApi('/login', 'POST', { username, password, captcha })
      } catch (reason) {
        if (username === loginForm.username) await retryCaptcha(reason, captcha !== undefined)
        throw reason
      }
      loginForm.password = ''
      await refresh()
    })
  }

  function logout() {
    return perform(async () => {
      await api('/logout', 'POST')
      state.clear()
      resetLocation()
    })
  }

  function submit() {
    if (!canSubmitDialog.value) return
    return perform(async () => {
      if (dialog.value === 'mapping') {
        if (!mapping.label.trim() || !mapping.path.trim() || !mapping.provider) {
          throw new Error('请填写名称、映射标识并选择目标客户端')
        }
        const payload: MappingDraftInput = {
          label: mapping.label.trim(), path: mapping.path.trim(), kind: mapping.kind,
          provider: mapping.provider, target: targetAuthority(mappingTargetAddress), enabled: mapping.enabled,
          relay_protocol: mqttMappingAccess.value ? undefined : mapping.relay_protocol ?? undefined,
          relay_compression: mapping.relay_compression ?? undefined,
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
          Object.assign(payload, targetSettings(payload.kind, mappingTargetProtocol.value, mappingTargetIdleMs.value, mappingTargetAdapter.value))
          if (payload.kind === mappingTargetProtocol.value && (payload.kind === 'tcp' || mapping.proxy_protocol === 'v2')) {
            payload.proxy_protocol = mapping.proxy_protocol ?? undefined
          }
          if (payload.kind === 'udp' && mappingTargetProtocol.value === 'udp' && udpMode.value === 'request') {
            if (!Number.isInteger(udpPolicy.responses) || !Number.isInteger(udpPolicy.timeout_ms)) {
              throw new Error('请填写响应次数和超时')
            }
            payload.udp_policy = { ...udpPolicy }
          }
        }
        if (editingMapping.value && payload.enabled && editingRevision.value !== undefined) {
          const saved = await api<MappingConfigVersion>('/mapping-changes', 'POST', {
            expected_revision: editingRevision.value, mapping: payload,
          }).catch(preserveMappingDraft)
          mappingDetailPath.value = payload.path
          if (saved.config_state === 'applied') message.success('映射变更已生效')
          else if (saved.config_state === 'failed') message.error(saved.config_error || '映射变更生效失败')
          else message.info('已提交映射变更，详情会显示生效进度')
        } else if (editingMapping.value) {
          const query = new URLSearchParams({ expected_revision: editingRevision.value ?? '0' })
          await api('/mappings' + payload.path + '?' + query, 'PUT', payload).catch(preserveMappingDraft)
          message.success('映射已更新')
        } else {
          const saved = await api<MappingConfigVersion>('/mappings', 'POST', payload)
          if (ingress.value === 'visitor') {
            mappingDetailTab.value = 'access'
            mappingDetailPath.value = payload.path
          }
          if (saved.config_state === 'pending' || saved.config_state === 'committed') {
            mappingDetailPath.value = payload.path
            message.info('已保存映射，正在等待客户端确认')
          } else {
            message.success('映射已创建')
          }
        }
      } else if (dialog.value === 'device') {
        const client = await createClient(newDevice)
        if (state.can('clients.key')) createdClient.value = client
        message.success('已添加客户端')
      } else if (dialog.value === 'account') {
        await credentialApi('/accounts', 'POST', newAccount)
        message.success('账号已创建')
      } else if (dialog.value === 'password' || state.phase === 'change') {
        await credentialApi('/password', 'POST', change)
        state.clear()
        message.success('密码已更改，请重新登录')
      }
      dialog.value = null
      await refresh(true)
    })
  }

  function openDevice() {
    error.value = ''
    Object.assign(newDevice, { label: '', access: defaultAccess() })
    dialog.value = 'device'
  }

  function openMapping(row?: Mapping, mode: 'visitor' | 'native' = 'native', fromDetails = false) {
    if (!state.can(row ? 'mappings.edit' : 'mappings.create')) return
    error.value = ''
    editingMapping.value = row !== undefined
    nestedMappingEditor.value = fromDetails
    editingRevision.value = row?.desired_revision
    if (!fromDetails && row?.path === mappingDetailPath.value) mappingDetailPath.value = undefined
    const draft: MappingDraftInput | undefined = row?.desired_mapping ?? row
    originalNativeMapping.value = row?.port == null ? undefined : row
    ingress.value = draft ? (draft.port == null ? 'visitor' : 'native') : mode
    udpMode.value = draft?.udp_policy ? 'request' : 'session'
    Object.assign(udpPolicy, draft?.udp_policy ?? { responses: 1, timeout_ms: 3000 })
    Object.assign(mapping, {
      path: draft?.path ?? '', label: draft?.label ?? '', kind: draft?.kind ?? (mode === 'visitor' ? 'stcp' : 'tcp'),
      provider: draft?.provider ?? '', port: draft?.port,
      proxy_protocol: draft?.proxy_protocol ?? null,
      relay_protocol: draft?.relay_protocol ?? undefined,
      relay_compression: draft?.relay_compression ?? undefined,
      target: draft?.target ?? '', enabled: draft?.enabled ?? true,
    })
    const target = splitTarget(draft?.target ?? '')
    mappingTargetAddress.host = target.host
    mappingTargetAddress.port = target.port
    mappingTargetProtocol.value = draft?.target_protocol ?? (draft?.kind === 'udp' ? 'udp' : 'tcp')
    mappingTargetIdleMs.value = draft?.target_idle_ms ?? 30000
    mappingTargetAdapter.value = { ...defaultAdapter(), ...draft?.target_adapter }
    initialMappingDraft.value = mappingDraft()
    dialog.value = 'mapping'
  }

  async function retryMapping(row: Mapping) {
    mappingDetail.value = undefined
    await toggle(row, true)
  }

  function toggle(row: Mapping, enabled?: boolean) {
    if (!state.can('mappings.edit')) return
    const activating = row.config_state === 'pending' || row.config_state === 'committed'
    const next = enabled ?? !(row.enabled || (activating && row.desired_mapping?.enabled))
    if (!next) {
      disablingMappingPath.value = row.path
      return
    }
    return perform(async () => {
      const saved = await api<Partial<MappingConfigVersion>>('/mappings' + row.path, 'PATCH', {
        enabled: next, expected_revision: row.desired_revision ?? '0',
      })
      if (saved.config_state === 'pending' || saved.config_state === 'committed') {
        message.info('等待客户端确认后启用')
      }
      await refresh(true)
    })
  }

  return {
    state, panel, visiblePanels, rotationDevice, dialog, dialogDirty, canSubmitDialog, error, busy, loginForm, newAccount, ...loginCaptchaState,
    newDevice, createdClient, change, isAdmin, canMaintain, titles, mapping, mappingProvider, mqttMappingAccess,
    mappingTargetAddress, mappingTargetProtocol, mappingTargetIdleMs, mappingTargetAdapter,
    ingress, udpMode, udpPolicy, mappingDetail, mappingDetailTab, detailMetrics, native,
    portHint, publicPort, editingMapping, nestedMappingEditor, originalNativeMapping,
    currentNativePort, isPrivate, kindOptions,
    clientOptions, label, refresh, selectPanel, selectProject, configurationFilters, showConfigurationHistory, perform, login, logout, submit,
    openDevice, openMapping, retryMapping, toggle,
    mappingVersionsPath, versionMapping, disablingMappingPath, disablingMapping,
  }
}
