import { computed, nextTick, onMounted, reactive, ref, watch } from 'vue'
import { message } from 'ant-design-vue'
import { ApiError, api, type Client, type Mapping, type MappingConfigVersion } from './api'
import { credentialApi } from './accounts/credential-api'
import { useSignIn } from './accounts/useSignIn'
import { verificationInput } from './accounts/verification'
import { createClient, defaultAccess } from './clients/mqtt/access'
import { clientTypeOptions, type ClientType } from './clients/client-types'
import { followConsoleEvents } from './console-events'
import type { ConfigurationFilters } from './history/configuration/api'
import { defaultAdapter, splitTarget, type MappingDraftInput, type TargetAddress, type TargetProtocol } from './operations/mapping-editor/mapping-target'
import { SERVER_PROVIDER, SERVER_PROVIDER_LABEL } from './operations/server-provider'
import { FormInputError, mappingDraftValue, mappingSubmission } from './operations/mapping-editor/mapping-submission'
import { defaultFirstDataTimeout } from './operations/mapping-editor/native-admission'
import { mappingIngress, useVisitorMapping, visitorEntry } from './operations/mapping-editor/visitor-source'
import { useConsole } from './store'
import { consoleTitles as titles, useConsoleNavigation } from './useConsoleNavigation'
import { newNativeMappingPath, preserveMappingDraft, updateMapping } from './useConsoleState/helpers'

export function useConsoleState() {
  const state = useConsole()
  const dialog = ref<'mapping' | 'device' | 'password' | 'account' | 'twoFactor' | null>(null)
  const error = ref('')
  const busy = ref(false)
  const signIn = useSignIn(() => state.phase === 'login', perform, refresh)
  const newAccount = reactive({ username: '', password: '' })
  const createdClient = ref<Pick<Client, 'id' | 'label' | 'client_type'> & { mqtt: boolean }>()
  const newDevice = reactive({ label: '', note: '', apply_global_security_group: true, client_type: 'native' as ClientType, access: defaultAccess() })
  const availableTypes = ref<ClientType[]>([])
  const typeOptions = computed(() => clientTypeOptions(availableTypes.value))
  const change = reactive({ current: '', password: '' })
  const passwordVerification = computed(() => verificationInput(change.current, state.account?.two_factor_enabled === true))
  const isAdmin = computed(() => state.account?.role === 'admin')
  const { panel, visiblePanels, configurationFilters, rotationDevice, selectPanel, navigate, resetLocation } = useConsoleNavigation({
    ready: () => state.phase === 'ready' && state.permissionsReady,
    canOpen: panel => {
      if (panel === 'endpoints') return state.can('page.endpoints')
      if (panel === 'ddns' || panel === 'dnsCredentials') return state.can('page.clients')
      if (panel === 'certificates') return state.can('page.public')
      if (panel === 'systemSettings' || panel === 'roles') return isAdmin.value
      if (panel === 'notificationTemplates') return state.can('page.notifications')
      if (panel === 'activity') return ['traffic', 'mappings', 'public', 'security'].some(page => state.can('page.' + page))
      const adminOnly = panel === 'securityManagement' || panel === 'compatClients'
      return state.can('page.' + panel) && (!adminOnly || isAdmin.value)
    },
  })
  type MappingForm = MappingDraftInput & { note: string; apply_global_security_group: boolean; apply_client_security_group: boolean }
  const mapping = reactive<MappingForm>({ path: '', label: '', note: '', apply_global_security_group: true, apply_client_security_group: true, kind: 'tcp', provider: '', target: '', enabled: true })
  const { source, resetSource, ingressProtocol, accessMode } = useVisitorMapping(mapping)
  const mappingTargetAddress = reactive<TargetAddress>({ host: '' })
  const mappingTargetProtocol = ref<TargetProtocol>('tcp')
  const mappingTargetIdleMs = ref<number | undefined>(30000)
  const mappingTargetAdapter = ref(defaultAdapter())
  const ingress = ref<'visitor' | 'native'>('native')
  const mappingProvider = computed(() => state.devices.find(device => device.id === mapping.provider))
  const udpMode = ref<'session' | 'request'>('session')
  const udpPolicy = reactive({ responses: 1, timeout_ms: 3000 })
  const mappingDetailPath = ref<string>()
  const mappingDetailTab = ref<'overview' | 'access' | 'backends'>('overview')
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
  let viewRevision = 0
  watch([panel, () => state.account?.username], ([, username], [, previousUsername]) => {
    viewRevision++
    // 同一账号切换页面时保留双因素设置，以免丢失仅显示一次的恢复码。
    if (dialog.value !== 'twoFactor' || username !== previousUsername) dialog.value = null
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
  const editingRevision = ref<string>()
  const originalNativeMapping = ref<Mapping>()
  const initialMappingDraft = ref('')
  const mappingOptions = computed(() => ({
    native: ingress.value === 'native', ingress: ingressProtocol.value,
    protocol: mappingTargetProtocol.value, idleMs: mappingTargetIdleMs.value, adapter: mappingTargetAdapter.value,
    udpPolicy: ingress.value === 'native' && mapping.kind === 'udp' && mappingTargetProtocol.value === 'udp' && udpMode.value === 'request'
      ? udpPolicy : undefined,
  }))
  function mappingDraft() {
    const { device, host, port, gateway } = source.value
    return JSON.stringify([
      mappingDraftValue(mapping, mappingTargetAddress, mappingOptions.value),
      ingress.value === 'visitor' && !editingMapping.value
        ? [device, host.trim().replace(/^\[(.+)\]$/, '$1'), port, gateway.trim()] : undefined,
    ])
  }
  const dialogDirty = computed(() => {
    if (dialog.value === 'mapping') return mappingDraft() !== initialMappingDraft.value
    if (dialog.value === 'device') return Boolean(newDevice.label.trim() || newDevice.note.trim() || !newDevice.apply_global_security_group
      || newDevice.client_type !== 'native' || newDevice.access.type !== 'direct')
    if (dialog.value === 'account') return Boolean(newAccount.username.trim() || newAccount.password)
    return dialog.value === 'password' && Boolean(change.current || change.password)
  })
  const canSubmitDialog = computed(() => {
    if (dialog.value === 'mapping') return state.can(editingMapping.value ? 'mappings.edit' : 'mappings.create')
    if (dialog.value === 'device') return state.can('clients.create')
    if (dialog.value === 'account') return state.can('accounts.manage')
    return dialog.value === 'password' || state.phase === 'change'
  })
  watch([dialog, () => state.phase, canSubmitDialog], ([active, phase, allowed]) => {
    if (active !== 'account' || !allowed) Object.assign(newAccount, { username: '', password: '' })
    if (active !== 'password' && phase !== 'change') Object.assign(change, { current: '', password: '' })
  })
  const currentNativePort = computed(() => {
    const original = originalNativeMapping.value
    return original?.provider === mapping.provider && original.kind === mapping.kind ? original.port : undefined
  })
  watch(() => mapping.kind, (kind, previous) => {
    if (kind === 'xtcp' || mappingTargetProtocol.value === mappingIngress(previous)) {
      mappingTargetProtocol.value = mappingIngress(kind)
    }
  }, { flush: 'sync' })
  watch(() => [mapping.provider, mapping.kind], () => {
    if (dialog.value !== 'mapping' || ingress.value !== 'native') return
    mapping.port = currentNativePort.value
    if (mapping.provider === SERVER_PROVIDER) mappingTargetProtocol.value = ingressProtocol.value
  }, { flush: 'sync' })
  const nativeClients = computed(() => state.devices.filter(device => device.client_type === 'native'))
  const clientOptions = computed(() => {
    const clients = nativeClients.value.map(device => ({ value: device.id, label: device.label }))
    if (ingress.value === 'native') clients.unshift({ value: SERVER_PROVIDER, label: SERVER_PROVIDER_LABEL })
    return clients
  })
  const label = (id: string) => id === SERVER_PROVIDER ? SERVER_PROVIDER_LABEL : state.devices.find(device => device.id === id)?.label ?? id
  let pendingRefresh: { work: Promise<void>; metadataOnly: boolean } | undefined

  async function refresh(afterMutation = false, metadataOnly = false) {
    if (pendingRefresh) {
      if (!afterMutation && (metadataOnly || !pendingRefresh.metadataOnly)) return pendingRefresh.work
      await pendingRefresh.work.catch(() => undefined)
    }
    pendingRefresh ??= { metadataOnly, work: state.refresh(metadataOnly).finally(() => { pendingRefresh = undefined }) }
    return pendingRefresh.work
  }

  function report(reason: unknown) {
    error.value = reason instanceof Error ? reason.message : '操作暂未完成，请稍后重试'
    if (reason instanceof FormInputError) {
      void nextTick(() => document.getElementById(reason.inputId)?.focus())
    }
  }

  /** 同步服务端确认的双因素状态，并重新读取可能已更新的账号版本。 */
  function updateTwoFactorStatus(enabled: boolean) {
    if (state.confirmTwoFactorStatus(enabled)) void refresh(true, true).catch(report)
  }

  function showConfigurationHistory(filters: ConfigurationFilters) {
    mappingDetail.value = undefined
    navigate('configurationHistory', filters)
  }

  onMounted(() => void refresh().catch(report))
  watch(
    [() => state.phase, () => state.account?.username, () => state.permissionsReady],
    ([phase, username, permissionsReady], _, cleanup) => {
      if (phase !== 'ready' || !permissionsReady) return
      const stream = new AbortController()
      cleanup(() => stream.abort())
      followConsoleEvents(stream.signal, {
        refresh: () => refresh(),
        snapshotRevision: () => state.snapshotRevision,
        refreshReady: () => !busy.value && !pendingRefresh,
        current: () => {
          if (state.phase !== 'ready' || state.account?.username !== username) return
          state.status = { ...state.status }
          state.statusObservedAt = Date.now()
        },
        snapshot: snapshot => {
          if (state.phase !== 'ready' || state.account?.username !== username) return
          Object.assign(state, { status: snapshot.status, devices: snapshot.clients, mappings: snapshot.mappings, statusObservedAt: Date.now() })
        },
      })
    },
  )

  async function perform(action: () => Promise<void>) {
    if (busy.value) return
    error.value = ''
    busy.value = true
    const revision = viewRevision
    try { await action() } catch (reason) { if (revision === viewRevision) report(reason) } finally { busy.value = false }
  }

  function logout() {
    return perform(async () => {
      await api('/logout', 'POST')
      state.clear()
      resetLocation()
    })
  }

  function submit() {
    if (!canSubmitDialog.value || (dialog.value === 'mapping' && editingMapping.value && !dialogDirty.value)) return
    return perform(async () => {
      if (dialog.value === 'mapping') {
        const payload = mappingSubmission(mapping, mappingTargetAddress, {
          ...mappingOptions.value, allowedPorts: native.value?.ports,
          appliedProtocols: originalNativeMapping.value?.business_protocols,
        })
        if (editingMapping.value) {
          const saved = await updateMapping(payload, editingRevision.value).catch(preserveMappingDraft)
          if (payload.enabled) mappingDetailPath.value = payload.path
          if (saved.config_state === 'applied') message.success('映射变更已生效')
          else if (saved.config_state === 'failed') message.error(saved.config_error || '映射变更生效失败')
          else if (saved.config_state === 'pending' || saved.config_state === 'committed') message.info('已提交映射变更，详情会显示生效进度')
          else message.success('映射已更新')
        } else {
          const saved = ingress.value === 'visitor'
            ? await api<MappingConfigVersion>('/visitor-mappings', 'POST', visitorEntry(payload, source.value))
            : await api<MappingConfigVersion>('/mappings', 'POST', payload)
          if (ingress.value === 'visitor') {
            mappingDetailTab.value = 'access'
            mappingDetailPath.value = payload.path
          }
          if (saved.config_state === 'pending' || saved.config_state === 'committed') {
            mappingDetailPath.value = payload.path
            message.info(payload.provider === SERVER_PROVIDER ? '已保存映射，等待监听生效' : '已保存映射，正在等待客户端确认')
          } else {
            message.success('映射已创建')
          }
        }
      } else if (dialog.value === 'device') {
        const revision = viewRevision
        const client = await createClient(newDevice).catch(async reason => {
          if (revision === viewRevision && reason instanceof ApiError && reason.status === 409) {
            const selectedType = newDevice.client_type
            await loadClientTypes()
            if (!availableTypes.value.includes(selectedType)) {
              throw new Error(`${reason.message}。名称已保留，当前选择为原生客户端，请确认类型后重新提交。`)
            }
          }
          throw reason
        })
        // 用户离开列表后仍然刷新已保存的数据，部署抽屉只在原页面打开。
        if (revision !== viewRevision) return refresh(true)
        if (state.can('clients.key')) createdClient.value = client
        message.success('已添加客户端')
      } else if (dialog.value === 'account') {
        const username = newAccount.username.trim()
        if (!/^[a-z0-9_-]{3,40}$/.test(username)) {
          throw new FormInputError('账号须为 3 至 40 位小写英文字母、数字、短横线或下划线', 'new-account-name')
        }
        if (!newAccount.password) throw new FormInputError('请填写临时密码', 'new-account-password')
        await credentialApi('/accounts', 'POST', { username, password: newAccount.password })
        message.success('账号已创建')
      } else if (dialog.value === 'password' || state.phase === 'change') {
        const verification = passwordVerification.value
        if (!verification) throw new FormInputError(state.account?.two_factor_enabled ? '请输入 6 位双因素验证码' : '请填写当前密码', 'change-current-password')
        if (!change.password) throw new FormInputError('请填写新密码', 'change-new-password')
        const payload = verification.code === undefined
          ? { current: verification.password, password: change.password }
          : { code: verification.code, password: change.password }
        change.current = ''
        await credentialApi('/password', 'POST', payload)
        state.clear()
        message.success('密码已更改，请重新登录')
      }
      dialog.value = null
      await refresh(true)
    })
  }

  async function loadClientTypes() {
    const { types } = await api<{ types: ClientType[] }>('/clients/types')
    availableTypes.value = types
    if (!types.includes(newDevice.client_type)) newDevice.client_type = 'native'
  }

  function openDevice() {
    return perform(async () => {
      const revision = viewRevision
      await loadClientTypes()
      if (revision !== viewRevision || !state.can('clients.create')) return
      Object.assign(newDevice, { label: '', note: '', apply_global_security_group: true, client_type: 'native', access: defaultAccess() })
      dialog.value = 'device'
    })
  }

  function openMapping(row?: Mapping, mode: 'visitor' | 'native' = 'native', fromDetails = false) {
    if (!state.can(row ? 'mappings.edit' : 'mappings.create')) return
    error.value = ''
    editingMapping.value = row !== undefined
    editingRevision.value = row?.desired_revision
    if (!fromDetails && row?.path === mappingDetailPath.value) mappingDetailPath.value = undefined
    const draft: MappingDraftInput | undefined = row?.desired_mapping ?? row
    resetSource()
    originalNativeMapping.value = row?.port == null ? undefined : row
    ingress.value = draft ? (draft.port == null ? 'visitor' : 'native') : mode
    udpMode.value = draft?.udp_policy ? 'request' : 'session'
    Object.assign(udpPolicy, draft?.udp_policy ?? { responses: 1, timeout_ms: 3000 })
    Object.assign(mapping, {
      path: draft?.path ?? (ingress.value === 'native' ? newNativeMappingPath() : ''),
      label: draft?.label ?? '', kind: draft?.kind ?? (mode === 'visitor' ? 'stcp' : 'tcp'),
      note: draft?.note ?? '',
      apply_global_security_group: draft?.apply_global_security_group ?? true,
      apply_client_security_group: draft?.apply_client_security_group ?? true,
      provider: draft?.provider ?? '', port: draft?.port,
      business_protocols: [...(draft?.business_protocols ?? [])],
      first_data_timeout_secs: draft?.first_data_timeout_secs ?? defaultFirstDataTimeout,
      server_speaks_first: draft?.server_speaks_first ?? false,
      proxy_protocol: draft?.proxy_protocol ?? null,
      relay_protocol: draft?.relay_protocol ?? undefined,
      relay_compression: draft?.relay_compression ?? undefined,
      target: draft?.target ?? '', enabled: draft?.enabled ?? true,
    })
    const target = splitTarget(draft?.target ?? '')
    mappingTargetAddress.host = target.host
    mappingTargetAddress.port = target.port
    mappingTargetProtocol.value = draft?.target_protocol ?? ingressProtocol.value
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
    state, panel, visiblePanels, rotationDevice, dialog, dialogDirty, canSubmitDialog, error, busy, newAccount, ...signIn,
    newDevice, createdClient, change, passwordVerification, updateTwoFactorStatus, isAdmin, titles, mapping, mappingProvider,
    mappingTargetAddress, mappingTargetProtocol, mappingTargetIdleMs, mappingTargetAdapter,
    source, ingressProtocol, accessMode,
    ingress, udpMode, udpPolicy, mappingDetail, mappingDetailTab, detailMetrics, native,
    portHint, publicPort, editingMapping, originalNativeMapping,
    currentNativePort, clientOptions, nativeClients, typeOptions, label, refresh, selectPanel, configurationFilters, showConfigurationHistory, perform, logout, submit,
    openDevice, openMapping, retryMapping, toggle,
    mappingVersionsPath, versionMapping, disablingMappingPath, disablingMapping,
  }
}
