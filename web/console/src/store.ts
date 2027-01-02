import { defineStore } from 'pinia'
import { ApiError, api, consoleSessionSignal, resetConsoleSession, type Account, type Client, type Mapping, type Status } from './api'

function emptyStatus(): Status {
  return {
    online: 0,
    work_latency: null,
    native: null,
    route_metrics: {},
    upload: '0',
    download: '0',
    udp_active: 0,
    datagrams_up: '0',
    datagrams_down: '0',
    endpoint: {
      total: 0,
      online: 0,
      offline: 0,
      disabled: 0,
      upload: '0',
      download: '0',
      traffic_available: false,
    },
  }
}

/** 兼容服务端尚未返回新统计字段的快照，保证管理台降级渲染而不是整页崩溃。 */
function normalizeStatus(value: unknown): Status {
  const input = (value && typeof value === 'object' ? value : {}) as Partial<Status> & {
    online_devices?: number
  }
  const fallback = emptyStatus()
  const endpoint = input.endpoint && typeof input.endpoint === 'object'
    ? { ...fallback.endpoint, ...input.endpoint }
    : fallback.endpoint
  return {
    ...fallback,
    ...input,
    online: typeof input.online === 'number'
      ? input.online
      : typeof input.online_devices === 'number' ? input.online_devices : fallback.online,
    upload: typeof input.upload === 'string' ? input.upload : fallback.upload,
    download: typeof input.download === 'string' ? input.download : fallback.download,
    datagrams_up: typeof input.datagrams_up === 'string' ? input.datagrams_up : fallback.datagrams_up,
    datagrams_down: typeof input.datagrams_down === 'string' ? input.datagrams_down : fallback.datagrams_down,
    route_metrics: input.route_metrics && typeof input.route_metrics === 'object' ? input.route_metrics : {},
    endpoint,
  }
}

type AccountProfile = Account & { server_version?: string; two_factor_enabled?: boolean }

type EffectivePermissions = { grants: string[] }

const statusPages = ['overview', 'mappings', 'diagnostics', 'ports']
const devicePages = ['overview', 'clients', 'mappings', 'public', 'rotation', 'diagnostics', 'traffic', 'configurationHistory', 'notifications']
const mappingPages = ['overview', 'mappings', 'public', 'security', 'diagnostics', 'traffic', 'configurationHistory', 'notifications']

function permitsPage(grants: ReadonlySet<string>, pages: string[]) {
  return pages.some(page => grants.has('page.' + page))
}

export const useConsole = defineStore('console', {
  state: () => ({
    phase: 'loading' as 'loading' | 'login' | 'change' | 'ready' | 'error',
    account: null as AccountProfile | null,
    accounts: [] as Account[],
    grants: new Set<string>(),
    permissionsReady: false,
    snapshotRevision: 0,
    status: emptyStatus(),
    statusObservedAt: undefined as number | undefined,
    statusRequestMs: undefined as number | undefined,
    devices: [] as Client[],
    mappings: [] as Mapping[],
  }),
  getters: {
    can: state => (permission: string) => state.permissionsReady && state.grants.has(permission),
    canReadSnapshot: state => state.permissionsReady && permitsPage(state.grants, statusPages)
      && permitsPage(state.grants, devicePages) && permitsPage(state.grants, mappingPages),
  },
  actions: {
    /** 同步当前账号经双因素接口确认的状态，并标记资料快照已经更新。 */
    confirmTwoFactorStatus(enabled: boolean) {
      const account = this.account
      if (!account) return false
      this.account = { ...account, two_factor_enabled: enabled }
      return account.two_factor_enabled !== enabled
    },
    clear() {
      resetConsoleSession()
      this.account = null
      this.accounts = []
      this.grants = new Set()
      this.permissionsReady = false
      this.devices = []
      this.mappings = []
      this.status = emptyStatus()
      this.statusObservedAt = undefined
      this.statusRequestMs = undefined
      this.phase = 'login'
    },
    async refresh(metadataOnly = false): Promise<void> {
      const initialProfile = this.account
      let scope = consoleSessionSignal()
      try {
        const account = await api<AccountProfile>('/me')
        scope.throwIfAborted()
        if (account.must_change) {
          this.clear()
          Object.assign(this, { account, phase: 'change' })
          return
        }
        if (this.account && this.account.username !== account.username) {
          this.clear()
          this.phase = 'loading'
          scope = consoleSessionSignal()
        }
        const permission = await api<EffectivePermissions>('/permissions')
        scope.throwIfAborted()
        const grants = new Set(permission.grants)
        const accountsRequest = grants.has('page.accounts') ? api<Account[]>('/accounts') : Promise.resolve([])
        const preserveConfirmedTwoFactorStatus = () => {
          const current = this.account
          // 若刷新期间已确认双因素状态，避免稍后返回的资料快照把它覆盖。
          if (current !== initialProfile && current?.username === account.username) {
            account.two_factor_enabled = current.two_factor_enabled
          }
        }
        if (metadataOnly && this.phase === 'ready' && this.permissionsReady
          && account.username === this.account?.username && account.role === this.account.role
          && grants.size === this.grants.size && [...grants].every(grant => this.grants.has(grant))) {
          const accounts = await accountsRequest
          scope.throwIfAborted()
          preserveConfirmedTwoFactorStatus()
          Object.assign(this, { account, accounts })
          return
        }
        const startedAt = performance.now()
        const statusRequest = permitsPage(grants, statusPages)
          ? api<Status>('/status').then(status => ({
            status: normalizeStatus(status), statusObservedAt: Date.now(), statusRequestMs: Math.round(performance.now() - startedAt),
          }))
          : Promise.resolve({ status: emptyStatus(), statusObservedAt: undefined, statusRequestMs: undefined })
        const [observed, devices, mappings, accounts] = await Promise.all([
          statusRequest,
          permitsPage(grants, devicePages) ? api<Client[]>('/clients/options') : Promise.resolve([]),
          permitsPage(grants, mappingPages) ? api<Mapping[]>('/mappings') : Promise.resolve([]),
          accountsRequest,
        ])
        scope.throwIfAborted()
        preserveConfirmedTwoFactorStatus()
        Object.assign(this, {
          account, accounts, ...observed, devices, mappings, grants, permissionsReady: true, phase: 'ready',
          snapshotRevision: this.snapshotRevision + 1,
        })
      } catch (error) {
        if (scope.aborted) return
        if (error instanceof ApiError && error.status === 401) this.clear()
        else {
          if (!this.permissionsReady || error instanceof ApiError && error.status === 403) {
            this.permissionsReady = false
            this.phase = 'error'
          }
          throw error
        }
      }
    },
  },
})
