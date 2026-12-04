import { defineStore } from 'pinia'
import { ApiError, api, projectRequest, setConsoleProject, type Account, type Client, type Mapping, type Project, type Status } from './api'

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
  }
}

type AccountProfile = Account & { server_version?: string }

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
    projects: [] as Project[],
    project: undefined as string | undefined,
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
    clear() {
      setConsoleProject(undefined)
      this.account = null
      this.projects = []
      this.project = undefined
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
    selectProject(id: string | undefined) {
      if (id === this.project) return
      setConsoleProject(id)
      this.project = id
      this.grants = new Set()
      this.permissionsReady = false
      this.accounts = []
      this.devices = []
      this.mappings = []
      this.status = emptyStatus()
      this.statusObservedAt = undefined
      this.statusRequestMs = undefined
    },
    async refresh(metadataOnly = false): Promise<void> {
      let scope = projectRequest().signal
      const initialScope = scope
      try {
        const account = await api<AccountProfile>('/me')
        scope.throwIfAborted()
        if (account.must_change) {
          this.clear()
          Object.assign(this, { account, phase: 'change' })
          return
        }
        const projects = await api<Project[]>('/projects')
        scope.throwIfAborted()
        if (this.project && !projects.some(item => item.id === this.project)) {
          this.selectProject(undefined)
          scope = projectRequest().signal
        }
        const permission = await api<EffectivePermissions>('/permissions')
        scope.throwIfAborted()
        const grants = new Set(permission.grants)
        const accountsRequest = grants.has('page.accounts') ? api<Account[]>('/accounts') : Promise.resolve([])
        if (metadataOnly && this.phase === 'ready' && this.permissionsReady && initialScope === scope
          && account.username === this.account?.username && account.role === this.account.role
          && grants.size === this.grants.size && [...grants].every(grant => this.grants.has(grant))) {
          const accounts = await accountsRequest
          scope.throwIfAborted()
          Object.assign(this, { account, accounts, projects })
          return
        }
        const startedAt = performance.now()
        const statusRequest = permitsPage(grants, statusPages)
          ? api<Status>('/status').then(status => ({
            status, statusObservedAt: Date.now(), statusRequestMs: Math.round(performance.now() - startedAt),
          }))
          : Promise.resolve({ status: emptyStatus(), statusObservedAt: undefined, statusRequestMs: undefined })
        const [observed, devices, mappings, accounts] = await Promise.all([
          statusRequest,
          permitsPage(grants, devicePages) ? api<Client[]>('/clients/options') : Promise.resolve([]),
          permitsPage(grants, mappingPages) ? api<Mapping[]>('/mappings') : Promise.resolve([]),
          accountsRequest,
        ])
        scope.throwIfAborted()
        Object.assign(this, {
          account, accounts, ...observed, devices, mappings, projects, grants, permissionsReady: true, phase: 'ready',
          snapshotRevision: this.snapshotRevision + 1,
        })
      } catch (error) {
        if (scope.aborted) return
        if (this.project && error instanceof ApiError && error.status === 403) {
          // 项目成员资格可能在读取列表后被撤销，确认最新列表再切回个人空间。
          const project = this.project
          this.permissionsReady = false
          const projects = await api<Project[]>('/projects').catch(() => undefined)
          if (scope.aborted) return
          if (projects && !projects.some(item => item.id === project)) {
            this.projects = projects
            this.selectProject(undefined)
            await this.refresh()
            return
          }
        }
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
