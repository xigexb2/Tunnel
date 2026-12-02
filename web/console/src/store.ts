import { defineStore } from 'pinia'
import { ApiError, api, setConsoleProject, type Account, type Client, type Mapping, type Project, type Status } from './api'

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

type EffectivePermissions = { grants: string[] }

const statusPages = ['overview', 'mappings', 'diagnostics', 'ports']
const devicePages = ['overview', 'clients', 'mappings', 'public', 'visitors', 'rotation', 'diagnostics', 'traffic', 'configurationHistory', 'notifications']
const mappingPages = ['overview', 'mappings', 'public', 'visitors', 'security', 'diagnostics', 'traffic', 'configurationHistory', 'notifications']

function permitsPage(grants: ReadonlySet<string>, pages: string[]) {
  return pages.some(page => grants.has('page.' + page))
}

export const useConsole = defineStore('console', {
  state: () => ({
    phase: 'loading' as 'loading' | 'login' | 'change' | 'ready' | 'error',
    account: null as Account | null,
    projects: [] as Project[],
    project: undefined as string | undefined,
    accounts: [] as Account[],
    grants: new Set<string>(),
    permissionsReady: false,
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
    async refresh() {
      try {
        const account = await api<Account>('/me')
        if (account.must_change) {
          this.clear()
          Object.assign(this, { account, phase: 'change' })
          return
        }
        const projects = await api<Project[]>('/projects')
        if (this.project && !projects.some(item => item.id === this.project)) this.selectProject(undefined)
        const scope = this.project
        const permission = await api<EffectivePermissions>('/permissions')
        if (scope !== this.project) return
        const grants = new Set(permission.grants)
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
          grants.has('page.accounts') ? api<Account[]>('/accounts') : Promise.resolve([]),
        ])
        if (scope === this.project) Object.assign(this, {
          account, accounts, ...observed, devices, mappings, projects, grants, permissionsReady: true, phase: 'ready',
        })
      } catch (error) {
        if (error instanceof DOMException && error.name === 'AbortError') return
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
