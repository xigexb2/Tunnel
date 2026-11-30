import { defineStore } from 'pinia'
import { ApiError, api, setConsoleProject, type Account, type Device, type Mapping, type Project, type Status } from './api'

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

export const useConsole = defineStore('console', {
  state: () => ({
    phase: 'loading' as 'loading' | 'login' | 'change' | 'ready' | 'error',
    account: null as Account | null,
    projects: [] as Project[],
    project: undefined as string | undefined,
    accounts: [] as Account[],
    status: emptyStatus(),
    statusObservedAt: undefined as number | undefined,
    statusRequestMs: undefined as number | undefined,
    devices: [] as Device[],
    mappings: [] as Mapping[],
  }),
  actions: {
    clear() {
      setConsoleProject(undefined)
      this.account = null
      this.projects = []
      this.project = undefined
      this.accounts = []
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
        const startedAt = performance.now()
        const statusRequest = api<Status>('/status').then(status => ({
          status, statusObservedAt: Date.now(), statusRequestMs: Math.round(performance.now() - startedAt),
        }))
        const [observed, devices, mappings, accounts] = await Promise.all([
          statusRequest, api<Device[]>('/devices'), api<Mapping[]>('/mappings'),
          account.role === 'admin' && !scope ? api<Account[]>('/accounts') : Promise.resolve([] as Account[]),
        ])
        if (scope === this.project) Object.assign(this, { account, accounts, ...observed, devices, mappings, projects, phase: 'ready' })
      } catch (error) {
        if (error instanceof DOMException && error.name === 'AbortError') return
        if (error instanceof ApiError && error.status === 401) this.clear()
        else {
          if (this.phase === 'loading') this.phase = 'error'
          throw error
        }
      }
    },
  },
})
