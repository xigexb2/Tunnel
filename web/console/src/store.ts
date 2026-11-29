import { defineStore } from 'pinia'
import { ApiError, api, type Account, type Device, type Mapping, type Status } from './api'

export const useConsole = defineStore('console', {
  state: () => ({
    phase: 'loading' as 'loading' | 'login' | 'change' | 'ready' | 'error',
    account: null as Account | null,
    accounts: [] as Account[],
    status: { online: 0, upload: '0', download: '0' } as Status,
    devices: [] as Device[],
    mappings: [] as Mapping[],
  }),
  actions: {
    clear() {
      this.account = null
      this.accounts = []
      this.devices = []
      this.mappings = []
      this.status = { online: 0, upload: '0', download: '0' }
      this.phase = 'login'
    },
    async refresh() {
      try {
        const account = await api<Account>('/me')
        if (account.must_change) {
          this.clear()
          Object.assign(this, { account, phase: 'change' })
          return
        }
        const [status, devices, mappings, accounts] = await Promise.all([
          api<Status>('/status'), api<Device[]>('/devices'), api<Mapping[]>('/mappings'),
          account.role === 'admin' ? api<Account[]>('/accounts') : Promise.resolve([] as Account[]),
        ])
        Object.assign(this, { account, accounts, status, devices, mappings, phase: 'ready' })
      } catch (error) {
        if (error instanceof ApiError && error.status === 401) this.clear()
        else {
          if (this.phase === 'loading') this.phase = 'error'
          throw error
        }
      }
    },
  },
})
