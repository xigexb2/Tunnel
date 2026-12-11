import { computed, onMounted, onUnmounted, shallowRef, watch } from 'vue'
import type { ConfigurationFilters } from './history/configuration/api'
import { configurationKinds, configurationPhases } from './history/configuration/labels'

const paths = {
  overview: '/console/overview',
  monitoring: '/console/monitoring',
  mappings: '/console/mappings',
  public: '/console/public',
  clients: '/console/clients',
  rotation: '/console/rotation',
  ports: '/console/ports',
  targetPresets: '/console/target-presets',
  security: '/console/security',
  geox: '/console/geox',
  mqttRelays: '/console/mqtt-relays',
  protocols: '/console/protocols',
  diagnostics: '/console/diagnostics',
  traffic: '/console/traffic',
  audit: '/console/audit',
  configurationHistory: '/console/configuration-history',
  jobs: '/console/jobs',
  notifications: '/console/notifications',
  notificationTemplates: '/console/notification-templates',
  accounts: '/console/accounts',
  securityManagement: '/console/security-management',
  systemSettings: '/console/settings',
  downloadProxies: '/console/download-proxies',
  compatClients: '/console/compat-clients',
} as const

export type ConsolePanel = keyof typeof paths
export { paths as consolePaths }
const panelsByPath = new Map<string, ConsolePanel>(
  (Object.keys(paths) as ConsolePanel[]).map(panel => [paths[panel], panel]),
)

type NavigationAccess = {
  ready: () => boolean
  canOpen: (panel: ConsolePanel) => boolean
}

export function useConsoleNavigation(access: NavigationAccess) {
  const location = shallowRef(new URL(window.location.href))
  const requestedPanel = computed(() => panelsByPath.get(location.value.pathname.replace(/\/$/, '')))
  const visiblePanels = computed(() => (Object.keys(paths) as ConsolePanel[]).filter(access.canOpen))
  const panel = computed(() => {
    const target = requestedPanel.value
    return target && access.canOpen(target) ? target : visiblePanels.value[0]
  })
  const configurationFilters = computed<ConfigurationFilters | undefined>(() => {
    if (panel.value !== 'configurationHistory') return
    const query = location.value.searchParams
    return {
      kind: configurationKinds.find(option => option.value === query.get('kind'))?.value as ConfigurationFilters['kind'],
      resource: query.get('resource') || undefined,
      device: query.get('device') || undefined,
      operation_id: query.get('operation_id') || undefined,
      phase: configurationPhases.find(option => option.value === query.get('phase'))?.value as ConfigurationFilters['phase'],
    }
  })
  const rotationDevice = computed(() => panel.value === 'rotation'
    ? location.value.searchParams.get('device') || undefined
    : undefined)

  function readLocation() {
    location.value = new URL(window.location.href)
  }

  function writeLocation(path: string, replace = false) {
    const href = window.location.href
    if (new URL(path, href).href === href) return
    if (replace) window.history.replaceState(null, '', path)
    else window.history.pushState(null, '', path)
    readLocation()
  }

  function navigate(target: ConsolePanel, params?: ConfigurationFilters) {
    if (!access.canOpen(target)) return
    const query = new URLSearchParams()
    for (const [key, value] of Object.entries(params ?? {})) {
      if (value) query.set(key, value)
    }
    const search = query.toString()
    writeLocation(search ? `${paths[target]}?${search}` : paths[target])
  }

  function selectPanel(event: { key: string | number }) {
    if (Object.hasOwn(paths, event.key)) navigate(event.key as ConsolePanel)
  }

  // 登录前保留直达链接，认证后修正入口路径并应用页面权限
  watch([location, access.ready, panel], () => {
    if (!access.ready() || !panel.value) return
    const search = requestedPanel.value === panel.value ? location.value.search : ''
    writeLocation(paths[panel.value] + search, true)
  }, { immediate: true })
  onMounted(() => window.addEventListener('popstate', readLocation))
  onUnmounted(() => window.removeEventListener('popstate', readLocation))

  return {
    panel, visiblePanels, configurationFilters, rotationDevice, selectPanel, navigate,
    resetLocation: () => writeLocation('/', true),
  }
}
