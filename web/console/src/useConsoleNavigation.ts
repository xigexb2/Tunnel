import { computed, onMounted, onUnmounted, shallowRef, watch } from 'vue'
import type { ConfigurationFilters } from './history/configuration/api'
import { configurationKinds, configurationPhases } from './history/configuration/labels'

const paths = {
  overview: '/console/overview',
  monitoring: '/console/monitoring',
  mappings: '/console/mappings',
  public: '/console/public',
  certificates: '/console/certificates',
  clients: '/console/clients',
  ddns: '/console/ddns',
  rotation: '/console/rotation',
  ports: '/console/ports',
  targetPresets: '/console/target-presets',
  security: '/console/security',
  geox: '/console/geox',
  mqttRelays: '/console/mqtt-relays',
  protocols: '/console/protocols',
  diagnostics: '/console/diagnostics',
  traffic: '/console/traffic',
  activity: '/console/activity',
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
/** 管理页面标题，与导航路由逐项对应。 */
export const consoleTitles: Record<ConsolePanel, string> = {
  overview: '运行概览', monitoring: '运维监控',
  mappings: '穿透映射', clients: '客户端列表', ddns: '动态 DNS', accounts: '账号与权限',
  diagnostics: '代理诊断', ports: '端口资源', security: '安全组',
  targetPresets: '常用目标',
  protocols: '协议目录',
  public: '域名管理', certificates: '证书资源',
  traffic: '历史流量', activity: '连接活动', audit: '审计记录', configurationHistory: '配置记录', jobs: '任务调度',
  rotation: '证书轮换',
  notifications: '通知渠道', notificationTemplates: '通知模板',
  securityManagement: '安全管理', systemSettings: '系统设置',
  geox: 'GeoX 数据', mqttRelays: '中继 MQTT', downloadProxies: '代理配置',
  compatClients: '兼容客户端',
}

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
