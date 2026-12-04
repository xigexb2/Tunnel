import { computed, inject, onScopeDispose, provide, ref, shallowRef, watch } from 'vue'
import type { InjectionKey } from 'vue'
import { ConfigProvider, theme } from 'ant-design-vue'
import type { ThemeConfig } from 'ant-design-vue/es/config-provider/context'
import { VxeUI } from '@vxe-ui/core'

type Appearance = 'light' | 'dark'
type AppearanceMode = Appearance | 'system'
const preferenceKey = 'tunnel-console-appearance'
const context: InjectionKey<ReturnType<typeof createConsoleAppearance>> = Symbol('console-appearance')

function readPreference(): Appearance | undefined {
  try {
    const value = window.localStorage.getItem(preferenceKey)
    if (value === 'light' || value === 'dark') return value
  } catch {
    // 存储不可用时以系统主题为默认值。
  }
}

function createConsoleAppearance() {
  const media = window.matchMedia('(prefers-color-scheme: dark)')
  const systemDark = ref(media.matches)
  const preference = ref(readPreference())
  const isDark = computed(() => preference.value ? preference.value === 'dark' : systemDark.value)
  const antTheme = shallowRef<ThemeConfig>()
  const onSystemThemeChange = (event: MediaQueryListEvent) => { systemDark.value = event.matches }
  const onStoredThemeChange = (event: StorageEvent) => {
    if (event.key === preferenceKey || event.key === null) preference.value = readPreference()
  }

  function setMode(mode: AppearanceMode) {
    preference.value = mode === 'system' ? undefined : mode
    try {
      if (mode === 'system') window.localStorage.removeItem(preferenceKey)
      else window.localStorage.setItem(preferenceKey, mode)
    } catch {
      // 存储不可用时保留当前页面内的主题选择。
    }
  }

  const mode = computed({ get: (): AppearanceMode => preference.value ?? 'system', set: setMode })

  function toggleTheme() {
    setMode(isDark.value ? 'light' : 'dark')
  }

  watch(isDark, (dark) => {
    const root = document.documentElement
    const appearance = dark ? 'dark' : 'light'
    root.dataset.consoleTheme = appearance
    const styles = getComputedStyle(root)
    const color = (name: string) => styles.getPropertyValue(`--console-${name}`).trim()
    const config: ThemeConfig = {
      algorithm: dark ? theme.darkAlgorithm : theme.defaultAlgorithm,
      token: {
        borderRadius: 8,
        borderRadiusLG: 14,
        controlHeight: 36,
        fontSize: 14,
        colorPrimary: color('primary'),
        colorPrimaryHover: color('primary-hover'),
        colorPrimaryActive: color('primary-active'),
        colorPrimaryBg: color('selected'),
        colorPrimaryBgHover: color('selected-hover'),
        colorLink: color('link'),
        colorLinkHover: color('link'),
        colorSuccess: color('success'),
        colorSuccessBg: color('success-bg'),
        colorSuccessBorder: color('success-border'),
        colorInfo: color('info'),
        colorInfoBg: color('info-bg'),
        colorInfoBorder: color('info-border'),
        colorWarning: color('warning'),
        colorWarningBg: color('warning-bg'),
        colorWarningBorder: color('warning-border'),
        colorError: color('danger'),
        colorErrorBg: color('danger-bg'),
        colorErrorBorder: color('danger-border'),
        colorBgLayout: color('background'),
        colorBgContainer: color('surface'),
        colorBgElevated: color('elevated'),
        colorBgMask: color('mask'),
        colorBgTextHover: color('hover'),
        colorFillAlter: color('surface-muted'),
        boxShadowSecondary: color('overlay-shadow'),
        colorBorder: color('control-border'),
        colorBorderSecondary: color('border'),
        colorText: color('text'),
        colorTextSecondary: color('muted'),
        colorTextTertiary: color('muted'),
        colorTextPlaceholder: color('placeholder'),
        fontFamily: styles.getPropertyValue('--console-font').trim(),
      },
      components: {
        Button: { colorTextLightSolid: color('on-primary') },
        Drawer: { colorBgElevated: color('surface') },
        Modal: { colorBgElevated: color('surface') },
      },
    }
    antTheme.value = config

    // 静态消息、确认弹窗及 VXE 表格使用与页面相同的主题。
    const staticTheme = { ...config, primaryColor: color('primary') }
    ConfigProvider.config({ theme: staticTheme })
    VxeUI.setTheme(appearance)
  }, { immediate: true, flush: 'sync' })

  media.addEventListener('change', onSystemThemeChange)
  window.addEventListener('storage', onStoredThemeChange)
  onScopeDispose(() => {
    media.removeEventListener('change', onSystemThemeChange)
    window.removeEventListener('storage', onStoredThemeChange)
  })

  return { antTheme, isDark, mode, toggleTheme }
}

export function useConsoleAppearance() {
  const existing = inject(context, undefined)
  if (existing) return existing
  const appearance = createConsoleAppearance()
  provide(context, appearance)
  return appearance
}
