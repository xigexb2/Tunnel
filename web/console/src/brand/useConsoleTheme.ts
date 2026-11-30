import { onMounted, onUnmounted, shallowRef } from 'vue'
import { ConfigProvider, theme } from 'ant-design-vue'
import type { ThemeConfig } from 'ant-design-vue/es/config-provider/context'
import { VxeUI } from '@vxe-ui/core'

export function useConsoleTheme() {
  const preference = window.matchMedia('(prefers-color-scheme: dark)')
  const activeTheme = shallowRef<ThemeConfig>()

  function syncTheme() {
    const dark = preference.matches
    const styles = getComputedStyle(document.documentElement)
    const color = (name: string) => styles.getPropertyValue(`--console-${name}`).trim()
    const nextTheme = {
      primaryColor: color('primary'),
      algorithm: dark ? theme.darkAlgorithm : theme.defaultAlgorithm,
      token: {
        borderRadius: 8,
        colorPrimary: color('primary'),
        colorLink: color('link'),
        colorBgLayout: color('background'),
        colorBgContainer: color('surface'),
        colorBgElevated: color('surface'),
        colorBorderSecondary: color('border'),
        colorText: color('text'),
        colorTextSecondary: color('muted'),
        colorTextLightSolid: color('on-primary'),
      },
      components: {
        Menu: {
          colorItemBgSelected: color('selected'),
          colorItemBgHover: color('surface-muted'),
        },
      },
    }
    activeTheme.value = nextTheme
    // 同步独立渲染的消息提示和确认对话框，以及 VXE 表格主题
    ConfigProvider.config({ theme: nextTheme })
    VxeUI.setTheme(dark ? 'dark' : 'light')

    // 直接更新标签页图标，支持浏览器运行中切换主题
    const icon = document.querySelector<HTMLLinkElement>('link[rel="icon"]')
    const iconPath = `${import.meta.env.BASE_URL}${dark ? 'favicon-dark.ico' : 'favicon.ico'}?v=1`
    if (icon && icon.getAttribute('href') !== iconPath) icon.href = iconPath
  }

  onMounted(() => {
    syncTheme()
    preference.addEventListener('change', syncTheme)
  })
  onUnmounted(() => preference.removeEventListener('change', syncTheme))
  return activeTheme
}
