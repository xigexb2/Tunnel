import { onMounted, onScopeDispose, ref, shallowRef, watchEffect, type Ref } from 'vue'
import { defaultSiteName, type ConsoleAppearance } from '../appearance/types'
import { version } from '../../package.json'

export const defaultBrand: ConsoleAppearance = {
  site_name: defaultSiteName, version, revision: '0', logo: null, logo_dark: null, favicon: null,
}

export function useConsoleBrand(isDark: Readonly<Ref<boolean>>) {
  const appearance = shallowRef<ConsoleAppearance>()
  const loading = ref(false)
  const lifetime = new AbortController()

  function setAppearance(next: ConsoleAppearance) {
    appearance.value = next
  }

  async function loadAppearance() {
    if (loading.value) return
    loading.value = true
    try {
      const signal = AbortSignal.any([lifetime.signal, AbortSignal.timeout(12_000)])
      const response = await fetch('/api/v1/appearance', { signal })
      if (response.ok) setAppearance(await response.json() as ConsoleAppearance)
    } catch {
      // 保留默认品牌。外观设置页允许重新读取服务端配置。
    } finally {
      loading.value = false
    }
  }

  watchEffect(() => {
    const current = appearance.value ?? defaultBrand
    document.title = `${current.site_name} 控制台`
    const icon = document.querySelector<HTMLLinkElement>('link[rel="icon"]')
    if (icon) icon.href = current.favicon ?? `${import.meta.env.BASE_URL}${isDark.value ? 'favicon-dark.ico' : 'favicon.ico'}?v=2`
  })

  onMounted(loadAppearance)
  onScopeDispose(() => lifetime.abort())
  return { appearance, loading, setAppearance, loadAppearance }
}
