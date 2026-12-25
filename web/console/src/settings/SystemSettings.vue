<script setup lang="ts">
import { computed, defineAsyncComponent, onBeforeUnmount, ref, watch } from 'vue'
import { Radio, RadioGroup, TabPane, Tabs } from 'ant-design-vue'
import AppearanceSettings from '../appearance/AppearanceSettings.vue'
import type { ConsoleAppearance } from '../appearance/types'
import { useConsoleAppearance } from '../brand/useConsoleAppearance'
import { defaultBrand } from '../brand/useConsoleBrand'
import ActivityRetentionSettings from './ActivityRetentionSettings.vue'
import { compareVersions, fetchLatestRelease, tunnelRepositoryUrl, type LatestRelease } from './github-release'

const props = defineProps<{ appearance?: ConsoleAppearance; loading: boolean; serverVersion?: string }>()
const emit = defineEmits<{ updated: [value: ConsoleAppearance]; reload: [] }>()
const { mode } = useConsoleAppearance()
const tab = ref('general')
const info = computed(() => props.appearance ?? defaultBrand)
const BackupSettings = defineAsyncComponent(() => import('./backup/BackupSettings.vue'))
const checkingRelease = ref(false)
const release = ref<LatestRelease>()
const releaseError = ref('')
const releaseChecked = ref(false)
let releaseController: AbortController | undefined

async function checkForRelease(force = false) {
  if (!props.serverVersion || checkingRelease.value) return
  if (releaseChecked.value && !force) return
  releaseController?.abort()
  releaseController = new AbortController()
  checkingRelease.value = true
  releaseChecked.value = true
  release.value = undefined
  releaseError.value = ''
  try {
    const latest = await fetchLatestRelease(releaseController.signal)
    if (compareVersions(props.serverVersion, latest.tagName) < 0) release.value = latest
  } catch (error: unknown) {
    if (!(error instanceof DOMException && error.name === 'AbortError')) {
      releaseError.value = error instanceof Error ? error.message : '检查 GitHub 更新失败，请稍后重试'
    }
  } finally {
    checkingRelease.value = false
  }
}

watch([tab, () => props.serverVersion], ([activeTab, serverVersion]) => {
  if (activeTab === 'info' && serverVersion) void checkForRelease()
})

onBeforeUnmount(() => releaseController?.abort())
</script>

<template>
  <Tabs v-model:active-key="tab" class="system-settings-tabs">
    <TabPane key="general" tab="常用">
      <section class="settings-card" aria-labelledby="settings-theme-title">
        <h2 id="settings-theme-title">主题模式</h2>
        <p>主题模式保存在当前浏览器。</p>
        <RadioGroup v-model:value="mode" name="console-theme" aria-label="主题模式">
          <Radio value="system">跟随系统</Radio>
          <Radio value="light">浅色</Radio>
          <Radio value="dark">深色</Radio>
        </RadioGroup>
      </section>
    </TabPane>
    <TabPane key="appearance" tab="外观">
      <AppearanceSettings v-if="appearance" :appearance="appearance"
        @saved="emit('updated', $event)" @reloaded="emit('updated', $event)" />
      <a-spin v-else-if="loading" />
      <a-alert v-else type="warning" show-icon message="外观配置加载失败">
        <template #action><a-button size="small" @click="emit('reload')">重新加载</a-button></template>
      </a-alert>
    </TabPane>
    <TabPane key="info" tab="系统信息">
      <section class="settings-card" aria-label="系统信息">
        <dl class="system-info">
          <div><dt>站点名称</dt><dd>{{ info.site_name }}</dd></div>
          <div v-if="serverVersion">
            <dt>运行版本</dt>
            <dd class="system-version">
              <a :href="tunnelRepositoryUrl" target="_blank" rel="noopener noreferrer">v{{ serverVersion }}</a>
              <a-button size="small" :loading="checkingRelease" @click="checkForRelease(true)">检查更新</a-button>
            </dd>
          </div>
          <div><dt>作者</dt><dd><a class="author-link" href="https://www.xigexb.com" target="_blank" rel="noopener noreferrer">xigexb</a></dd></div>
        </dl>
        <a-alert v-if="release" class="release-alert" type="info" show-icon>
          <template #message>发现新版本 {{ release.tagName }}</template>
          <template #description>
            {{ release.name }}
            <a :href="release.url" target="_blank" rel="noopener noreferrer">查看 GitHub 发布说明</a>
          </template>
        </a-alert>
        <a-alert v-if="releaseError" class="release-alert" type="warning" show-icon :message="releaseError" />
      </section>
    </TabPane>
    <TabPane key="backup" tab="备份">
      <BackupSettings v-if="tab === 'backup'" />
    </TabPane>
    <TabPane key="activity" tab="连接活动">
      <ActivityRetentionSettings v-if="tab === 'activity'" />
    </TabPane>
  </Tabs>
</template>

<style scoped>
.system-settings-tabs :deep(.ant-tabs-tab-btn) { color: var(--console-muted); }
.system-settings-tabs :deep(.ant-tabs-tab:hover .ant-tabs-tab-btn) { color: var(--console-text); }
.system-settings-tabs :deep(.ant-tabs-tab-active .ant-tabs-tab-btn) { color: var(--console-accent-text, var(--console-link)); }
.settings-card {
  min-inline-size: 0;
  padding: clamp(16px, 3vw, 24px);
  border: 1px solid var(--console-border);
  border-radius: 12px;
  background: var(--console-surface);
}
.settings-card h2 { margin: 0; font-size: 16px; font-weight: 650; }
.settings-card p { margin: 6px 0 14px; color: var(--console-muted); }
.system-info { margin: 0; }
.system-info > div { display: grid; grid-template-columns: 7em minmax(0, 1fr); gap: 12px; padding: 12px 0; }
.system-info > div + div { border-top: 1px solid var(--console-border); }
.system-info dt { color: var(--console-muted); }
.system-info dd { margin: 0; overflow-wrap: anywhere; font-weight: 600; }
.system-version { display: flex; align-items: center; gap: 12px; font-variant-numeric: tabular-nums; }
.system-version a,
.author-link { color: inherit; text-decoration: none; }
.system-version a:hover,
.author-link:hover { color: inherit; text-decoration: none; }
.release-alert { margin-block-start: 16px; }
</style>
