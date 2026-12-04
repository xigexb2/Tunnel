<script setup lang="ts">
import { computed, onUnmounted, reactive, ref, shallowRef, watch } from 'vue'
import { accountApi, ApiError } from '../api'
import markLight from '../brand/logo-mark.svg?no-inline'
import markDark from '../brand/logo-mark-dark.svg?no-inline'
import { useConsoleAppearance } from '../brand/useConsoleAppearance'
import AppearanceAssetField from './AppearanceAssetField.vue'
import AppearancePreview from './AppearancePreview.vue'
import {
  appearanceImageUrl, appearancePath, defaultSiteName, maximumAppearanceImageKiB, maximumSiteNameLength,
  type AppearanceAsset, type AppearanceAssetChanges, type AppearanceImage, type ConsoleAppearance,
} from './types'

const props = defineProps<{ appearance: ConsoleAppearance }>()
const emit = defineEmits<{ saved: [value: ConsoleAppearance]; reloaded: [value: ConsoleAppearance] }>()
const { isDark } = useConsoleAppearance()
const lifetime = new AbortController()
const baseline = shallowRef(props.appearance)
const siteName = ref(props.appearance.site_name)
const changes = shallowRef<AppearanceAssetChanges>({})
const reading = reactive({ logo: false, logo_dark: false, favicon: false })
const assets = [
  { key: 'logo', label: '站点图标', formats: ['svg', 'png'], hint: 'SVG 或 PNG，建议用透明背景的正方形图标' },
  { key: 'logo_dark', label: '深色图标', formats: ['svg', 'png'], hint: 'SVG 或 PNG，未上传时沿用站点图标' },
  { key: 'favicon', label: '浏览器图标', formats: ['ico'], hint: 'ICO 格式，建议包含 32 × 32 尺寸' },
] as const
const busy = ref<'save' | 'reload' | null>(null)
const error = ref('')
const feedback = ref('')
const conflict = ref(false)
const restoreOpen = ref(false)
const assetFieldsKey = ref(0)

const trimmedName = computed(() => siteName.value.trim())
const nameLength = computed(() => Array.from(trimmedName.value).length)
const nameInvalid = computed(() => nameLength.value < 1 || nameLength.value > maximumSiteNameLength)
const nameEdited = computed(() => trimmedName.value !== baseline.value.site_name)
const dirty = computed(() => nameEdited.value || assets.some(({ key }) => {
  const value = changes.value[key]
  return value !== undefined && (value !== null || baseline.value[key] !== null)
}))
const editingBlocked = computed(() => Boolean(busy.value) || Object.values(reading).some(Boolean))
const atDefaults = computed(() => trimmedName.value === defaultSiteName && assets.every(asset => !editedImage(asset.key)))
const lightFavicon = import.meta.env.BASE_URL + 'favicon.ico?v=2'
const darkFavicon = import.meta.env.BASE_URL + 'favicon-dark.ico?v=2'
const logos = computed(() => [
  editedImage('logo') ?? markLight,
  editedImage('logo_dark') ?? editedImage('logo') ?? markDark,
] as const)
const favicons = computed(() => [
  editedImage('favicon') ?? lightFavicon,
  editedImage('favicon') ?? darkFavicon,
] as const)
const currentThumbnail = computed(() => ({
  logo: logos.value[0],
  logo_dark: logos.value[1],
  favicon: favicons.value[isDark.value ? 1 : 0],
}))

function editedImage(key: AppearanceAsset): string | null {
  const value = changes.value[key]
  if (value === undefined) return baseline.value[key]
  return value === null ? null : appearanceImageUrl(value)
}

function chooseImage(key: AppearanceAsset, image: AppearanceImage | null) {
  const next = { ...changes.value }
  if (image === null && !baseline.value[key]) delete next[key]
  else next[key] = image
  changes.value = next
  feedback.value = ''
}

function adopt(value: ConsoleAppearance) {
  baseline.value = value
  siteName.value = value.site_name
  changes.value = {}
  assetFieldsKey.value += 1
  error.value = ''
  feedback.value = ''
  conflict.value = false
}

function restoreDefaults() {
  if (editingBlocked.value) return
  restoreOpen.value = false
  siteName.value = defaultSiteName
  changes.value = { logo: null, logo_dark: null, favicon: null }
  assetFieldsKey.value += 1
  error.value = ''
  feedback.value = ''
}

async function save() {
  if (!dirty.value || nameInvalid.value || editingBlocked.value || conflict.value) return
  error.value = ''
  feedback.value = ''
  busy.value = 'save'
  const { signal } = lifetime
  try {
    const value = await accountApi<ConsoleAppearance>(appearancePath, 'PUT', {
      revision: baseline.value.revision,
      site_name: trimmedName.value,
      ...changes.value,
    }, signal)
    signal.throwIfAborted()
    adopt(value)
    emit('saved', value)
    feedback.value = '外观设置已保存'
  } catch (reason) {
    if (signal.aborted) return
    conflict.value = reason instanceof ApiError && reason.status === 409
    error.value = conflict.value ? '外观设置已被更新。加载最新配置后，可核对当前草稿并重新保存。'
      : reason instanceof Error ? reason.message : '外观设置保存失败'
  } finally {
    busy.value = null
  }
}

async function reloadLatest() {
  if (editingBlocked.value) return
  error.value = ''
  feedback.value = ''
  busy.value = 'reload'
  const { signal } = lifetime
  try {
    const value = await accountApi<ConsoleAppearance>(appearancePath, 'GET', undefined, signal)
    signal.throwIfAborted()
    if (!nameEdited.value) siteName.value = value.site_name
    baseline.value = value
    conflict.value = false
    emit('reloaded', value)
    feedback.value = '已加载最新配置，请核对草稿'
  } catch (reason) {
    if (!signal.aborted) error.value = reason instanceof Error ? reason.message : '外观设置加载失败'
  } finally {
    busy.value = null
  }
}

watch(() => props.appearance, value => {
  if (value.revision === baseline.value.revision) return
  if (!dirty.value) adopt(value)
  else {
    conflict.value = true
    error.value = '外观设置已被更新。加载最新配置后，可核对当前草稿并重新保存。'
  }
})
onUnmounted(() => lifetime.abort())
</script>

<template>
  <section class="appearance-page" aria-label="外观设置" :aria-busy="Boolean(busy)">
    <form class="appearance-form" @submit.prevent="save">
      <h3>站点品牌</h3>
      <a-alert v-if="error" type="error" show-icon :message="error">
        <template v-if="conflict" #action>
          <a-button size="small" :loading="busy === 'reload'" :disabled="editingBlocked" @click="reloadLatest">
            加载最新配置
          </a-button>
        </template>
      </a-alert>
      <div class="site-name-field">
        <label for="appearance-site-name">网站名称</label>
        <a-input id="appearance-site-name" v-model:value="siteName" :maxlength="120" autocomplete="off" required
          :disabled="Boolean(busy)" :status="nameInvalid ? 'error' : undefined"
          :aria-invalid="nameInvalid" aria-describedby="appearance-name-hint" @change="feedback = ''" />
        <div id="appearance-name-hint" class="name-hint" :class="{ 'name-hint--error': nameInvalid }">
          <span>{{ nameInvalid ? '请输入 1 至 48 个字符' : '显示在管理台、登录页和浏览器标签页' }}</span>
          <span>{{ nameLength }} / {{ maximumSiteNameLength }}</span>
        </div>
      </div>
      <div class="appearance-assets" :key="assetFieldsKey">
        <AppearanceAssetField v-for="asset in assets" :key="asset.key" :field-id="asset.key" :label="asset.label"
          :formats="asset.formats" :hint="asset.hint + ' · 最大 ' + maximumAppearanceImageKiB + ' KiB'" :image="currentThumbnail[asset.key]"
          :customized="Boolean(editedImage(asset.key))" :disabled="Boolean(busy)"
          @reading="reading[asset.key] = $event" @changed="chooseImage(asset.key, $event)" />
      </div>
      <div class="appearance-actions">
        <div class="appearance-actions-save">
          <a-button type="primary" html-type="submit" :loading="busy === 'save'"
            :disabled="!dirty || nameInvalid || editingBlocked || conflict">保存设置</a-button>
          <a-button :disabled="!dirty || editingBlocked" @click="adopt(props.appearance)">取消更改</a-button>
        </div>
        <a-button type="link" :disabled="atDefaults || editingBlocked" @click="restoreOpen = true">恢复默认外观</a-button>
      </div>
      <p v-if="feedback" class="appearance-feedback" role="status">{{ feedback }}</p>
    </form>
    <AppearancePreview :site-name="trimmedName || defaultSiteName" :version="'v' + baseline.version"
      :logos="logos" :favicons="favicons" />
    <a-modal :open="restoreOpen" title="恢复默认外观？" :mask-closable="false" ok-text="恢复默认" cancel-text="取消"
      centered @ok="restoreDefaults" @cancel="restoreOpen = false">
      <p>网站名称和所有图标将改为默认值。保存设置后生效。</p>
    </a-modal>
  </section>
</template>

<style scoped>
.appearance-page {
  display: grid;
  grid-template-columns: minmax(0, 1fr) minmax(250px, 0.54fr);
  align-items: start;
  gap: 20px;
  max-inline-size: 1120px;
}
.appearance-form,
.appearance-page :deep(.appearance-preview) {
  min-inline-size: 0;
  padding: clamp(15px, 2.6vw, 22px);
  border: 1px solid var(--console-border);
  border-radius: var(--console-radius);
  background: var(--console-surface);
}
.appearance-form {
  display: grid;
  gap: 16px;
}
.appearance-form h3 {
  margin: 0;
  color: var(--console-text);
  font-size: 16px;
  font-weight: 680;
}
.site-name-field {
  display: grid;
  gap: 5px;
}
.site-name-field label {
  color: var(--console-text);
  font-size: 14px;
  font-weight: 650;
}
.name-hint {
  display: flex;
  justify-content: space-between;
  align-items: start;
  gap: 8px;
  color: var(--console-muted);
  font-size: 12px;
}
.name-hint span:last-child { flex: 0 0 auto; }
.name-hint--error { color: var(--console-danger); }
.appearance-assets { border-block-end: 1px solid var(--console-border); }
.appearance-actions,
.appearance-actions-save {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}
.appearance-actions { justify-content: space-between; }
.appearance-actions > .ant-btn-link { padding-inline: 2px; }
.appearance-feedback {
  margin: 0;
  color: var(--console-text);
  font-size: 13px;
}
@media (max-width: 1039px) {
  .appearance-page { grid-template-columns: minmax(0, 1fr); }
}
</style>
