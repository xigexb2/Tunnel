<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from 'vue'
import { message } from 'ant-design-vue'
import { ApiError, api, type Client } from '../../api'
import type { ConfigurationFilters } from '../../history/configuration/api'

type Profile = { plugins: unknown[]; virtual_networks: unknown[] }
type Snapshot = { revision: string; profile: Profile; applied_revision: string; applied: boolean }
const props = defineProps<{ device: Client; canConfigure: boolean; canReadHistory: boolean; active: boolean }>()
const emit = defineEmits<{ saving: [value: boolean]; dirty: [value: boolean]; history: [filters: ConfigurationFilters] }>()
const request = new AbortController()
const path = '/clients/' + encodeURIComponent(props.device.id) + '/runtime-extensions'
const saved = ref<Snapshot>()
const contents = ref('')
const busy = ref(false)
const error = ref('')
const conflict = ref(false)
const draftChanged = computed(() => saved.value && contents.value !== JSON.stringify(saved.value.profile, null, 2))
watch(() => props.canConfigure && Boolean(draftChanged.value), value => emit('dirty', value), { immediate: true })
const progress = computed(() => {
  const current = saved.value
  if (!current || current.revision === '0') return { text: '尚未下发', color: undefined }
  if (current.applied_revision !== current.revision) return { text: '等待客户端确认', color: 'orange' }
  return current.applied ? { text: '已生效', color: 'green' } : { text: '客户端应用失败', color: 'red' }
})
let refreshTimer: ReturnType<typeof setInterval> | undefined
let refreshing = false

function applySnapshot(snapshot: Snapshot) {
  saved.value = snapshot
  contents.value = JSON.stringify(snapshot.profile, null, 2)
  conflict.value = false
}

async function load() {
  if (busy.value) return
  error.value = ''
  busy.value = true
  try {
    applySnapshot(await api<Snapshot>(path, 'GET', undefined, request.signal))
  } catch (reason) {
    if (!request.signal.aborted) error.value = reason instanceof Error ? reason.message : '读取扩展配置失败'
  } finally { busy.value = false }
}

function parse(): Partial<Profile> {
  if (!contents.value.trim()) throw new Error('请填写扩展配置，清空插件与虚拟网络可填写 {}。')
  let profile: Partial<Profile> | null
  try {
    profile = JSON.parse(contents.value) as Partial<Profile> | null
  } catch {
    throw new Error('请输入有效的 JSON。')
  }
  if (!profile || typeof profile !== 'object' || Array.isArray(profile)
    || (profile.plugins !== undefined && !Array.isArray(profile.plugins))
    || (profile.virtual_networks !== undefined && !Array.isArray(profile.virtual_networks))) {
    throw new Error('请输入 JSON 对象。plugins 和 virtual_networks 字段需要使用数组。')
  }
  return profile
}

async function refreshProgress() {
  const current = saved.value
  if (!props.active || document.visibilityState !== 'visible' || !current || busy.value || refreshing || conflict.value) return
  refreshing = true
  try {
    const latest = await api<Snapshot>(path, 'GET', undefined, request.signal)
    if (busy.value || saved.value?.revision !== current.revision) return
    if (latest.revision === current.revision) {
      saved.value = latest
      return
    }
    if (!draftChanged.value) applySnapshot(latest)
    else {
      conflict.value = true
      error.value = '已有更新的配置。当前草稿已保留，可复制草稿后加载最新配置。'
    }
  } catch (reason) {
    if (!request.signal.aborted && !error.value) error.value = reason instanceof Error ? reason.message : '加载客户端确认结果失败'
  } finally { refreshing = false }
}

async function save() {
  if (!saved.value || !props.canConfigure || busy.value || conflict.value || !draftChanged.value) return
  error.value = ''
  busy.value = true
  emit('saving', true)
  try {
    const snapshot = await api<Snapshot>(path, 'PUT', {
      expected_revision: saved.value.revision, profile: parse(),
    }, request.signal)
    request.signal.throwIfAborted()
    applySnapshot(snapshot)
    message.success('扩展配置已保存')
  } catch (reason) {
    if (request.signal.aborted) return
    conflict.value = reason instanceof ApiError && reason.status === 409
    error.value = conflict.value ? '已有更新的配置。当前草稿已保留，可复制草稿后加载最新配置。'
      : reason instanceof Error ? reason.message : '保存扩展配置失败'
  } finally {
    busy.value = false
    emit('saving', false)
  }
}

onMounted(() => {
  void load()
  refreshTimer = setInterval(() => void refreshProgress(), 4_000)
})
onUnmounted(() => {
  clearInterval(refreshTimer)
  request.abort()
})
</script>

<template>
  <section aria-label="客户端插件与虚拟网络">
    <a-alert v-if="error" type="error" :message="error" show-icon />
    <a-spin :spinning="busy">
      <template v-if="saved">
        <a-space wrap>
          <span>已保存版本 {{ saved.revision }}</span>
          <span v-if="saved.applied_revision !== '0'">客户端确认版本 {{ saved.applied_revision }}</span>
          <a-tag :color="progress.color">{{ progress.text }}</a-tag>
          <a-button v-if="canReadHistory" type="link" size="small" :disabled="busy"
            @click="emit('history', { kind: 'device_runtime', device: device.id })">配置记录</a-button>
        </a-space>
        <a-form layout="vertical" @finish="save">
          <a-form-item label="扩展配置 JSON" html-for="device-runtime-extensions" :required="canConfigure"
            extra="plugins 配置业务插件，virtual_networks 配置虚拟网络。文件路径相对于客户端的素材目录。">
            <a-textarea id="device-runtime-extensions" v-model:value="contents" :rows="13" spellcheck="false"
              :readonly="!canConfigure" :disabled="busy" />
          </a-form-item>
          <a-space v-if="canConfigure || conflict" wrap>
            <a-button v-if="canConfigure" type="primary" html-type="submit" :loading="busy"
              :disabled="conflict || !draftChanged">保存配置</a-button>
            <a-button v-if="conflict" :disabled="busy" @click="load">加载最新配置并替换草稿</a-button>
          </a-space>
        </a-form>
      </template>
      <a-button v-else-if="!busy" @click="load">重新加载</a-button>
    </a-spin>
  </section>
</template>
