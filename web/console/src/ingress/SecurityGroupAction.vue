<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from 'vue'
import { message } from 'ant-design-vue'
import { ApiError, type Mapping } from '../api'
import { deleteSecurityGroup, disableSecurityGroup, getSecurityImpact, type SecurityGroup, type SecurityImpact } from './api'
import { getPublicRoutes, publicRoutePathPrefix } from './public-api'

const props = defineProps<{ group: SecurityGroup; action: 'disable' | 'delete'; mappings: Mapping[] }>()
const emit = defineEmits<{ close: []; changed: [] }>()
const impact = ref<SecurityImpact>()
const loading = ref(false)
const saving = ref(false)
const error = ref('')
const publicLabels = ref(new Map<string, string>())
const request = new AbortController()
const deleting = computed(() => props.action === 'delete')
const actionLabel = computed(() => deleting.value ? '删除' : '停用')
const impactCount = computed(() => impact.value?.paths.length ?? 0)
const canSubmit = computed(() => !!impact.value && !loading.value && (!deleting.value || impactCount.value === 0))
const impactRows = computed(() => {
  const privateLabels = new Map(props.mappings.map(row => [row.path, row.label]))
  return impact.value?.paths.map(path => {
    const isPublic = path.startsWith(publicRoutePathPrefix)
    const label = isPublic ? publicLabels.value.get(path) : privateLabels.get(path)
    return { path, label, kind: isPublic ? '公网路由' : '映射' }
  }) ?? []
})

async function loadImpact(notice = '') {
  loading.value = true
  impact.value = undefined
  error.value = notice
  try {
    const next = await getSecurityImpact(props.group.id, request.signal)
    if (request.signal.aborted) return
    impact.value = next
    if (next.paths.some(path => path.startsWith(publicRoutePathPrefix))) {
      // 显示路由名称，附带完整标识供用户核对
      void getPublicRoutes(request.signal).then(({ routes }) => {
        publicLabels.value = new Map(routes.map(({ route }) => [publicRoutePathPrefix + route.id, route.config.label]))
      }).catch(() => undefined)
    }
  } catch (reason) {
    if (!request.signal.aborted) error.value = reason instanceof Error ? reason.message : '无法读取影响范围'
  } finally {
    loading.value = false
  }
}

async function submit() {
  const current = impact.value
  if (!canSubmit.value || !current || saving.value) return
  error.value = ''
  saving.value = true
  try {
    if (deleting.value) {
      await deleteSecurityGroup(props.group.id)
      if (request.signal.aborted) return
      message.success('安全组已删除')
    } else {
      const result = await disableSecurityGroup(props.group.id, current.revision)
      if (request.signal.aborted) return
      message.success(result.paths.length ? '安全组已停用，网关已发出存量连接撤销通知' : '安全组已停用')
    }
    emit('changed')
  } catch (reason) {
    if (request.signal.aborted) return
    if (reason instanceof ApiError && reason.status === 409) {
      await loadImpact('安全组或关联入口已变更，请核对更新后的影响范围。')
    } else {
      error.value = reason instanceof Error ? reason.message : '操作失败，请重新预览影响范围'
      impact.value = undefined
    }
  } finally {
    saving.value = false
  }
}

onMounted(() => void loadImpact())
onUnmounted(() => request.abort())
</script>

<template>
  <a-modal :open="true" :title="`${actionLabel}安全组「${group.name}」`" :width="620" :ok-text="`确认${actionLabel}`"
    :ok-button-props="{ danger: true, disabled: !canSubmit }" :confirm-loading="saving" :closable="!saving"
    :keyboard="!saving" :mask-closable="false" :cancel-button-props="{ disabled: saving }"
    @ok="submit" @cancel="emit('close')">
    <a-alert v-if="error" type="error" show-icon :message="error" />
    <a-spin v-if="loading" tip="正在读取影响范围" class="impact-loading" />
    <a-button v-else-if="!impact" :disabled="saving" @click="loadImpact()">重新读取影响范围</a-button>
    <template v-else>
      <a-alert v-if="deleting && impactCount" type="warning" show-icon
        :message="`仍有 ${impactCount} 个入口绑定此安全组`"
        description="请先为这些入口更换安全组或单独解除绑定。" />
      <a-alert v-else-if="impactCount" type="warning" show-icon
        :message="`停用后，${impactCount} 个关联入口将拒绝新连接`"
        description="原绑定保留，网关会撤销存量连接。直连可能持续至当前授权租约到期。" />
      <p v-else>{{ deleting ? '此组没有关联入口，删除后规则无法恢复。' : '此组没有关联入口，停用后不可用于新绑定。' }}</p>
      <ul v-if="impactCount" class="impact-list" aria-label="受影响入口" tabindex="0">
        <li v-for="row in impactRows" :key="row.path">
          <strong>{{ row.kind }}<template v-if="row.label"> · {{ row.label }}</template></strong>
          <code>{{ row.path }}</code>
        </li>
      </ul>
    </template>
  </a-modal>
</template>

<style scoped>
.ant-alert + * { margin-top: 12px; }
.impact-loading { display: block; margin-block: 24px; }
.impact-list { max-height: 16rem; overflow: auto; margin: 12px 0 0; padding: 0 0 0 24px; }
.impact-list li { padding-block: 6px; }
.impact-list code { display: block; color: var(--console-muted); overflow-wrap: anywhere; }
</style>
