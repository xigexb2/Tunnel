<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from 'vue'
import { Checkbox, message } from 'ant-design-vue'
import { api } from '../api'
import { credentialApi } from '../accounts/credential-api'
import BusinessDrawer from '../layout/BusinessDrawer.vue'
import ListPagination from '../lists/ListPagination.vue'
import { matchesKeyword, useListPage } from '../lists/useListPage'
import {
  inProgress, lastSuccessfulRotation, newRequestId, operationPath, rotationBlocker, seconds, stateColor, stateLabel,
  validVerificationCode, type RotationCapabilities,
} from './api'
import RotationVerificationFields from './RotationVerificationFields.vue'

const props = defineProps<{ capabilities?: RotationCapabilities; canManage: boolean }>()

type Resource = 'wrapping_key' | 'pki_trust' | 'transport_token'
type Action = 'rewrap' | 'verify' | 'publish' | 'generate' | 'trust' | 'activate' | 'rotate' | 'retire'
type Operation = { id: string; resource: Resource; action: Action; status: string; updated_at: number; actor: string;
  scanned: number; changed: number; target_generation: string | null; expected_generation: string;
  result_code: string | null; source: string }
type Status = { managed: boolean; wrapping: { generation: string; key_count: number; auto_rewrap: boolean; successor_configured: boolean } | null;
  transport_token?: { generation: string; managed: boolean; previous_expires_at: number | null; accepts_previous: boolean };
  trust: { generation: string; successor_configured: boolean; successor_source: 'prepared' | 'authorized_signer' | null;
    signer_rejected: boolean; automatic_activation_at: number | null; automatic_reopen: boolean;
    automatic_schedule_error: string | null;
    active: { issuer: string; signing_root: string; trusted_roots: string[] } } | null; operations: Operation[] }
const labels: Record<Action, string> = {
  rewrap: '迁移通知密文', verify: '核对通知密文', publish: '发布后继密钥环', trust: '准备重叠信任', activate: '准备启用后继 CA', retire: '准备撤下旧根',
  generate: '生成并发布新包装密钥',
  rotate: '生成并发布新通信口令',
}
const outcomes: Record<string, string> = {
  active_key_verified: '已核对在库密文的写入密钥', key_generation_changed: '运行中的包装密钥代次已变化',
  channel_ciphertext_validation_failed: '有渠道密文无法验证或仍引用旧密钥',
  pki_preparation_failed: '签发目录预检未通过，请检查服务端日志', trust_generation_changed: '运行中的签发或信任代次已变化',
  active_devices_require_old_root: '仍有有效设备证书需要旧根，请先完成设备换证',
  keyring_candidate_invalid: '候选密钥环无效或未保留必要密钥', managed_stage_failed: '候选材料落盘或校验失败',
  managed_generation_changed: '托管材料代次已变化，请重启并重新准备', runtime_keyring_verified: '服务已加载预期密钥环',
  managed_generation_superseded: '候选材料已被其他代次替换，请核对当前运行代次后重新预检',
  root_already_trusted: '后继签发者使用已信任的根', runtime_trust_verified: '已加载预期签发与信任材料',
  automatic_successor_changed: '自动轮换候选与启动时校验的材料不一致',
  managed_keyring_generation_failed: '托管包装密钥生成或校验失败',
  runtime_transport_token_verified: '网关已加载新口令。设备使用各自的口令文件，请核对分发与重连进度。',
  transport_token_retired: '网关已撤下旧口令',
  transport_token_generation_changed: '运行中的通信口令代次已变化',
  transport_token_state_changed: '当前双代兼容状态已变化',
  transport_token_stage_failed: '托管通信口令生成或校验失败',
  managed_material_unavailable: '托管材料不可用',
  pki_deployment_required: '请部署准备好的信任材料',
  managed_ca_reload_required: '候选已发布，网关正在重新打开监听并确认签发代次',
  managed_restart_required: '候选已发布，等待重启以加载材料',
  secure_recovery: '系统安全恢复时已取消轮换',
}
const outcomeLabel = (code: string | null) => !code ? '—'
  : Object.hasOwn(outcomes, code) ? outcomes[code] : '未识别的轮换结果'
const state = ref<Status>()
const detailId = ref<string>()
const detail = computed(() => state.value?.operations.find(operation => operation.id === detailId.value))
const selected = ref<{ resource: Resource; action: Action; generation: string; key: string;
  existing?: { id: string; action: 'cancel' | 'retry' } }>()
const password = ref('')
const verificationCode = ref('')
const confirmed = ref(false)
const error = ref('')
const actionError = ref('')
const busy = ref(false)
const loading = ref(false)
const keyword = ref('')
const { page, pageSize, total, visibleRows, setPage } = useListPage(() => (state.value?.operations ?? []).filter(row =>
  matchesKeyword(keyword.value, row.id, row.actor, row.resource, row.action, label(row.resource, row.action),
    row.status, stateLabel(row.status), row.source, row.source === 'automatic' ? '自动' : '手动',
    row.expected_generation, row.target_generation, row.result_code, row.result_code ? outcomeLabel(row.result_code) : null)),
  () => keyword.value)
const confirmation = computed(() => {
  const operation = selected.value
  if (!operation || operation.existing?.action === 'cancel') return ''
  if (operation.action === 'rotate') return '我会在生成后一小时内通过受控渠道分发新口令、重启网关与相关设备，并核对设备重连。'
  if (operation.action === 'activate') {
    if (state.value?.trust?.automatic_reopen) return '我确认使用同根后继中间 CA，网关将重开监听，设备需重新连接。'
    return state.value?.trust?.successor_source === 'authorized_signer'
      ? '我确认沿用当前根证书签发后继中间 CA，并在部署后核对生效代次。'
      : '我已将所需信任根分发到要继续接入的客户端，并验证原身份仍可连接。'
  }
  if (operation.action === 'retire') return operation.resource === 'transport_token'
    ? '我已确认需要接入的设备已使用当前通信口令。'
    : '我已核对要继续接入的设备均使用后继 CA 签发的证书。'
  return ''
})
let timer: ReturnType<typeof setInterval> | undefined
let activeRequest: AbortController | undefined
let disposed = false
const selectedBlocker = computed(() => selected.value ? blocker(selected.value.resource) : '')

function label(resource: Resource, action: Action) {
  return resource === 'transport_token' && action === 'retire' ? '撤下旧通信口令' : labels[action]
}

function running(resource: Resource) {
  return state.value?.operations.some(operation => operation.resource === resource && inProgress(operation.status))
}

function blocker(resource: Resource) {
  return rotationBlocker(props.capabilities, resource)
}

function unavailable(resource: Resource) {
  return Boolean(busy.value || error.value || blocker(resource))
}

function lastSuccess(resource: Resource) {
  return lastSuccessfulRotation(state.value?.operations.filter(item => item.resource === resource) ?? [])
}

function currentGeneration(resource: Resource) {
  if (resource === 'pki_trust') return state.value?.trust?.generation
  if (resource === 'wrapping_key') return state.value?.wrapping?.generation
  return state.value?.transport_token?.generation
}

async function load(showLoading = true) {
  if (activeRequest || disposed) return
  const request = new AbortController()
  activeRequest = request
  loading.value = showLoading
  try {
    const next = await api<Status>('/material-rotation', 'GET', undefined, request.signal)
    if (activeRequest !== request) return
    state.value = next
    error.value = ''
  } catch (reason) {
    if (activeRequest === request) error.value = reason instanceof Error ? reason.message : '无法读取材料轮换状态'
  } finally {
    if (activeRequest === request) {
      loading.value = false
      activeRequest = undefined
    }
  }
}

function open(resource: Resource, action: Action, generation: string) {
  if (!props.canManage || unavailable(resource)) return
  actionError.value = ''
  confirmed.value = false
  selected.value = { resource, action, generation, key: newRequestId() }
}

function openExisting(operation: Operation, action: 'cancel' | 'retry') {
  open(operation.resource, operation.action, operation.expected_generation)
  if (selected.value) selected.value.existing = { id: operation.id, action }
}
function close() {
  password.value = ''
  verificationCode.value = ''
  selected.value = undefined
}
async function submit() {
  const operation = selected.value
  if (!props.canManage || !operation || unavailable(operation.resource) || !password.value || !validVerificationCode(verificationCode.value)
    || (confirmation.value && !confirmed.value)) return
  const verification = { password: password.value, verification_code: verificationCode.value }
  password.value = ''
  verificationCode.value = ''
  actionError.value = ''
  busy.value = true
  activeRequest?.abort()
  activeRequest = undefined
  try {
    if (operation.existing) {
      await credentialApi(operationPath(operation.existing.id, operation.resource, undefined, true), 'POST', {
        action: operation.existing.action, idempotency_key: operation.key, confirmed: confirmed.value, ...verification,
      })
    } else {
      await credentialApi('/rotation-operations', 'POST', {
        resource: operation.resource, action: operation.action, expected_generation: operation.generation,
        idempotency_key: operation.key, confirmed: confirmed.value, ...verification,
      })
    }
    message.success(operation.existing?.action === 'cancel' ? '轮换操作已取消' : '轮换请求已受理，可在记录中查看进度')
    close()
  } catch (reason) {
    actionError.value = reason instanceof Error ? reason.message : '无法受理轮换操作'
  } finally {
    busy.value = false
    await load()
  }
}

onMounted(() => {
  void load()
  timer = setInterval(() => {
    if (!busy.value && document.visibilityState === 'visible') void load(false)
  }, 4000)
})
onUnmounted(() => {
  disposed = true
  activeRequest?.abort()
  activeRequest = undefined
  clearInterval(timer)
  close()
})
</script>

<template>
  <section class="table-panel">
    <h2>CA、根信任与托管凭据</h2>
    <a-alert v-if="error" type="error" :message="error" show-icon />
    <a-descriptions v-if="state" :column="1" size="small" bordered>
      <a-descriptions-item label="中间 CA 与根信任">
        <template v-if="state.trust">
          <p>当前代次 <code>{{ state.trust.generation }}</code> · 信任根 {{ state.trust.active.trusted_roots.length }} 个</p>
          <p>签发者 <code>{{ state.trust.active.issuer }}</code></p>
          <p v-if="lastSuccess('pki_trust')">最近完成于 {{ seconds(lastSuccess('pki_trust')) }}。</p>
          <a-space v-if="canManage" wrap>
            <a-button v-if="state.trust.successor_source !== 'authorized_signer'"
              :disabled="!state.trust.successor_configured || running('pki_trust') || unavailable('pki_trust')"
              @click="open('pki_trust', 'trust', state.trust.generation)">准备重叠信任</a-button>
            <a-button :disabled="!state.trust.successor_configured || running('pki_trust') || unavailable('pki_trust')"
              @click="open('pki_trust', 'activate', state.trust.generation)">{{ state.trust.automatic_reopen ? '立即轮换中间 CA' : '准备启用后继 CA' }}</a-button>
            <a-button :disabled="state.trust.active.trusted_roots.length !== 2 || running('pki_trust') || unavailable('pki_trust')"
              @click="open('pki_trust', 'retire', state.trust.generation)">准备撤下旧根</a-button>
          </a-space>
          <p v-if="state.trust.signer_rejected">签名目录中的根证书未通过校验，请检查部署配置。</p>
          <p v-else-if="!state.trust.successor_configured">部署已签名的后继 CA 目录后可发起准备。</p>
          <p v-else-if="state.trust.successor_source === 'authorized_signer'">使用部署授权的签名目录签发同根后继中间 CA。</p>
          <p v-if="state.trust.automatic_schedule_error" role="status">自动轮换预检失败。请检查后继材料和提前量配置。</p>
          <p v-if="state.trust.automatic_activation_at !== null">同根后继 CA 计划于 {{ seconds(state.trust.automatic_activation_at) }} 开始发布。</p>
          <p v-if="blocker('pki_trust')">{{ blocker('pki_trust') }}</p>
        </template>
        <span v-else>当前签发材料不可用。</span>
      </a-descriptions-item>
      <a-descriptions-item label="通知包装密钥">
        <template v-if="state.wrapping">
          <p>当前写入代次 <code>{{ state.wrapping.generation }}</code> · 可读密钥 {{ state.wrapping.key_count }} 把 · {{ state.wrapping.auto_rewrap ? '启动时自动迁移' : '手动迁移' }}</p>
          <p v-if="lastSuccess('wrapping_key')">最近完成于 {{ seconds(lastSuccess('wrapping_key')) }}。</p>
          <a-space v-if="canManage" wrap>
            <a-button v-if="state.managed" :disabled="state.wrapping.key_count >= 8 || running('wrapping_key') || unavailable('wrapping_key')"
              @click="open('wrapping_key', 'generate', state.wrapping.generation)">生成并发布新包装密钥</a-button>
            <a-button v-if="state.wrapping.successor_configured" :disabled="running('wrapping_key') || unavailable('wrapping_key')"
              @click="open('wrapping_key', 'publish', state.wrapping.generation)">发布后继密钥环</a-button>
            <a-button :disabled="running('wrapping_key') || unavailable('wrapping_key')"
              @click="open('wrapping_key', 'rewrap', state.wrapping.generation)">迁移通知密文</a-button>
            <a-button :disabled="running('wrapping_key') || unavailable('wrapping_key')"
              @click="open('wrapping_key', 'verify', state.wrapping.generation)">核对通知密文</a-button>
          </a-space>
          <p v-if="state.managed && state.wrapping.key_count >= 8">密钥环已达容量上限。迁移密文并撤下可退役密钥后，可生成新代次。</p>
          <p v-if="blocker('wrapping_key')">{{ blocker('wrapping_key') }}</p>
        </template>
        <span v-else>部署版本化通知密钥环后可执行。</span>
      </a-descriptions-item>
      <a-descriptions-item v-if="state.transport_token" label="通信口令轮换">
        <template v-if="state.transport_token.managed">
          <p>当前代次 <code>{{ state.transport_token.generation }}</code></p>
          <p v-if="lastSuccess('transport_token')">最近完成于 {{ seconds(lastSuccess('transport_token')) }}。</p>
          <p v-if="state.transport_token.accepts_previous">双代兼容截止时间 {{ seconds(state.transport_token.previous_expires_at) }}。</p>
          <a-space v-if="canManage" wrap>
            <a-button :disabled="state.transport_token.accepts_previous || running('transport_token') || unavailable('transport_token')"
              @click="open('transport_token', 'rotate', state.transport_token.generation)">生成并发布新通信口令</a-button>
            <a-button v-if="state.transport_token.previous_expires_at !== null"
              :disabled="running('transport_token') || unavailable('transport_token')"
              @click="open('transport_token', 'retire', state.transport_token.generation)">撤下旧通信口令</a-button>
          </a-space>
          <p v-if="blocker('transport_token')">{{ blocker('transport_token') }}</p>
        </template>
        <span v-else>等待运维更新外部口令材料及设备配置。</span>
      </a-descriptions-item>
    </a-descriptions>
    <div class="tools">
      <a-input-search v-model:value="keyword" placeholder="搜索操作、阶段或操作人" aria-label="搜索材料轮换记录" allow-clear />
      <a-button :loading="loading" :disabled="busy" @click="load()">刷新</a-button>
    </div>
    <business-table :data="visibleRows" :row-config="{ keyField: 'id' }" stripe empty-text="暂无匹配的材料轮换记录" :first-row="((page) - 1) * (pageSize)">
      <vxe-column title="操作" min-width="140"><template #default="{ row }">{{ label(row.resource, row.action) }}</template></vxe-column>
      <vxe-column title="触发" width="80"><template #default="{ row }">{{ row.source === 'automatic' ? '自动' : '手动' }}</template></vxe-column>
      <vxe-column title="阶段" min-width="120"><template #default="{ row }"><a-tag :color="stateColor(row.status)">{{ stateLabel(row.status) }}</a-tag></template></vxe-column>
      <vxe-column title="更新时间" min-width="170"><template #default="{ row }">{{ seconds(row.updated_at) }}</template></vxe-column>
      <vxe-column title="详情" min-width="250">
        <template #default="{ row }">
          <span v-if="row.result_code === 'managed_ca_reload_required'">{{ outcomeLabel(row.result_code) }}</span>
          <span v-else-if="row.result_code === 'managed_restart_required'">
            托管材料已发布，重启后在此核对实际代次。
            <template v-if="row.resource === 'pki_trust'">信任包 <code>{{ 'managed/generations/' + row.target_generation + '/pki/root.pem' }}</code></template>
            <template v-if="row.resource === 'transport_token' && row.action === 'rotate'">通过受控渠道分发文件 <code>{{ 'managed/generations/' + row.target_generation + '/transport.token' }}</code>。</template>
          </span>
          <span v-else-if="row.status === 'waiting_external'">在数据目录的 <code>{{ 'rotation-stages/pki/' + row.id }}</code> 中取得材料，部署并重启后在此核对。</span>
          <span v-else-if="row.resource === 'wrapping_key'">扫描 {{ row.scanned }} 次，更新 {{ row.changed }} 条。<template v-if="row.result_code">{{ outcomeLabel(row.result_code) }}</template></span>
          <span v-else>{{ outcomeLabel(row.result_code) }}</span>
        </template>
      </vxe-column>
      <vxe-column title="处理" min-width="110">
        <template #default="{ row }">
          <a-button type="link" size="small" @click="detailId = row.id">详情</a-button>
          <a-button v-if="canManage && row.status === 'queued'" type="link" size="small" :disabled="unavailable(row.resource)"
            @click="openExisting(row, 'cancel')">取消</a-button>
          <a-button v-else-if="canManage && (row.status === 'failed' || row.status === 'cancelled')" type="link" size="small"
            :disabled="unavailable(row.resource)" @click="openExisting(row, 'retry')">重试</a-button>
        </template>
      </vxe-column>
    </business-table>
    <ListPagination :page="page" :page-size="pageSize" :total="total" @change="setPage" />
    <BusinessDrawer :open="Boolean(detail)" title="材料轮换详情" @close="detailId = undefined">
      <template #summary><a-tag v-if="detail" :color="stateColor(detail.status)">{{ stateLabel(detail.status) }}</a-tag></template>
      <a-descriptions v-if="detail" :column="1" size="small" bordered>
        <a-descriptions-item label="操作">{{ label(detail.resource, detail.action) }}</a-descriptions-item>
        <a-descriptions-item label="操作 ID"><code>{{ detail.id }}</code></a-descriptions-item>
        <a-descriptions-item label="阶段">{{ stateLabel(detail.status) }}</a-descriptions-item>
        <a-descriptions-item v-if="detail.result_code" label="结果">{{ outcomeLabel(detail.result_code) }}</a-descriptions-item>
        <a-descriptions-item v-if="detail.result_code" label="结果代码"><code>{{ detail.result_code }}</code></a-descriptions-item>
        <a-descriptions-item label="操作人">{{ detail.source === 'automatic' ? '自动任务' : detail.actor }}</a-descriptions-item>
        <a-descriptions-item label="预期轮换代次"><code>{{ detail.expected_generation }}</code></a-descriptions-item>
        <a-descriptions-item label="目标材料标识"><code>{{ detail.target_generation ?? '—' }}</code></a-descriptions-item>
        <a-descriptions-item label="当前生效代次"><code>{{ currentGeneration(detail.resource) ?? '—' }}</code></a-descriptions-item>
        <a-descriptions-item label="更新时间">{{ seconds(detail.updated_at) }}</a-descriptions-item>
      </a-descriptions>
    </BusinessDrawer>
    <a-modal :open="canManage && Boolean(selected)" :title="selected ? (selected.existing?.action === 'cancel' ? '取消' : selected.existing?.action === 'retry' ? '重试' : '') + label(selected.resource, selected.action) : ''" ok-text="确认"
      centered :confirm-loading="busy" :mask-closable="false" :closable="!busy" :keyboard="!busy"
      :ok-button-props="{ disabled: !password || !validVerificationCode(verificationCode)
        || Boolean(error || selectedBlocker) || (Boolean(confirmation) && !confirmed) }"
      :cancel-button-props="{ disabled: busy }" @ok="submit" @cancel="close">
      <a-alert v-if="actionError" type="error" :message="actionError" show-icon />
      <a-alert v-if="selected && selectedBlocker" :message="selectedBlocker" type="warning" show-icon />
      <a-form v-if="selected" name="material-rotation" layout="vertical" @submit="submit">
        <p v-if="selected && selected.existing?.action !== 'cancel'">预期轮换代次 <code>{{ selected.generation }}</code></p>
        <a-form-item v-if="confirmation">
          <Checkbox v-model:checked="confirmed" :disabled="busy">{{ confirmation }}</Checkbox>
        </a-form-item>
        <RotationVerificationFields v-model:password="password" v-model:code="verificationCode" :disabled="busy" />
        <button type="submit" hidden />
      </a-form>
    </a-modal>
  </section>
</template>

<style scoped>
h2 { margin: 0 0 12px; font-size: 16px; }
p { margin: 0 0 8px; }
code { overflow-wrap: anywhere; }
:deep(.vxe-table) { margin-top: 12px; }
</style>
