<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from 'vue'
import { Checkbox, message } from 'ant-design-vue'
import { api } from '../api'
import { credentialApi } from '../accounts/credential-api'
import BusinessDrawer from '../layout/BusinessDrawer.vue'
import ListPagination from '../lists/ListPagination.vue'
import { matchesKeyword, useListPage } from '../lists/useListPage'
import {
  inProgress, lastSuccessfulRotation, newRequestId, operationPath, rotationBlocker, rotationTime, stateColor, stateLabel,
  validVerificationCode, type RotationCapabilities, type TransportTokenStatus,
} from './api'
import RotationVerificationFields from './RotationVerificationFields.vue'
import TransportTokenPanel from './TransportTokenPanel.vue'

const props = defineProps<{
  capabilities?: RotationCapabilities
  canManage: boolean
  showAuthorizationReason: boolean
  transportStatus?: TransportTokenStatus
  transportStale: boolean
}>()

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
  rewrap: '用新密钥加密通知凭据', verify: '检查通知凭据', publish: '启用新密钥列表', trust: '准备添加新根 CA',
  activate: '轮换 Tunnel CA 证书', retire: '准备移除旧根 CA', generate: '生成新通知加密密钥', rotate: '生成新通信口令',
}
const outcomes: Record<string, string> = {
  active_key_verified: '已确认通知凭据使用当前密钥加密', key_generation_changed: '通知加密密钥已更新，请刷新后重试',
  channel_ciphertext_validation_failed: '部分通知凭据无法验证或仍使用旧密钥',
  pki_preparation_failed: '准备证书失败，请查看服务端日志', trust_generation_changed: 'Tunnel CA 证书或根 CA 已更新，请刷新后重试',
  active_devices_require_old_root: '仍有客户端证书依赖旧根 CA，请先更换这些客户端的证书',
  keyring_candidate_invalid: '新密钥列表无效或缺少必要的旧密钥', managed_stage_failed: '保存或验证新配置失败',
  managed_generation_changed: '证书或密钥配置已更新，请重启服务后重试', runtime_keyring_verified: '服务已加载新密钥列表',
  managed_generation_superseded: '新配置已被替换，请核对当前版本后重试',
  root_already_trusted: '新的 Tunnel CA 证书由已信任的根 CA 签发', runtime_trust_verified: '网关已加载新的证书配置',
  automatic_successor_changed: '自动轮换使用的证书已变化，请检查服务端配置',
  managed_keyring_generation_failed: '生成或验证通知加密密钥失败',
  runtime_transport_token_verified: '网关已加载新口令。请核对客户端是否已收到新口令并重新连接。',
  transport_token_retired: '网关已停用旧口令',
  transport_token_generation_changed: '通信口令已更新，请刷新后重试',
  transport_token_state_changed: '旧口令的使用状态已变化，请刷新后重试',
  transport_token_stage_failed: '生成或验证新通信口令失败',
  managed_material_unavailable: '服务端的证书或密钥配置不可用',
  pki_deployment_required: '请部署已准备的证书文件',
  managed_ca_reload_required: '新的 Tunnel CA 证书已保存，网关正在重新加载证书',
  managed_restart_required: '新配置已保存，重启服务后生效',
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
  if (operation.action === 'rotate') return '我会在一小时内安全分发新口令，重启网关和相关客户端，并确认客户端已重新连接。'
  if (operation.action === 'activate') {
    if (state.value?.trust?.automatic_reopen) return '我确认使用当前根 CA 轮换 Tunnel CA 证书。网关重新加载证书时，客户端需要重新连接。'
    return state.value?.trust?.successor_source === 'authorized_signer'
      ? '我确认使用当前根 CA 生成新的 Tunnel CA 证书，并在部署后检查是否生效。'
      : '我已让相关客户端信任新根 CA，并确认它们仍能使用当前证书连接。'
  }
  if (operation.action === 'retire') return operation.resource === 'transport_token'
    ? '我已确认相关客户端都在使用当前通信口令。'
    : '我已确认相关客户端都在使用新的 Tunnel CA 证书所签发的客户端证书。'
  return ''
})
let timer: ReturnType<typeof setInterval> | undefined
let activeRequest: AbortController | undefined
let disposed = false
const selectedBlocker = computed(() => selected.value ? blocker(selected.value.resource) : '')

function label(resource: Resource, action: Action) {
  if (resource === 'pki_trust' && action === 'activate' && !state.value?.trust?.automatic_reopen) {
    return '准备启用新 Tunnel CA 证书'
  }
  return resource === 'transport_token' && action === 'retire' ? '停用旧通信口令' : labels[action]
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
    if (activeRequest === request) error.value = reason instanceof Error ? reason.message : '无法读取证书和密钥状态'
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
  <section class="table-panel" aria-labelledby="gateway-material-heading">
    <h2 id="gateway-material-heading">证书与密钥</h2>
    <a-alert v-if="error" type="error" :message="error" show-icon />
    <div class="rotation-materials">
      <div v-if="state" class="rotation-material">
        <h3>Tunnel CA 证书</h3>
        <template v-if="state.trust">
          <dl class="rotation-facts compact-rotation-facts">
            <div class="rotation-fact-code"><dt>当前版本</dt><dd><code>{{ state.trust.generation }}</code></dd></div>
            <div class="rotation-fact-code"><dt>证书指纹</dt><dd><code>{{ state.trust.active.issuer }}</code></dd></div>
            <div><dt>已信任根 CA</dt><dd>{{ state.trust.active.trusted_roots.length }} 个</dd></div>
            <div v-if="state.trust.automatic_activation_at !== null"><dt>下次轮换</dt><dd>{{ rotationTime(state.trust.automatic_activation_at) }}</dd></div>
            <div v-if="lastSuccess('pki_trust')"><dt>上次轮换</dt><dd>{{ rotationTime(lastSuccess('pki_trust')) }}</dd></div>
          </dl>
          <div v-if="canManage" class="rotation-actions">
            <a-button v-if="state.trust.successor_source !== 'authorized_signer'"
              :disabled="!state.trust.successor_configured || running('pki_trust') || unavailable('pki_trust')"
              @click="open('pki_trust', 'trust', state.trust.generation)">准备添加新根 CA</a-button>
            <a-button :disabled="!state.trust.successor_configured || running('pki_trust') || unavailable('pki_trust')"
              @click="open('pki_trust', 'activate', state.trust.generation)">{{ label('pki_trust', 'activate') }}</a-button>
            <a-button v-if="state.trust.active.trusted_roots.length === 2" danger
              :disabled="running('pki_trust') || unavailable('pki_trust')"
              @click="open('pki_trust', 'retire', state.trust.generation)">准备移除旧根 CA</a-button>
          </div>
          <p v-if="state.trust.signer_rejected" class="rotation-notice">根 CA 证书未通过验证，请检查服务端证书。</p>
          <p v-else-if="!state.trust.successor_configured" class="rotation-notice">请先配置根 CA 的证书和私钥，或提供已签发的新 Tunnel CA 证书。</p>
          <p v-if="state.trust.automatic_schedule_error" class="rotation-notice" role="status">无法安排自动轮换，请检查服务端证书和轮换设置。</p>
          <p v-if="running('pki_trust')" class="rotation-notice">正在更新证书，可在操作记录中查看进度。</p>
          <p v-if="canManage && showAuthorizationReason && blocker('pki_trust')" class="rotation-notice">{{ blocker('pki_trust') }}</p>
        </template>
        <p v-else class="rotation-notice">当前无法读取 Tunnel CA 证书。</p>
      </div>
      <div v-if="state" class="rotation-material">
        <h3>通知加密密钥</h3>
        <template v-if="state.wrapping">
          <dl class="rotation-facts compact-rotation-facts">
            <div><dt>当前版本</dt><dd><code>{{ state.wrapping.generation }}</code></dd></div>
            <div><dt>已加载密钥</dt><dd>{{ state.wrapping.key_count }} 把</dd></div>
            <div><dt>凭据重新加密</dt><dd>{{ state.wrapping.auto_rewrap ? '启动时自动执行' : '手动执行' }}</dd></div>
            <div v-if="lastSuccess('wrapping_key')"><dt>上次轮换</dt><dd>{{ rotationTime(lastSuccess('wrapping_key')) }}</dd></div>
          </dl>
          <div v-if="canManage" class="rotation-actions">
            <a-button v-if="state.managed" :disabled="state.wrapping.key_count >= 8 || running('wrapping_key') || unavailable('wrapping_key')"
              @click="open('wrapping_key', 'generate', state.wrapping.generation)">生成新密钥</a-button>
            <a-button v-if="state.wrapping.successor_configured" :disabled="running('wrapping_key') || unavailable('wrapping_key')"
              @click="open('wrapping_key', 'publish', state.wrapping.generation)">启用新密钥列表</a-button>
            <a-button :disabled="running('wrapping_key') || unavailable('wrapping_key')"
              @click="open('wrapping_key', 'rewrap', state.wrapping.generation)">重新加密凭据</a-button>
            <a-button :disabled="running('wrapping_key') || unavailable('wrapping_key')"
              @click="open('wrapping_key', 'verify', state.wrapping.generation)">检查凭据</a-button>
          </div>
          <p v-if="state.managed && state.wrapping.key_count >= 8" class="rotation-notice">已有 8 把密钥。请先重新加密凭据，再移除旧密钥。</p>
          <p v-if="running('wrapping_key')" class="rotation-notice">正在更新通知密钥或凭据，可在操作记录中查看进度。</p>
          <p v-if="canManage && showAuthorizationReason && blocker('wrapping_key')" class="rotation-notice">{{ blocker('wrapping_key') }}</p>
        </template>
        <p v-else class="rotation-notice">请先在服务端配置通知加密密钥。</p>
      </div>
      <div v-if="transportStatus || state?.transport_token" class="rotation-material">
        <h3>通信口令</h3>
        <TransportTokenPanel v-if="transportStatus" :status="transportStatus" :stale="transportStale" />
        <template v-if="state?.transport_token?.managed">
          <dl v-if="lastSuccess('transport_token')" class="rotation-facts compact-rotation-facts">
            <div><dt>上次轮换</dt><dd>{{ rotationTime(lastSuccess('transport_token')) }}</dd></div>
          </dl>
          <div v-if="canManage" class="rotation-actions">
            <a-button :disabled="state.transport_token.accepts_previous || running('transport_token') || unavailable('transport_token')"
              @click="open('transport_token', 'rotate', state.transport_token.generation)">生成新通信口令</a-button>
            <a-button v-if="state.transport_token.previous_expires_at !== null" danger
              :disabled="running('transport_token') || unavailable('transport_token')"
              @click="open('transport_token', 'retire', state.transport_token.generation)">停用旧通信口令</a-button>
          </div>
          <p v-if="state.transport_token.accepts_previous" class="rotation-notice">旧口令仍在过渡期，停用或到期后可生成新口令。</p>
          <p v-if="running('transport_token')" class="rotation-notice">正在更新通信口令，可在操作记录中查看进度。</p>
          <p v-if="canManage && showAuthorizationReason && blocker('transport_token')" class="rotation-notice">{{ blocker('transport_token') }}</p>
        </template>
        <p v-else-if="state?.transport_token" class="rotation-notice">请在服务端和客户端的配置中更换通信口令。</p>
      </div>
    </div>
  </section>
  <section v-if="state" class="table-panel" aria-labelledby="gateway-material-history-heading">
    <h2 id="gateway-material-history-heading">证书与密钥操作记录</h2>
    <div class="tools">
      <a-input-search v-model:value="keyword" placeholder="搜索操作、状态或操作人" aria-label="搜索证书和密钥操作记录" allow-clear />
      <a-button :loading="loading" :disabled="busy" @click="load()">刷新</a-button>
    </div>
    <business-table :data="visibleRows" :row-config="{ keyField: 'id' }" stripe custom-selection empty-text="暂无匹配的操作记录" :first-row="(page - 1) * pageSize">
      <vxe-column title="操作" min-width="140"><template #default="{ row }">{{ label(row.resource, row.action) }}</template></vxe-column>
      <vxe-column title="来源" width="80"><template #default="{ row }">{{ row.source === 'automatic' ? '自动' : '手动' }}</template></vxe-column>
      <vxe-column title="状态" min-width="120"><template #default="{ row }"><a-tag :color="stateColor(row.status)">{{ stateLabel(row.status) }}</a-tag></template></vxe-column>
      <vxe-column title="更新时间（北京时间）" min-width="185"><template #default="{ row }">{{ rotationTime(row.updated_at) }}</template></vxe-column>
      <vxe-column title="结果" min-width="250" class-name="wrap-table-cell">
        <template #default="{ row }">
          <span v-if="row.result_code === 'managed_ca_reload_required'">{{ outcomeLabel(row.result_code) }}</span>
          <span v-else-if="row.result_code === 'managed_restart_required'">
            新配置已保存，重启后可在这里核对生效版本。
            <template v-if="row.resource === 'pki_trust'">根 CA 证书文件 <code>{{ 'secrets/managed/generations/' + row.target_generation + '/pki/root.pem' }}</code></template>
            <template v-if="row.resource === 'transport_token' && row.action === 'rotate'">请安全分发口令文件 <code>{{ 'secrets/managed/generations/' + row.target_generation + '/transport.token' }}</code>。</template>
          </span>
          <span v-else-if="row.status === 'waiting_external'">请部署数据目录下 <code>{{ 'secrets/rotation-stages/pki/' + row.id }}</code> 中的证书文件，重启后在这里查看结果。</span>
          <span v-else-if="row.resource === 'wrapping_key'">已检查 {{ row.scanned }} 条，更新 {{ row.changed }} 条。<template v-if="row.result_code">{{ outcomeLabel(row.result_code) }}</template></span>
          <span v-else>{{ outcomeLabel(row.result_code) }}</span>
        </template>
      </vxe-column>
      <vxe-column title="处理" min-width="140">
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
    <BusinessDrawer :open="Boolean(detail)" title="证书和密钥操作详情" @close="detailId = undefined">
      <template #summary><a-tag v-if="detail" :color="stateColor(detail.status)">{{ stateLabel(detail.status) }}</a-tag></template>
      <a-descriptions v-if="detail" :column="1" size="small" bordered>
        <a-descriptions-item label="操作">{{ label(detail.resource, detail.action) }}</a-descriptions-item>
        <a-descriptions-item label="操作 ID"><code>{{ detail.id }}</code></a-descriptions-item>
        <a-descriptions-item label="状态">{{ stateLabel(detail.status) }}</a-descriptions-item>
        <a-descriptions-item v-if="detail.result_code" label="结果">{{ outcomeLabel(detail.result_code) }}</a-descriptions-item>
        <a-descriptions-item v-if="detail.result_code" label="结果代码"><code>{{ detail.result_code }}</code></a-descriptions-item>
        <a-descriptions-item label="操作人">{{ detail.source === 'automatic' ? '自动任务' : detail.actor }}</a-descriptions-item>
        <a-descriptions-item label="操作前的版本"><code>{{ detail.expected_generation }}</code></a-descriptions-item>
        <a-descriptions-item label="目标版本"><code>{{ detail.target_generation ?? '—' }}</code></a-descriptions-item>
        <a-descriptions-item label="当前版本"><code>{{ currentGeneration(detail.resource) ?? '—' }}</code></a-descriptions-item>
        <a-descriptions-item label="更新时间">{{ rotationTime(detail.updated_at) }}</a-descriptions-item>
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
        <p v-if="selected && selected.existing?.action !== 'cancel'">操作前的版本 <code>{{ selected.generation }}</code></p>
        <a-form-item v-if="confirmation">
          <Checkbox v-model:checked="confirmed" :disabled="busy">{{ confirmation }}</Checkbox>
        </a-form-item>
        <RotationVerificationFields v-model:password="password" v-model:code="verificationCode" :disabled="busy" />
        <button type="submit" hidden />
      </a-form>
    </a-modal>
  </section>
</template>
