<script setup lang="ts">
import { computed, onMounted, onUnmounted, reactive, ref } from 'vue'
import { message } from 'ant-design-vue'
import { api, ApiError, type Account } from '../api'
import ListPagination from '../lists/ListPagination.vue'
import { matchesKeyword, useListPage } from '../lists/useListPage'
import { useConsole } from '../store'

type Identity = {
  owner: string
  public_key: string
  revision: string
  ports: number[]
}

const props = defineProps<{ accounts: Account[] }>()
const consoleState = useConsole()
const canConfigure = computed(() => consoleState.can('accounts.manage'))
const endpoint = '/ssh-gateway-identities'
const lifetime = new AbortController()
const identities = ref<Identity[]>([])
const keyword = ref('')
const { page, pageSize, total, visibleRows, setPage } = useListPage(() => identities.value.filter(row =>
  matchesKeyword(keyword.value, row.owner, row.public_key, row.ports.join(', '))), () => keyword.value)
const loadError = ref('')
const formError = ref('')
const revokeError = ref('')
const loading = ref(false)
const busy = ref(false)
const editing = ref(false)
const revoking = ref<Identity>()
const draft = reactive({ owner: undefined as string | undefined, publicKey: '', ports: '', revision: undefined as string | undefined })

const eligible = computed(() => {
  const assigned = new Set(identities.value.map(row => row.owner))
  return props.accounts
    .filter(account => account.enabled && account.role !== 'viewer' && !account.must_change && !assigned.has(account.username))
    .map(account => ({ label: account.username, value: account.username }))
})

function errorText(error: unknown) {
  return error instanceof Error ? error.message : '操作失败，请重试。'
}

async function load() {
  if (loading.value) return
  loading.value = true
  loadError.value = ''
  const { signal } = lifetime
  try {
    const result = await api<Identity[]>(endpoint, 'GET', undefined, signal)
    if (!signal.aborted) identities.value = result
  } catch (error) {
    if (!signal.aborted) loadError.value = errorText(error)
  } finally {
    if (!signal.aborted) loading.value = false
  }
}

function open(row?: Identity) {
  if (!canConfigure.value) return
  draft.owner = row?.owner
  draft.publicKey = row?.public_key ?? ''
  draft.ports = row?.ports.join(', ') ?? ''
  draft.revision = row?.revision
  formError.value = ''
  editing.value = true
}

function portList(text: string) {
  const entries = text.trim().split(/[,，\s]+/)
  const ports = entries.map(value => /^\d{1,5}$/.test(value) ? Number(value) : NaN)
  if (ports.length > 16 || ports.some(port => !Number.isInteger(port) || port < 1 || port > 65535)) {
    throw new Error('请输入 1 至 16 个有效的 TCP 端口，范围为 1 至 65535。')
  }
  if (new Set(ports).size !== ports.length) throw new Error('TCP 端口不能重复。')
  return ports
}

function validPublicKey(text: string) {
  const [type, encoded] = text.split(/\s+/, 2)
  if (type !== 'ssh-ed25519' || !encoded || !/^[A-Za-z0-9+/]{68}$/.test(encoded)) return false
  // OpenSSH 公钥包含算法名和长度字段，后接 32 字节的 Ed25519 公钥。
  return atob(encoded).startsWith('\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20')
}

async function save() {
  if (!canConfigure.value || busy.value) return
  const { signal } = lifetime
  busy.value = true
  formError.value = ''
  try {
    if (!draft.owner) throw new Error('请选择平台账号。')
    const publicKey = draft.publicKey.trim()
    if (new TextEncoder().encode(publicKey).length > 1024) throw new Error('SSH 公钥不能超过 1024 字节。')
    if (!validPublicKey(publicKey)) throw new Error('请粘贴完整的 OpenSSH Ed25519 公钥。')
    const update = { public_key: publicKey, ports: portList(draft.ports), expected_revision: draft.revision }
    const result = await api<Identity>(`${endpoint}/${encodeURIComponent(draft.owner)}`, 'PUT', update, signal)
    if (signal.aborted) return
    const next = identities.value.filter(row => row.owner !== result.owner)
    identities.value = [...next, result].sort((left, right) => left.owner.localeCompare(right.owner))
    editing.value = false
    message.success('SSH 授权已保存')
  } catch (error) {
    if (!signal.aborted) {
      formError.value = error instanceof ApiError && error.status === 409
        ? 'SSH 授权已变更。请关闭窗口，刷新授权后再编辑。' : errorText(error)
    }
  } finally {
    if (!signal.aborted) busy.value = false
  }
}

function confirmRevocation(row?: Identity) {
  if (!canConfigure.value || busy.value || loading.value) return
  revoking.value = row
  revokeError.value = ''
}

async function revoke() {
  const row = revoking.value
  if (!canConfigure.value || busy.value || !row) return
  const { signal } = lifetime
  busy.value = true
  revokeError.value = ''
  try {
    const query = new URLSearchParams({ expected_revision: row.revision })
    await api(`${endpoint}/${encodeURIComponent(row.owner)}?${query}`, 'DELETE', undefined, signal)
    if (signal.aborted) return
    identities.value = identities.value.filter(identity => identity.owner !== row.owner)
    revoking.value = undefined
    message.success('SSH 反向监听授权已撤销')
  } catch (error) {
    if (!signal.aborted) {
      revokeError.value = error instanceof ApiError && error.status === 409
        ? 'SSH 授权已变更。请关闭窗口，刷新授权后重新选择。' : errorText(error)
    }
  } finally {
    if (!signal.aborted) busy.value = false
  }
}

function close() {
  if (!busy.value) editing.value = false
}

onMounted(load)
onUnmounted(() => lifetime.abort())
</script>

<template>
  <section class="ssh-access" aria-labelledby="ssh-access-title">
    <div class="ssh-toolbar">
      <h2 id="ssh-access-title">SSH 反向监听授权</h2>
      <a-space wrap>
        <a-button :loading="loading" :disabled="busy" @click="load">刷新授权</a-button>
        <a-button v-if="canConfigure" type="primary" :disabled="loading || busy || !!loadError || !eligible.length" @click="open()">新增授权</a-button>
      </a-space>
    </div>
    <div class="tools">
      <a-input-search v-model:value="keyword" aria-label="搜索 SSH 授权" placeholder="搜索账号、公钥或端口" allow-clear />
    </div>
    <a-alert v-if="loadError" type="error" show-icon :message="loadError" />
    <business-table :data="visibleRows" :loading="loading" stripe :row-config="{ keyField: 'owner' }"
      empty-text="暂无 SSH 授权" :first-row="((page) - 1) * (pageSize)">
      <vxe-column field="owner" title="平台账号" min-width="130" />
      <vxe-column title="反向 TCP 端口" min-width="180" class-name="wrap-table-cell">
        <template #default="{ row }">{{ row.ports.join(', ') }}</template>
      </vxe-column>
      <vxe-column v-if="canConfigure" title="操作" width="140">
        <template #default="{ row }">
          <a-space :size="0">
            <a-button type="link" size="small" :disabled="busy || loading" @click="open(row)">编辑</a-button>
            <a-button type="link" size="small" danger :disabled="busy || loading" @click="confirmRevocation(row)">撤销</a-button>
          </a-space>
        </template>
      </vxe-column>
    </business-table>
    <ListPagination :page="page" :page-size="pageSize" :total="total" @change="setPage" />
    <a-modal :open="canConfigure && Boolean(revoking)" centered :title="`撤销「${revoking?.owner ?? ''}」的 SSH 授权？`"
      ok-text="撤销授权" cancel-text="取消" :ok-button-props="{ danger: true }" :confirm-loading="busy"
      :mask-closable="false" :keyboard="!busy" :closable="!busy" :cancel-button-props="{ disabled: busy }"
      @ok="revoke" @cancel="confirmRevocation()">
      <p>撤销后将断开该账号已有的 SSH 转发。</p>
      <a-alert v-if="revokeError" type="error" show-icon :message="revokeError" />
    </a-modal>
    <a-modal :open="canConfigure && editing" :title="draft.revision ? '编辑 SSH 授权' : '新增 SSH 授权'" :footer="null"
      :mask-closable="false" :keyboard="!busy" @cancel="close">
      <a-form :model="draft" layout="vertical" :disabled="busy" @finish="save">
        <a-form-item label="平台账号" name="owner" html-for="ssh-authorization-owner" required>
          <a-input v-if="draft.revision" id="ssh-authorization-owner" :value="draft.owner" disabled />
          <a-select v-else id="ssh-authorization-owner" v-model:value="draft.owner" :options="eligible" show-search placeholder="选择平台账号" />
        </a-form-item>
        <a-form-item label="OpenSSH Ed25519 公钥" name="publicKey" html-for="ssh-authorization-key" required
          extra="粘贴以 ssh-ed25519 开头的完整公钥。">
          <a-textarea id="ssh-authorization-key" v-model:value="draft.publicKey" :maxlength="1024" :rows="3" />
        </a-form-item>
        <a-form-item label="反向 TCP 端口" name="ports" html-for="ssh-authorization-ports" required
          extra="使用逗号或空格分隔，网关还会检查部署端口范围和平台端口组。">
          <a-input id="ssh-authorization-ports" v-model:value="draft.ports" :maxlength="120" autocomplete="off" />
        </a-form-item>
        <a-alert v-if="formError" type="error" show-icon :message="formError" />
        <div class="ssh-actions">
          <a-button :disabled="busy" @click="close">取消</a-button>
          <a-button type="primary" html-type="submit" :loading="busy">保存授权</a-button>
        </div>
      </a-form>
    </a-modal>
  </section>
</template>

<style scoped>
.ssh-access { display: grid; gap: 12px; }
.ssh-toolbar { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 8px; }
.ssh-toolbar h2 { margin: 0; font-size: 16px; font-weight: 600; }
.ssh-actions { display: flex; justify-content: flex-end; gap: 8px; margin-top: 16px; }
</style>
