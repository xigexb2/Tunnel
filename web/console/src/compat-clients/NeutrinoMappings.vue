<!--
  展示并编辑中微子提供端的 TCP 和 UDP 业务端口映射。
  创建时间：2026-12-11T22:35:26+08:00
  版本：0.0.1
  作者：xigexb
-->
<script setup lang="ts">
import ListPagination from '../lists/ListPagination.vue'
import { useListPage } from '../lists/useListPage'
import { computed, nextTick, ref, useId } from 'vue'
import { Popconfirm as APopconfirm } from 'ant-design-vue'
import BusinessDrawer from '../layout/BusinessDrawer.vue'
import type { NeutrinoMapping } from './api'
import { checkedMapping, maxMappings, udpDefaults } from './neutrino-fields'

defineOptions({ inheritAttrs: false })
const props = withDefaults(defineProps<{
  disabled: boolean
  mappings: NeutrinoMapping[]
  save: (mappings: NeutrinoMapping[]) => Promise<boolean>
  saveError: string
  providerId?: string
  canCreate?: boolean
  canEdit?: boolean
  canDelete?: boolean
}>(), { canCreate: true, canEdit: true, canDelete: true })
const id = useId()
const draft = ref<NeutrinoMapping>()
const originalMapping = ref<NeutrinoMapping>()
const originalKey = computed(() => originalMapping.value && key(originalMapping.value))
const dirty = ref(false)
const error = ref('')
const protocols = [{ value: 'tcp', label: 'TCP' }, { value: 'udp', label: 'UDP' }]
// 更换入口协议或端口会释放旧监听并申请新监听。
const lockEndpoint = computed(() => !!originalKey.value && (!props.canCreate || !props.canDelete))

/** 同一监听端口可以分别用于 TCP 和 UDP。 */
function key(row: NeutrinoMapping) {
  return `${row.protocol}:${row.listen_port}`
}

/** 将表格行与持久化设置分开，避免提交界面字段。 */
const rows = computed(() => props.mappings.map(mapping => ({ ...mapping, endpoint: key(mapping) })))

/** 从当前设置复制映射，新增时采用常见的本机目标和 UDP 默认值。 */
function open(mapping?: NeutrinoMapping) {
  dirty.value = false
  error.value = ''
  originalMapping.value = mapping && props.mappings.find(row => key(row) === key(mapping))
  draft.value = mapping ? { ...udpDefaults, ...mapping } : {
    provider_id: props.providerId ?? '', protocol: 'tcp', listen_port: 0, target_host: '127.0.0.1', target_port: 0, ...udpDefaults,
  }
}

/** 验证端口和目标，将映射写入待保存列表。 */
async function apply() {
  if (!draft.value || props.disabled) return
  try {
    error.value = ''
    const original = originalKey.value
    if (original && JSON.stringify(props.mappings.find(row => key(row) === original)) !== JSON.stringify(originalMapping.value)) {
      throw new Error('这条映射已被其他操作修改或删除，请关闭编辑框并核对最新记录。')
    }
    const peers = props.mappings.filter(mapping => key(mapping) !== original)
    const updated = checkedMapping(draft.value, peers)
    const next = original ? props.mappings.map(mapping => key(mapping) === original ? updated : mapping) : [...peers, updated]
    if (await props.save(next)) draft.value = undefined
    else error.value = props.saveError || '映射未保存，请重试。'
  } catch (reason) {
    error.value = reason instanceof Error ? reason.message : '映射格式有误。'
  }
}

/** 删除待保存列表中的一行，并将焦点移回添加操作。 */
async function remove(row: NeutrinoMapping) {
  if (props.disabled || !await props.save(props.mappings.filter(mapping => key(mapping) !== key(row)))) return
  await nextTick()
  document.getElementById(`${id}-add`)?.focus()
}

/** UDP 的 IPv6 目标地址用方括号包围，便于区分端口。 */
function target(row: NeutrinoMapping) {
  return `${row.target_host.includes(':') ? `[${row.target_host}]` : row.target_host}:${row.target_port}`
}
const { page, pageSize, total, visibleRows, setPage } = useListPage(() => rows.value)
</script>

<template>
  <section v-bind="$attrs" :aria-labelledby="`${id}-heading`">
    <div class="mapping-header">
      <h2 :id="`${id}-heading`">端口映射</h2>
      <a-button v-if="canCreate" :id="`${id}-add`" :disabled="disabled || mappings.length >= maxMappings" @click="open()">添加映射</a-button>
    </div>
    <p class="mapping-hint">业务端口须在「端口资源」中登记并授权给提供端。目标地址从中微子客户端所在主机访问。</p>
    <business-table :data="visibleRows" :first-row="(page - 1) * pageSize" :row-config="{ keyField: 'endpoint' }" custom-selection empty-text="暂无端口映射">
      <vxe-column v-if="!providerId" field="provider_id" title="提供端 ID" min-width="145" show-overflow="title" />
      <vxe-column title="协议" width="76"><template #default="{ row }">{{ row.protocol.toUpperCase() }}</template></vxe-column>
      <vxe-column field="listen_port" title="业务端口" width="92" />
      <vxe-column title="客户端目标" min-width="135" show-overflow="title">
        <template #default="{ row }"><code>{{ target(row) }}</code></template>
      </vxe-column>
      <vxe-column v-if="canEdit || canDelete" title="操作" width="120" fixed="right">
        <template #default="{ row }">
          <div class="mapping-actions">
            <a-button v-if="canEdit" type="link" size="small" :disabled="disabled" :aria-label="`编辑 ${row.protocol.toUpperCase()} ${row.listen_port} 映射`"
              @click="open(row)">编辑</a-button>
            <a-popconfirm v-if="canDelete" :title="`确认删除 ${row.protocol.toUpperCase()} ${row.listen_port} 映射？`" ok-text="删除" cancel-text="取消" @confirm="remove(row)">
              <a-button type="link" size="small" danger :disabled="disabled" :aria-label="`删除 ${row.protocol.toUpperCase()} ${row.listen_port} 映射`">删除</a-button>
            </a-popconfirm>
          </div>
        </template>
      </vxe-column>
    </business-table>
    <ListPagination v-if="total > 10" :page="page" :page-size="pageSize" :total="total" @change="setPage" />
  </section>

  <BusinessDrawer v-if="draft" :title="originalKey ? '编辑中微子端口映射' : '添加中微子端口映射'" :dirty="dirty" :busy="disabled" @close="draft = undefined">
    <a-alert v-if="error" class="mapping-error" type="error" show-icon :message="error" role="alert" />
    <a-form :model="draft" :disabled="disabled" layout="vertical" :id="`${id}-form`" @finish="apply" @input="dirty = true">
      <a-form-item v-if="!providerId" label="提供端 ID" :html-for="`${id}-provider`" required extra="填写 Tunnel 中已登记的提供端 ID。">
        <a-input :id="`${id}-provider`" v-model:value="draft.provider_id" autocomplete="off" aria-required="true" />
      </a-form-item>
      <a-form-item label="协议" :html-for="`${id}-protocol`" required>
        <a-select :id="`${id}-protocol`" v-model:value="draft.protocol" :options="protocols" :disabled="lockEndpoint" aria-label="协议" @change="dirty = true" />
      </a-form-item>
      <a-form-item label="业务端口" :html-for="`${id}-listen`" required>
        <a-input-number :id="`${id}-listen`" v-model:value="draft.listen_port" :min="1" :max="65535" :precision="0" :disabled="lockEndpoint"
          inputmode="numeric" aria-required="true" @change="dirty = true" />
      </a-form-item>
      <div class="mapping-fields">
        <a-form-item label="目标主机" :html-for="`${id}-target-host`" required>
          <a-input :id="`${id}-target-host`" v-model:value="draft.target_host" :maxlength="253" autocomplete="off" aria-required="true" />
        </a-form-item>
        <a-form-item label="目标端口" :html-for="`${id}-target-port`" required>
          <a-input-number :id="`${id}-target-port`" v-model:value="draft.target_port" :min="1" :max="65535" :precision="0"
            inputmode="numeric" aria-required="true" @change="dirty = true" />
        </a-form-item>
      </div>
      <div v-if="draft.protocol === 'udp'" class="mapping-fields">
        <a-form-item label="UDP 响应数" :html-for="`${id}-responses`" extra="设置为 0 或负数时无需响应。">
          <a-input-number :id="`${id}-responses`" v-model:value="draft.udp_responses" :min="-2147483648" :max="64" :precision="0"
            @change="dirty = true" />
        </a-form-item>
        <a-form-item label="UDP 响应超时（毫秒）" :html-for="`${id}-timeout`" extra="设置为 0 或负数时无需响应。">
          <a-input-number :id="`${id}-timeout`" v-model:value="draft.udp_timeout_ms" :min="Number.MIN_SAFE_INTEGER" :max="60000" :precision="0"
            @change="dirty = true" />
        </a-form-item>
      </div>
    </a-form>
    <template #footer="{ requestClose }">
      <a-button :disabled="disabled" @click="requestClose">取消</a-button>
      <a-button type="primary" :loading="disabled" html-type="submit" :form="`${id}-form`">应用映射</a-button>
    </template>
  </BusinessDrawer>
</template>

<style scoped>
h2 { margin: 0; font-size: 16px; }
.mapping-header, .mapping-actions { display: flex; justify-content: space-between; flex-wrap: wrap; align-items: center; gap: 8px; }
.mapping-hint { margin: 6px 0 12px; color: var(--console-muted); }
.mapping-actions { justify-content: flex-start; gap: 2px; }
.mapping-actions :deep(button) { padding-inline: 4px; }
.mapping-error { margin-block-end: 12px; }
.mapping-fields { display: grid; column-gap: 14px; }
.ant-input-number { width: 100%; }
@media (min-width: 540px) { .mapping-fields { grid-template-columns: repeat(2, minmax(0, 1fr)); } }
</style>
