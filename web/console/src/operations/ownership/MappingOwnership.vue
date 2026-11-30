<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { message } from 'ant-design-vue'
import { ApiError, api, type Mapping, type MappingOwnership } from '../../api'

type Snapshot = MappingOwnership & { desired_revision: string }
type Action = 'delegate' | 'targets' | 'reclaim'
const props = defineProps<{ mapping: Mapping; providerLabel: string; canConfigure: boolean; disabled: boolean }>()
const emit = defineEmits<{ changed: [] }>()

const scope = computed(() => '/mapping-ownership' + props.mapping.path)
const snapshot = ref<Snapshot>()
const action = ref<Action>()
const targets = ref('')
const busy = ref(false)
const error = ref('')
const stale = ref(false)
const source = computed(() => snapshot.value ?? props.mapping)
const editBlocked = computed(() => props.disabled || busy.value || props.mapping.config_state === 'pending'
  || props.mapping.config_state === 'committed')
const titles: Record<Action, string> = {
  delegate: '委托配置所有权', targets: '编辑允许目标', reclaim: '收回配置所有权',
}
const actions: Record<Action, string> = { delegate: '确认委托', targets: '保存目标', reclaim: '确认收回' }

watch(() => props.mapping.desired_revision, revision => {
  if (!action.value && revision !== snapshot.value?.desired_revision) snapshot.value = undefined
})

async function open(next: Action) {
  if (editBlocked.value || !props.canConfigure) return
  error.value = ''
  stale.value = false
  busy.value = true
  try {
    const current = await api<Snapshot>(scope.value)
    snapshot.value = current
    if ((next === 'delegate') !== (current.config_source === 'managed')) {
      error.value = '所有权已变化，请按当前状态重新选择操作。'
      emit('changed')
      return
    }
    targets.value = current.config_source === 'local'
      ? current.local_allowed_targets.join('\n')
      : props.mapping.target
    action.value = next
  } catch (reason) {
    error.value = reason instanceof Error ? reason.message : '读取配置所有权失败'
  } finally {
    busy.value = false
  }
}

function close() {
  if (busy.value) return
  action.value = undefined
  error.value = ''
  if (props.mapping.desired_revision !== snapshot.value?.desired_revision) snapshot.value = undefined
}

async function save() {
  if (!action.value || !snapshot.value || busy.value || stale.value || !props.canConfigure) return
  const expected_revision = snapshot.value.desired_revision
  let input: { source: 'managed'; expected_revision: string }
    | { source: 'local'; expected_revision: string; allowed_targets: string[] }
  if (action.value === 'reclaim') {
    input = { source: 'managed', expected_revision }
  } else {
    const allowed_targets = targets.value.split(/\r?\n/).map(value => value.trim()).filter(Boolean)
    if (allowed_targets.length < 1 || allowed_targets.length > 32 || new Set(allowed_targets).size !== allowed_targets.length) {
      error.value = '请填写 1 至 32 个不同的目标地址，每行一个。'
      return
    }
    input = { source: 'local', expected_revision, allowed_targets }
  }

  error.value = ''
  busy.value = true
  try {
    snapshot.value = await api<Snapshot>(scope.value, 'PUT', input)
    message.success(input.source === 'managed' ? '配置所有权已收回' : '提供端所有权及允许目标已保存')
    action.value = undefined
    emit('changed')
  } catch (reason) {
    stale.value = reason instanceof ApiError && reason.status === 409
    error.value = stale.value
      ? '映射版本已变化或正在应用。草稿已保留，关闭后重新打开可读取最新版本。'
      : reason instanceof Error ? reason.message : '保存配置所有权失败'
    if (stale.value) emit('changed')
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <div class="mapping-ownership">
    <a-space wrap>
      <a-tag :color="source.config_source === 'local' ? 'blue' : undefined">
        {{ source.config_source === 'local' ? '提供端本地' : '平台托管' }}
      </a-tag>
      <template v-if="canConfigure">
        <template v-if="source.config_source === 'local'">
          <a-button size="small" :disabled="editBlocked" @click="open('targets')">编辑允许目标</a-button>
          <a-button size="small" :disabled="editBlocked" @click="open('reclaim')">收回所有权</a-button>
        </template>
        <a-button v-else-if="mapping.enabled" size="small" :disabled="editBlocked" @click="open('delegate')">委托给提供端</a-button>
      </template>
    </a-space>
    <template v-if="source.config_source === 'local'">
      <div class="ownership-provider">{{ providerLabel }} 可以发布此映射的名称和内网目标</div>
      <ul class="ownership-targets" aria-label="提供端允许目标">
        <li v-for="target in source.local_allowed_targets" :key="target"><code>{{ target }}</code></li>
      </ul>
    </template>
    <a-alert v-if="error && !action" type="error" :message="error" show-icon />
    <a-modal v-if="action" :open="true" :title="titles[action]" :ok-text="actions[action]"
      :mask-closable="false" :closable="!busy" :keyboard="!busy" :confirm-loading="busy"
      :ok-button-props="{ disabled: stale || !canConfigure }" @ok="save" @cancel="close">
      <a-alert v-if="error" type="error" :message="error" show-icon />
      <p v-if="action === 'reclaim'">收回后由平台维护映射，提供端将失去发布名称与内网目标的权限。</p>
      <a-form v-else layout="vertical" @finish="save">
        <p>{{ providerLabel }} 可在以下地址中选择目标，平台仍可随时停用映射。</p>
        <a-form-item label="允许目标" html-for="mapping-ownership-targets" extra="每行填写一个 IP:端口，IPv6 地址加方括号。">
          <a-textarea id="mapping-ownership-targets" v-model:value="targets" :rows="5" :maxlength="2048" :disabled="busy" />
        </a-form-item>
      </a-form>
    </a-modal>
  </div>
</template>

<style scoped>
.ownership-provider { color: var(--console-muted); margin-block: 6px; }
.ownership-targets { display: flex; flex-wrap: wrap; gap: 4px 12px; list-style: none; padding: 0; margin: 0; }
</style>
