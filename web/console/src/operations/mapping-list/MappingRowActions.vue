<script setup lang="ts">
import type { Mapping } from '../../api'
import { useConsole } from '../../store'

defineProps<{ mapping: Mapping; busy: boolean; activating: boolean }>()
const emit = defineEmits<{ detail: []; health: []; edit: []; toggle: []; delete: [] }>()
const consoleState = useConsole()
</script>

<template>
  <a-button size="small" @click="emit('detail')">详情</a-button>
  <a-button v-if="mapping.port != null" size="small" type="link" @click="emit('health')">健康检查</a-button>
  <a-button v-if="consoleState.can('mappings.edit')" type="text" size="small" :disabled="busy || activating" @click="emit('edit')">编辑</a-button>
  <a-button v-if="consoleState.can('mappings.edit')" type="text" size="small" :disabled="busy" @click="emit('toggle')">
    {{ (mapping.enabled || (mapping.desired_mapping?.enabled && activating)) ? '停用' : '启用' }}
  </a-button>
  <a-button v-if="consoleState.can('mappings.delete')" type="text" size="small" danger :disabled="busy" @click="emit('delete')">删除</a-button>
</template>
