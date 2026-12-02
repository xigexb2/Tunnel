<script setup lang="ts">
import type { Mapping } from '../../api'
import { useConsole } from '../../store'

defineProps<{ mapping: Mapping; busy: boolean; activating: boolean }>()
const emit = defineEmits<{ detail: []; edit: []; toggle: []; delete: [] }>()
const consoleState = useConsole()
</script>

<template>
  <a-button type="link" @click="emit('detail')">详情</a-button>
  <a-button v-if="consoleState.can('mappings.edit')" type="link" :disabled="busy || activating" @click="emit('edit')">编辑</a-button>
  <a-button v-if="consoleState.can('mappings.edit')" type="link" :disabled="busy" @click="emit('toggle')">
    {{ (mapping.enabled || (mapping.desired_mapping?.enabled && activating)) ? '停用' : '启用' }}
  </a-button>
  <a-button v-if="consoleState.can('mappings.delete')" type="link" danger :disabled="busy" @click="emit('delete')">删除</a-button>
</template>
