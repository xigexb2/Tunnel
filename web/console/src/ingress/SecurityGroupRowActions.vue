<script setup lang="ts">
const props = defineProps<{ busy: boolean; canConfigure: boolean; bound: boolean; enabled: boolean }>()
const emit = defineEmits<{
  preview: []
  edit: []
  action: [action: 'disable' | 'enable' | 'delete' | 'replace']
}>()
</script>

<template>
  <a-button size="small" :disabled="busy" @click="emit('preview')">验证规则</a-button>
  <a-button v-if="canConfigure" type="text" size="small" :disabled="busy" @click="emit('edit')">编辑</a-button>
  <a-button v-if="canConfigure && bound" type="text" size="small" :disabled="busy" @click="emit('action', 'replace')">批量换绑</a-button>
  <a-button v-if="canConfigure" type="text" size="small" :danger="props.enabled" :disabled="busy" @click="emit('action', props.enabled ? 'disable' : 'enable')">{{ props.enabled ? '停用' : '启用' }}</a-button>
  <a-button v-if="canConfigure" type="text" size="small" danger :disabled="busy" @click="emit('action', 'delete')">删除</a-button>
</template>
