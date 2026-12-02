<script setup lang="ts">
defineProps<{ busy: boolean; canConfigure: boolean; bound: boolean; enabled: boolean }>()
const emit = defineEmits<{
  preview: []
  edit: []
  action: [action: 'disable' | 'delete' | 'replace']
}>()
</script>

<template>
  <a-button type="link" size="small" :disabled="busy" @click="emit('preview')">预览匹配</a-button>
  <a-button v-if="canConfigure" type="link" size="small" :disabled="busy" @click="emit('edit')">编辑</a-button>
  <a-button v-if="canConfigure && bound" type="link" size="small" :disabled="busy" @click="emit('action', 'replace')">批量换绑</a-button>
  <a-button v-if="canConfigure && enabled" type="link" size="small" danger :disabled="busy" @click="emit('action', 'disable')">停用</a-button>
  <a-button v-if="canConfigure" type="link" size="small" danger :disabled="busy" @click="emit('action', 'delete')">删除</a-button>
</template>
