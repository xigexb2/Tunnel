<script setup lang="ts">
import type { Client } from '../api'
import BusinessDrawer from '../layout/BusinessDrawer.vue'
import ClientKeyPanel from './ClientKeyPanel.vue'

defineProps<{ client: Pick<Client, 'id' | 'label'> }>()
const emit = defineEmits<{ close: [] }>()
</script>

<template>
  <BusinessDrawer title="客户端 key" :description="client.label" :width="560" @close="emit('close')">
    <template #summary>
      <span class="client-id">客户端 ID <code>{{ client.id }}</code></span>
    </template>
    <ClientKeyPanel :key="client.id" :client="client" />
  </BusinessDrawer>
</template>

<style scoped>
.client-id { overflow-wrap: anywhere; }
</style>
