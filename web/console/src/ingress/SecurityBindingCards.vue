<script setup lang="ts">
defineProps<{
  rows: { path: string; mapping: string; group: string; blocked: boolean; editable: boolean; publicRoute: boolean }[]
  loading: boolean
  canConfigure: boolean
  busy: boolean
}>()
const emit = defineEmits<{ edit: [path: string] }>()
</script>

<template>
  <ul v-if="rows.length" class="compact-list">
    <li v-for="row in rows" :key="row.path" class="compact-card">
      <div class="compact-card__header">
        <h3 class="compact-card__title">{{ row.mapping }}</h3>
        <a-tag v-if="row.blocked" color="red">拒绝接入</a-tag><a-tag v-else color="green">规则生效</a-tag>
      </div>
      <p class="compact-card__description"><code>{{ row.path }}</code></p>
      <dl class="compact-card__facts"><div><dt>安全组</dt><dd>{{ row.group }}</dd></div></dl>
      <div v-if="canConfigure && (row.editable || row.publicRoute)" class="compact-card__actions">
        <a-button v-if="row.editable" type="link" :disabled="busy" @click="emit('edit', row.path)">修改</a-button>
        <span v-else>在公网路由中修改</span>
      </div>
    </li>
  </ul>
  <p v-else class="compact-empty">{{ loading ? '正在加载映射绑定' : '暂无安全组绑定' }}</p>
</template>
