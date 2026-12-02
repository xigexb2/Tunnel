<script setup lang="ts">
import { computed } from 'vue'

const props = defineProps<{ rows: { label: string; count: number }[]; label: string; empty: string; tone?: 'danger' }>()
const peak = computed(() => props.rows.reduce((highest, row) => Math.max(highest, row.count), 1))
</script>

<template>
  <ul v-if="rows.length" class="monitor-bars" :class="tone" :aria-label="label">
    <li v-for="row in rows" :key="row.label">
      <span>{{ row.label }}</span>
      <span class="bar-track" aria-hidden="true"><i :style="{ width: row.count / peak * 100 + '%' }" /></span>
      <strong>{{ row.count.toLocaleString('zh-CN') }}</strong>
    </li>
  </ul>
  <div v-else class="bars-empty">{{ empty }}</div>
</template>

<style scoped>
.monitor-bars { display: grid; gap: 12px; padding: 0; margin: 4px 0 0; list-style: none; }
.monitor-bars li { display: grid; grid-template-columns: minmax(64px, auto) minmax(24px, 1fr) auto; gap: 9px; align-items: center; }
.monitor-bars span { color: var(--console-muted); font-size: 12px; }
.monitor-bars strong { min-width: 1.5em; text-align: end; font-variant-numeric: tabular-nums; font-size: 13px; }
.bar-track { background: var(--console-surface-muted); height: 8px; border-radius: 6px; overflow: hidden; }
.bar-track i { height: 100%; display: block; background: var(--console-chart-in); border-radius: inherit; }
.danger .bar-track i { background: var(--console-danger); }
.bars-empty { display: grid; min-height: 110px; place-items: center; color: var(--console-muted); text-align: center; }
</style>
