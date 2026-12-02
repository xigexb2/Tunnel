<script setup lang="ts">
import ConsoleIcon from '../layout/ConsoleIcon.vue'

defineProps<{
  label: string
  value: number | string
  icon: InstanceType<typeof ConsoleIcon>['$props']['name']
  tone?: 'incoming' | 'outgoing' | 'warning' | 'danger'
  unit?: string
  note?: string
}>()
</script>

<template>
  <div class="metric-tile" :data-tone="tone">
    <span class="metric-icon"><ConsoleIcon :name="icon" /></span>
    <dl class="metric-content">
      <dt>{{ label }}</dt>
      <dd>{{ value }} <small v-if="unit">{{ unit }}</small></dd>
      <dd v-if="note" class="metric-note">{{ note }}</dd>
    </dl>
  </div>
</template>

<style scoped>
.metric-tile {
  --metric-accent: var(--console-accent-text);
  display: flex;
  align-items: center;
  gap: 12px;
  min-block-size: 86px;
  min-inline-size: 0;
}
.metric-tile[data-tone='incoming'] { --metric-accent: var(--console-chart-in); }
.metric-tile[data-tone='outgoing'] { --metric-accent: var(--console-chart-out); }
.metric-tile[data-tone='warning'] { --metric-accent: var(--console-warning); }
.metric-tile[data-tone='danger'] { --metric-accent: var(--console-danger); }
.metric-icon {
  display: grid;
  flex: none;
  place-items: center;
  inline-size: 40px;
  block-size: 40px;
  border-radius: 10px;
  color: var(--metric-accent);
  background: color-mix(in srgb, var(--metric-accent) 11%, var(--console-surface));
}
.metric-icon svg { inline-size: 21px; block-size: 21px; }
.metric-content {
  min-inline-size: 0;
  margin: 0;
  overflow-wrap: anywhere;
}
.metric-content dt { color: var(--console-muted); font-size: 13px; line-height: 1.35; }
.metric-content dd {
  margin: 3px 0 0;
  color: var(--console-text);
  font-size: clamp(19px, 2vw, 25px);
  font-weight: 720;
  font-variant-numeric: tabular-nums;
  line-height: 1.1;
}
.metric-content small, .metric-content .metric-note {
  color: var(--console-muted);
  font-size: 12px;
  font-weight: 500;
  line-height: 1.35;
}
@container (max-width: 420px) {
  .metric-tile { display: grid; align-content: start; gap: 8px; min-block-size: 108px; }
  .metric-icon { inline-size: 32px; block-size: 32px; border-radius: 8px; }
  .metric-icon svg { inline-size: 17px; block-size: 17px; }
}
</style>
