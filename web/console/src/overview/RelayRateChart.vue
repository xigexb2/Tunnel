<script setup lang="ts">
import { computed } from 'vue'

const props = defineProps<{ samples: readonly { observed: number; up: bigint; down: bigint }[] }>()

const directions = [
  { key: 'up', label: '入流量（上行）' },
  { key: 'down', label: '出流量（下行）' },
] as const

const latest = computed(() => props.samples.at(-1))
const peak = computed(() => {
  let maximum = 0n
  for (const { up, down } of props.samples) {
    if (up > maximum) maximum = up
    if (down > maximum) maximum = down
  }
  return maximum
})

const formatRate = (value: bigint) => `${value.toLocaleString('zh-CN')} B/s`
const barHeight = (value: bigint) => peak.value ? `${Number(value) / Number(peak.value) * 100}%` : '0%'
</script>

<template>
  <div class="relay-rates">
    <section v-for="{ key, label } in directions" :key="key" class="rate-series" :class="key" :aria-label="label">
      <div class="rate-header">
        <h3>{{ label }}</h3>
        <strong>{{ latest ? formatRate(latest[key]) : '待采样' }}</strong>
      </div>
      <div class="rate-plot">
        <div class="rate-bars" role="img"
          :aria-label="latest ? `最近 ${samples.length} 次采样，最新 ${formatRate(latest[key])}` : '等待采样数据'">
          <div v-for="sample in samples" :key="sample.observed" class="rate-slot"
            :title="formatRate(sample[key])" aria-hidden="true">
            <span v-if="sample[key] === 0n" class="rate-zero" />
            <span v-else class="rate-bar" :style="{ height: barHeight(sample[key]) }" />
          </div>
        </div>
        <div class="rate-scale" :class="{ 'has-peak': peak > 0n }" aria-hidden="true">
          <span v-if="peak > 0n">{{ formatRate(peak) }}</span>
          <span>0 B/s</span>
        </div>
      </div>
    </section>
    <p v-if="!latest" class="rate-status" role="status">等待下一次采样</p>
    <p v-else-if="peak === 0n" class="rate-status">当前采样窗口内无流量</p>
  </div>
</template>

<style scoped>
.relay-rates { display: grid; gap: 10px; margin-block-start: 12px; }
.rate-series { --rate-color: #5b7fb4; min-inline-size: 0; }
.rate-series.down { --rate-color: #3c8c78; }
.rate-header { display: flex; flex-wrap: wrap; align-items: baseline; justify-content: space-between; gap: 4px 12px; }
.rate-header h3 { display: flex; align-items: center; gap: 6px; margin: 0; font-size: 13px; font-weight: 600; }
.rate-header h3::before { inline-size: 8px; block-size: 8px; border-radius: 2px; background: var(--rate-color); content: ''; }
.rate-header strong { color: var(--console-text); font-variant-numeric: tabular-nums; overflow-wrap: anywhere; }
.rate-plot { display: grid; grid-template-columns: minmax(0, 1fr) min(16ch, 28%); gap: 8px; margin-block-start: 4px; }
.rate-bars {
  display: grid;
  grid-auto-flow: column;
  grid-auto-columns: minmax(0, 1fr);
  align-items: stretch;
  gap: 2px;
  block-size: 66px;
  padding-inline: 4px;
  background: var(--console-surface-muted);
  border-start-end-radius: 4px;
  border-inline-start: 1px solid var(--console-border);
  border-block-end: 1px solid var(--console-border);
}
.rate-slot { display: grid; justify-items: center; align-items: end; min-inline-size: 0; }
.rate-bar, .rate-zero { inline-size: min(90%, 30px); background: var(--rate-color); border-radius: 2px 2px 0 0; }
.rate-bar { min-block-size: 1px; }
/* 零值用基线标记，实际采样的柱高仍对应速率。 */
.rate-zero { block-size: 2px; }
.rate-scale {
  display: flex;
  flex-direction: column;
  justify-content: flex-end;
  color: var(--console-muted);
  font-size: 11px;
  font-variant-numeric: tabular-nums;
  line-height: 1.2;
  overflow-wrap: anywhere;
}
.rate-scale.has-peak { justify-content: space-between; }
.rate-status { margin: 0; color: var(--console-muted); font-size: 12px; }
@media (max-width: 767px) {
  .rate-plot { gap: 6px; }
  .rate-bars { block-size: 52px; }
}
</style>
