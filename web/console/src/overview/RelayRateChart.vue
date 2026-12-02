<script setup lang="ts">
import { computed } from 'vue'
import TrafficChart from './TrafficChart.vue'

const props = defineProps<{ samples: readonly { observed: number; up: bigint; down: bigint }[] }>()

const points = computed(() => props.samples.map(({ up, down }, index) => ({
  label: '采样 ' + (index + 1),
  value: { in: up, out: down },
})))
const labels = ['较早', '最新']
const status = computed(() => {
  if (!props.samples.length) return '等待下一次采样'
  return props.samples.every(({ up, down }) => up === 0n && down === 0n) ? '当前采样窗口内无流量' : ''
})
</script>

<template>
  <TrafficChart :points="points" :labels="labels" unit="B/s" :status="status" show-latest />
</template>
