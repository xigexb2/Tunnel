<script setup lang="ts">
import logoLight from './logo.svg?no-inline'
import logoDark from './logo-dark.svg?no-inline'
import markLight from './logo-mark.svg?no-inline'
import markDark from './logo-mark-dark.svg?no-inline'
import { useConsoleAppearance } from './useConsoleAppearance'

defineProps<{ variant?: 'wordmark' | 'mark' }>()
const { isDark } = useConsoleAppearance()
</script>

<template>
  <img v-if="variant === 'mark'" class="brand-logo brand-logo--mark"
    :src="isDark ? markDark : markLight" alt="xigexb-tunnel" width="120" height="120">
  <img v-else class="brand-logo"
    :src="isDark ? logoDark : logoLight" alt="xigexb-tunnel" width="554" height="118">
</template>

<style scoped>
.brand-logo {
  display: block;
  inline-size: var(--console-logo-width, 186px);
  max-inline-size: 100%;
  block-size: auto;
}

.brand-logo--mark {
  inline-size: var(--console-mark-width, 34px);
}
</style>
