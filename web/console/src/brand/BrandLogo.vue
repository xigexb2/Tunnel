<script setup lang="ts">
import { computed, ref } from 'vue'
import type { ConsoleAppearance } from '../appearance/types'
import markLight from './logo-mark.svg?no-inline'
import markDark from './logo-mark-dark.svg?no-inline'
import { useConsoleAppearance } from './useConsoleAppearance'
import { defaultBrand } from './useConsoleBrand'

const props = defineProps<{ appearance?: ConsoleAppearance; markOnly?: boolean }>()
const { isDark } = useConsoleAppearance()
const brand = computed(() => props.appearance ?? defaultBrand)
const defaultMark = computed(() => isDark.value ? markDark : markLight)
const customMark = computed(() => isDark.value ? brand.value.logo_dark ?? brand.value.logo : brand.value.logo)
const failedMark = ref<string>()
const imageSource = computed(() => customMark.value && customMark.value !== failedMark.value ? customMark.value : defaultMark.value)

function restoreMark(event: Event) {
  if (imageSource.value === customMark.value && event.currentTarget instanceof HTMLImageElement
    && event.currentTarget.getAttribute('src') === imageSource.value) failedMark.value = imageSource.value
}
</script>

<template>
  <span class="brand-lockup">
    <img class="brand-logo" :src="imageSource" :alt="markOnly ? brand.site_name : ''"
      :title="markOnly ? `${brand.site_name} v${brand.version}` : undefined" width="120" height="120" @error="restoreMark">
    <span v-if="!markOnly" class="brand-label">
      <span class="brand-name" :title="brand.site_name">{{ brand.site_name }}</span>
      <span class="brand-version">v{{ brand.version }}</span>
    </span>
  </span>
</template>

<style scoped>
.brand-lockup {
  display: flex;
  align-items: center;
  gap: 10px;
  min-inline-size: 0;
}
.brand-logo {
  display: block;
  flex: none;
  inline-size: var(--console-mark-width, 36px);
  block-size: var(--console-mark-width, 36px);
  object-fit: contain;
}
.brand-label {
  display: grid;
  gap: 2px;
  min-inline-size: 0;
}
.brand-name {
  overflow: hidden;
  color: var(--console-text);
  font-size: var(--console-brand-name-size, 16px);
  font-weight: 720;
  line-height: 1.25;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.brand-version {
  color: var(--console-muted);
  font-size: 12px;
  font-weight: 500;
  font-variant-numeric: tabular-nums;
  line-height: 1.2;
}
</style>
