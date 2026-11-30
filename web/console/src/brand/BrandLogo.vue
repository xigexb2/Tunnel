<script setup lang="ts">
import logoLight from './logo.svg?no-inline'
import logoDark from './logo-dark.svg?no-inline'
</script>

<template>
  <picture class="brand-logo">
    <source :srcset="logoDark" media="(prefers-color-scheme: dark)">
    <img :src="logoLight" alt="xigexb-tunnel" width="554" height="118">
  </picture>
</template>

<style scoped>
.brand-logo {
  display: block;
  width: var(--console-logo-width, 186px);
  max-width: 100%;
}

.brand-logo img {
  display: block;
  width: 100%;
  height: auto;
}
</style>
