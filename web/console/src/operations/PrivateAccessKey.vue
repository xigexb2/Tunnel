<script setup lang="ts">
const keyInfo = defineModel<{ path: string; value: string } | null>({ required: true })
</script>

<template>
  <a-modal :open="keyInfo !== null" title="私有访问密钥" :closable="false" :mask-closable="false" :keyboard="false"
    :cancel-button-props="{ style: { display: 'none' } }" ok-text="已保存" @ok="keyInfo = null">
    <p>映射 {{ keyInfo?.path }} 的密钥只显示一次。请保存到访问端的密钥文件，再通过客户端配置的 <code>secret_file</code> 引用。</p>
    <a-input :value="keyInfo?.value" aria-label="私有访问密钥" readonly autocomplete="off" />
  </a-modal>
</template>
