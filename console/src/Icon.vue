<script setup lang="ts">
import { icons } from './icons'
defineProps<{ name: string }>()
</script>

<template>
  <svg class="ico" :viewBox="icons[name].box" aria-hidden="true" focusable="false"><path :d="icons[name].d" /></svg>
</template>
