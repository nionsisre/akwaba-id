<script setup lang="ts">
// Result of the last action, announced to screen readers without moving the focus.
import Icon from './Icon.vue'
import type { Outcome } from './api'
defineProps<{ outcome: Outcome | null; text?: string }>()
</script>

<template>
  <p class="notice" :class="outcome === 'ok' ? 'good' : 'bad'" role="status" aria-live="polite">
    <template v-if="outcome">
      <Icon :name="outcome === 'ok' ? 'circle-check' : 'circle-exclamation'" />
      <span>{{ text ?? $t('outcome.' + outcome) }}</span>
    </template>
  </p>
</template>
