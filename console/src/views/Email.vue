<script setup lang="ts">
import { ref } from 'vue'
import { useI18n } from 'vue-i18n'
import Icon from '../Icon.vue'
import Notice from '../Notice.vue'
import { sendVerification, type Outcome } from '../api'

const emit = defineEmits<{ ended: [] }>()
const { t, locale } = useI18n()
const outcome = ref<Outcome | null>(null)
const text = ref<string>()
const busy = ref(false)

async function send() {
  busy.value = true
  const r = await sendVerification(locale.value)
  busy.value = false
  if (r.outcome === 'expired') return emit('ended')
  outcome.value = r.outcome
  text.value =
    r.outcome === 'ok' ? t('email.sent')
    : r.error === 'already_verified' ? t('email.already')
    : r.error === 'no_email' ? t('email.none')
    : r.error === 'mail_unavailable' ? t('email.unavailable')
    : undefined
  if (r.outcome === 'conflict' && r.error === 'already_verified') outcome.value = 'ok'
}
</script>

<template>
  <section class="card narrow">
    <h2>{{ t('email.heading') }}</h2>
    <p class="help">{{ t('email.intro') }}</p>
    <Notice :outcome="outcome" :text="text" />
    <div class="buttons">
      <button type="button" class="primary" :disabled="busy" @click="send"><Icon name="envelope" />{{ t('email.send') }}</button>
    </div>
  </section>
</template>
