<script setup lang="ts">
import { ref } from 'vue'
import { useI18n } from 'vue-i18n'
import Notice from '../Notice.vue'
import { changePassword, type Outcome } from '../api'

const emit = defineEmits<{ ended: [] }>()
const { t } = useI18n()
const f = ref({ current: '', next: '', again: '' })
const outcome = ref<Outcome | null>(null)
const text = ref<string>()
const busy = ref(false)

async function submit() {
  text.value = undefined
  if (f.value.next !== f.value.again) {
    outcome.value = 'invalid'
    text.value = t('password.mismatch')
    return
  }
  busy.value = true
  outcome.value = await changePassword(f.value.current, f.value.next)
  busy.value = false
  f.value = { current: '', next: '', again: '' }
  // Success signs the account out everywhere; a wrong current password burns the token.
  if (outcome.value === 'ok') {
    text.value = t('password.done')
    setTimeout(() => emit('ended'), 2500)
  } else if (outcome.value === 'expired' || outcome.value === 'forbidden') {
    emit('ended')
  }
}
</script>

<template>
  <section class="card narrow">
    <h1>{{ t('password.heading') }}</h1>
    <Notice :outcome="outcome" :text="text" />
    <form @submit.prevent="submit">
      <input type="text" name="username" autocomplete="username" hidden>
      <div class="field">
        <label for="w-cur">{{ t('password.current') }}</label>
        <input id="w-cur" v-model="f.current" type="password" autocomplete="current-password" required>
      </div>
      <div class="field">
        <label for="w-new">{{ t('password.new') }}</label>
        <input id="w-new" v-model="f.next" type="password" autocomplete="new-password" minlength="12" required aria-describedby="w-help">
        <p id="w-help" class="help">{{ t('password.help') }}</p>
      </div>
      <div class="field">
        <label for="w-again">{{ t('password.confirm') }}</label>
        <input id="w-again" v-model="f.again" type="password" autocomplete="new-password" minlength="12" required>
      </div>
      <div class="buttons">
        <button class="primary" type="submit" :disabled="busy">{{ t('password.submit') }}</button>
      </div>
    </form>
  </section>
</template>
