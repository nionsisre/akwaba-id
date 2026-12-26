<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import Icon from '../Icon.vue'
import Notice from '../Notice.vue'
import { totpConfirm, totpOptions, totpRemove, totpState, type Outcome, type TotpOptions, type TotpState } from '../api'

const emit = defineEmits<{ ended: [] }>()
const { t } = useI18n()
const st = ref<TotpState | null>(null)
const outcome = ref<Outcome | null>(null)
const text = ref<string>()
const busy = ref(false)
const password = ref('')
const code = ref('')
const options = ref<TotpOptions | null>(null)
const codes = ref<string[] | null>(null)

async function load() {
  const r = await totpState()
  if (r.outcome === 'expired') return emit('ended')
  st.value = r.state ?? null
}
onMounted(load)

/** The QR code as one SVG path: a square per dark module, with a quiet zone. */
const qrPath = computed(() => {
  const rows = options.value?.qr ?? []
  let d = ''
  rows.forEach((row, y) => [...row].forEach((c, x) => { if (c === '1') d += `M${x + 4} ${y + 4}h1v1h-1z` }))
  return { d, size: rows.length + 8 }
})

async function start() {
  busy.value = true
  text.value = undefined
  const r = await totpOptions(password.value)
  busy.value = false
  password.value = ''
  outcome.value = r.outcome === 'ok' ? null : r.outcome
  if (r.outcome === 'expired' || r.outcome === 'forbidden') return emit('ended')
  options.value = r.options ?? null
}

async function confirm() {
  busy.value = true
  const r = await totpConfirm(code.value.replace(/\s/g, ''))
  busy.value = false
  code.value = ''
  if (r.outcome === 'expired') return emit('ended')
  if (r.outcome !== 'ok') {
    outcome.value = 'invalid'
    text.value = t('totp.wrongCode')
    return
  }
  outcome.value = null
  options.value = null
  codes.value = r.codes ?? []
  await load()
}

async function remove() {
  busy.value = true
  const r = await totpRemove(password.value)
  busy.value = false
  password.value = ''
  outcome.value = r
  if (r === 'expired' || r === 'forbidden') return emit('ended')
  text.value = r === 'ok' ? t('totp.removed') : undefined
  codes.value = null
  await load()
}
</script>

<template>
  <section v-if="st?.available" class="card narrow">
    <h2>{{ t('totp.heading') }}</h2>
    <p class="help">{{ t('totp.intro') }}</p>
    <Notice :outcome="outcome" :text="text" />

    <div v-if="codes" class="secret" role="status">
      <p>{{ t('totp.codesShown') }}</p>
      <ul class="codes" dir="ltr"><li v-for="c in codes" :key="c"><code>{{ c }}</code></li></ul>
      <div class="buttons"><button type="button" class="primary" @click="codes = null">{{ t('totp.codesDone') }}</button></div>
    </div>

    <template v-else-if="options">
      <p>{{ t('totp.scan') }}</p>
      <svg class="qr" :viewBox="`0 0 ${qrPath.size} ${qrPath.size}`" role="img" :aria-label="t('totp.qrLabel')"
           shape-rendering="crispEdges"><rect width="100%" height="100%" fill="#fff" /><path :d="qrPath.d" fill="#000" /></svg>
      <p class="help">{{ t('totp.manual') }}</p>
      <p><code class="uri" dir="ltr">{{ options.secret.replace(/(.{4})/g, '$1 ').trim() }}</code></p>
      <form @submit.prevent="confirm">
        <div class="field">
          <label for="t-code">{{ t('totp.code') }}</label>
          <input id="t-code" v-model="code" inputmode="numeric" autocomplete="one-time-code" maxlength="8" required dir="ltr">
        </div>
        <div class="buttons"><button class="primary" type="submit" :disabled="busy">{{ t('totp.confirm') }}</button></div>
      </form>
    </template>

    <form v-else @submit.prevent="st?.enabled ? remove() : start()">
      <p v-if="st?.enabled" class="muted">{{ t('totp.enabled', { n: st.recovery_left }) }}</p>
      <input type="text" name="username" autocomplete="username" hidden>
      <div class="field">
        <label for="t-pw">{{ t('password.current') }}</label>
        <input id="t-pw" v-model="password" type="password" autocomplete="current-password" required>
      </div>
      <div class="buttons">
        <button v-if="st?.enabled" class="danger" type="submit" :disabled="busy"><Icon name="trash-can" />{{ t('totp.remove') }}</button>
        <button v-else class="primary" type="submit" :disabled="busy"><Icon name="plus" />{{ t('totp.add') }}</button>
      </div>
    </form>
  </section>
</template>
