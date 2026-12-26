<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import Icon from '../Icon.vue'
import Notice from '../Notice.vue'
import { addPasskey, listPasskeys, removePasskey, type Outcome, type PasskeyInfo } from '../api'

const emit = defineEmits<{ ended: [] }>()
const { t, locale } = useI18n()
const outcome = ref<Outcome | null>(null)
const text = ref<string>()
const busy = ref(false)
const available = ref(false)
const supported = typeof window.PublicKeyCredential === 'function'
const list = ref<PasskeyInfo[]>([])
const f = ref({ name: '', password: '' })
const confirmRemove = ref<string | null>(null)

async function load() {
  const r = await listPasskeys()
  if (r.outcome === 'expired') return emit('ended')
  available.value = !!r.available
  list.value = r.passkeys ?? []
}
onMounted(load)

const date = (s: number | null) =>
  s ? new Date(s * 1000).toLocaleDateString(locale.value, { dateStyle: 'medium' }) : t('passkeys.never')

async function add() {
  busy.value = true
  text.value = undefined
  const r = await addPasskey(f.value.password, f.value.name)
  busy.value = false
  f.value.password = ''
  if (r === 'cancelled') {
    outcome.value = 'invalid'
    text.value = t('passkeys.cancelled')
    return
  }
  outcome.value = r
  // A wrong password burns the token: the console signs in again.
  if (r === 'expired' || r === 'forbidden') return emit('ended')
  if (r === 'ok') {
    text.value = t('passkeys.added')
    f.value.name = ''
    await load()
  }
}

async function remove(id: string) {
  if (confirmRemove.value !== id) {
    confirmRemove.value = id
    return
  }
  confirmRemove.value = null
  busy.value = true
  text.value = undefined
  outcome.value = await removePasskey(id)
  busy.value = false
  if (outcome.value === 'expired') return emit('ended')
  await load()
}
</script>

<template>
  <section class="card narrow">
    <h2>{{ t('passkeys.heading') }}</h2>
    <p class="help">{{ t('passkeys.intro') }}</p>
    <Notice :outcome="outcome" :text="text" />
    <p v-if="!available || !supported" class="muted">{{ t(available ? 'passkeys.unsupported' : 'passkeys.unavailable') }}</p>
    <div v-if="list.length" class="table-wrap">
      <table>
        <thead>
          <tr>
            <th scope="col">{{ t('passkeys.name') }}</th>
            <th scope="col">{{ t('passkeys.created') }}</th>
            <th scope="col">{{ t('passkeys.lastUsed') }}</th>
            <th scope="col">{{ t('accounts.actions') }}</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="p in list" :key="p.id">
            <td><bdi>{{ p.name }}</bdi> <span class="muted">({{ t(p.synced ? 'passkeys.synced' : 'passkeys.device') }})</span></td>
            <td>{{ date(p.created) }}</td>
            <td>{{ date(p.last_used) }}</td>
            <td><div class="row-actions">
              <button type="button" class="danger" :disabled="busy" @click="remove(p.id)">
                <Icon name="trash-can" />{{ confirmRemove === p.id ? t('passkeys.confirmRemove') : t('passkeys.remove') }}
              </button>
            </div></td>
          </tr>
        </tbody>
      </table>
    </div>
    <form v-if="available && supported" @submit.prevent="add">
      <input type="text" name="username" autocomplete="username" hidden>
      <div class="field">
        <label for="k-name">{{ t('passkeys.name') }}</label>
        <input id="k-name" v-model="f.name" maxlength="64" required :placeholder="t('passkeys.namePlaceholder')">
      </div>
      <div class="field">
        <label for="k-pw">{{ t('password.current') }}</label>
        <input id="k-pw" v-model="f.password" type="password" autocomplete="current-password" required aria-describedby="k-help">
        <p id="k-help" class="help">{{ t('passkeys.passwordHelp') }}</p>
      </div>
      <div class="buttons">
        <button class="primary" type="submit" :disabled="busy"><Icon name="key" />{{ t('passkeys.add') }}</button>
      </div>
    </form>
  </section>
</template>
