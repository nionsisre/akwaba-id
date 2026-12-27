<script setup lang="ts">
// Identities at external providers linked to the account, which may then sign in with
// them. Linking needs the current password and the person at the provider.
import { onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import Icon from '../Icon.vue'
import Notice from '../Notice.vue'
import { listLinks, startLink, takeLinked, unlink, type LinkInfo, type Outcome, type ProviderInfo } from '../api'

const emit = defineEmits<{ ended: [] }>()
const { t, locale } = useI18n()
const outcome = ref<Outcome | null>(null)
const text = ref<string>()
const busy = ref(false)
const list = ref<LinkInfo[]>([])
const providers = ref<ProviderInfo[]>([])
const f = ref({ provider: '', password: '' })
const confirmRemove = ref<number | null>(null)

async function load() {
  const r = await listLinks()
  if (r.outcome === 'expired') return emit('ended')
  list.value = r.links ?? []
  providers.value = r.providers ?? []
  if (!f.value.provider && providers.value.length) f.value.provider = providers.value[0].provider
}
onMounted(async () => {
  const back = takeLinked()
  if (back) {
    outcome.value = back === 'ok' ? 'ok' : 'invalid'
    text.value = t(back === 'ok' ? 'links.linked' : back === 'taken' ? 'links.taken' : 'links.failed')
  }
  await load()
})

const date = (s: number | null) =>
  s ? new Date(s * 1000).toLocaleDateString(locale.value, { dateStyle: 'medium' }) : ''

async function add() {
  busy.value = true
  text.value = undefined
  const r = await startLink(f.value.provider, f.value.password)
  f.value.password = ''
  // On success the browser is on its way to the provider.
  if (r === 'ok') return
  busy.value = false
  outcome.value = r
  // A wrong password burns the token: the console signs in again.
  if (r === 'expired' || r === 'forbidden') return emit('ended')
}

async function remove(subject: number) {
  if (confirmRemove.value !== subject) {
    confirmRemove.value = subject
    return
  }
  confirmRemove.value = null
  busy.value = true
  text.value = undefined
  outcome.value = await unlink(subject)
  busy.value = false
  if (outcome.value === 'expired') return emit('ended')
  if (outcome.value === 'ok') text.value = t('links.unlinked')
  await load()
}
</script>

<template>
  <section v-if="providers.length || list.length" class="card narrow">
    <h2>{{ t('links.heading') }}</h2>
    <p class="help">{{ t('links.intro') }}</p>
    <Notice :outcome="outcome" :text="text" />
    <div v-if="list.length" class="table-wrap">
      <table>
        <thead>
          <tr>
            <th scope="col">{{ t('links.provider') }}</th>
            <th scope="col">{{ t('links.address') }}</th>
            <th scope="col">{{ t('links.since') }}</th>
            <th scope="col">{{ t('accounts.actions') }}</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="l in list" :key="l.subject">
            <td><bdi>{{ l.label ?? t('links.unknown') }}</bdi></td>
            <td><bdi>{{ l.email ?? '' }}</bdi></td>
            <td>{{ date(l.linked_at) }}</td>
            <td><div class="row-actions">
              <button type="button" class="danger" :disabled="busy" @click="remove(l.subject)">
                <Icon name="trash-can" />{{ confirmRemove === l.subject ? t('links.confirmRemove') : t('links.remove') }}
              </button>
            </div></td>
          </tr>
        </tbody>
      </table>
    </div>
    <p v-else class="muted">{{ t('links.none') }}</p>
    <form v-if="providers.length" @submit.prevent="add">
      <input type="text" name="username" autocomplete="username" hidden>
      <div v-if="providers.length > 1" class="field">
        <label for="l-provider">{{ t('links.provider') }}</label>
        <select id="l-provider" v-model="f.provider">
          <option v-for="p in providers" :key="p.provider" :value="p.provider">{{ p.label }}</option>
        </select>
      </div>
      <div class="field">
        <label for="l-pw">{{ t('password.current') }}</label>
        <input id="l-pw" v-model="f.password" type="password" autocomplete="current-password" required aria-describedby="l-help">
        <p id="l-help" class="help">{{ t('links.passwordHelp') }}</p>
      </div>
      <div class="buttons">
        <button class="primary" type="submit" :disabled="busy || !f.provider">
          <Icon name="right-to-bracket" />{{ t('links.add', { provider: providers.find((p) => p.provider === f.provider)?.label ?? '' }) }}
        </button>
      </div>
    </form>
  </section>
</template>
