<script setup lang="ts">
import { computed, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import Icon from '../Icon.vue'
import Notice from '../Notice.vue'
import {
  act, registerApp, retireApp, updateApp,
  type App, type AppAnswer, type AppKind, type Outcome, type State,
} from '../api'

const props = defineProps<{ state: State; reload: () => Promise<void> }>()
const emit = defineEmits<{ ended: [] }>()
const { t } = useI18n()
const outcome = ref<Outcome | null>(null)
const busy = ref(false)
const form = ref({ org: '', client: '' })

// Registration and change share one form; `editing` names the application changed.
const editing = ref<string | null>(null)
const reg = ref({ client_id: '', kind: 'public' as AppKind, redirects: '', logout: '', jwks: '', rotate: false, consent: false })
const secret = ref<{ client_id: string; value: string } | null>(null)
const confirmRetire = ref<string | null>(null)
const jwksInvalid = ref(false)
const kinds: AppKind[] = ['public', 'secret', 'keys']
const isCentral = computed(() => props.state.actor.scope === 'Central')
const appName = (num: number) => props.state.apps.find((a) => a.num === num)?.client_id

async function run(f: () => Promise<Outcome>) {
  busy.value = true
  outcome.value = await f()
  busy.value = false
  if (outcome.value === 'expired') return emit('ended')
  if (outcome.value === 'ok') await props.reload()
}

const lines = (s: string) => s.split('\n').map((x) => x.trim()).filter((x) => x)

function startEdit(a: App) {
  editing.value = a.client_id
  secret.value = null
  reg.value = {
    client_id: a.client_id,
    kind: a.kind,
    redirects: a.redirect_uris.join('\n'),
    logout: a.post_logout_redirect_uris.join('\n'),
    jwks: a.jwks.length ? JSON.stringify({ keys: a.jwks }, null, 2) : '',
    rotate: false,
    consent: a.consent,
  }
}

function cancelEdit() {
  editing.value = null
  reg.value = { client_id: '', kind: 'public', redirects: '', logout: '', jwks: '', rotate: false, consent: false }
}

async function submit() {
  jwksInvalid.value = false
  let jwks: object[] = []
  if (reg.value.kind === 'keys') {
    try {
      const v = JSON.parse(reg.value.jwks)
      jwks = Array.isArray(v?.keys) ? v.keys : [v]
    } catch {
      jwksInvalid.value = true
      return
    }
  }
  const settings = {
    kind: reg.value.kind,
    redirect_uris: lines(reg.value.redirects),
    post_logout_redirect_uris: lines(reg.value.logout),
    jwks,
    exchange_to: editing.value ? (props.state.apps.find((a) => a.client_id === editing.value)?.exchange_to ?? []) : [],
    rotate_secret: editing.value ? reg.value.rotate : undefined,
    consent: reg.value.consent,
  }
  const id = reg.value.client_id.trim()
  await run(async () => {
    const r: AppAnswer = editing.value ? await updateApp(editing.value, settings) : await registerApp(id, settings)
    if (r.outcome === 'ok') {
      secret.value = r.secret ? { client_id: id, value: r.secret } : null
      cancelEdit()
    }
    return r.outcome
  })
}

async function retire(id: string) {
  if (confirmRetire.value !== id) {
    confirmRetire.value = id
    return
  }
  confirmRetire.value = null
  await run(() => retireApp(id))
}
</script>

<template>
  <section class="card">
    <h1>{{ t('apps.registry') }}</h1>
    <Notice :outcome="outcome" />
    <div v-if="secret" class="secret" role="alert">
      <p><Icon name="key" /><span>{{ t('apps.secretShown', { app: secret.client_id }) }}</span></p>
      <code dir="ltr">{{ secret.value }}</code>
      <button type="button" @click="secret = null">{{ t('apps.secretDone') }}</button>
    </div>
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th scope="col" class="num">{{ t('apps.number') }}</th>
            <th scope="col">{{ t('apps.clientId') }}</th>
            <th scope="col">{{ t('apps.kind') }}</th>
            <th scope="col">{{ t('apps.redirects') }}</th>
            <th v-if="isCentral" scope="col">{{ t('accounts.actions') }}</th>
          </tr>
        </thead>
        <tbody>
          <tr v-if="!state.apps.length"><td :colspan="isCentral ? 5 : 4" class="muted">{{ t('apps.noneRegistered') }}</td></tr>
          <tr v-for="a in state.apps" :key="a.client_id">
            <td class="num">{{ a.num }}</td>
            <td><bdi>{{ a.client_id }}</bdi></td>
            <td>{{ t('apps.kinds.' + a.kind) }}<span v-if="a.consent" class="muted"> ({{ t('apps.thirdParty') }})</span></td>
            <td><span v-for="u in a.redirect_uris" :key="u" class="uri" dir="ltr">{{ u }}</span></td>
            <td v-if="isCentral"><div class="row-actions">
              <button type="button" :disabled="busy" @click="startEdit(a)"><Icon name="pen" />{{ t('apps.edit') }}</button>
              <button type="button" class="danger" :disabled="busy" @click="retire(a.client_id)">
                <Icon name="trash-can" />{{ confirmRetire === a.client_id ? t('apps.confirmRetire') : t('apps.retire') }}
              </button>
            </div></td>
          </tr>
        </tbody>
      </table>
    </div>
  </section>
  <section v-if="isCentral" class="card">
    <h2>{{ editing ? t('apps.editHeading', { app: editing }) : t('apps.register') }}</h2>
    <form class="grid" @submit.prevent="submit">
      <div class="field">
        <label for="r-id">{{ t('apps.clientId') }}</label>
        <input id="r-id" v-model="reg.client_id" required maxlength="128" pattern="[!-~]+" dir="ltr"
               autocapitalize="none" spellcheck="false" :disabled="!!editing">
      </div>
      <div class="field">
        <label for="r-kind">{{ t('apps.kind') }}</label>
        <select id="r-kind" v-model="reg.kind" aria-describedby="r-kind-help">
          <option v-for="k in kinds" :key="k" :value="k">{{ t('apps.kinds.' + k) }}</option>
        </select>
        <p id="r-kind-help" class="help">{{ t('apps.kindHelp.' + reg.kind) }}</p>
      </div>
      <div class="field wide">
        <label for="r-redirects">{{ t('apps.redirectsLabel') }}</label>
        <textarea id="r-redirects" v-model="reg.redirects" required rows="3" dir="ltr" spellcheck="false"
                  aria-describedby="r-redirects-help"></textarea>
        <p id="r-redirects-help" class="help">{{ t('apps.redirectsHelp') }}</p>
      </div>
      <div class="field wide">
        <label for="r-logout">{{ t('apps.logoutLabel') }}</label>
        <textarea id="r-logout" v-model="reg.logout" rows="2" dir="ltr" spellcheck="false"></textarea>
      </div>
      <div v-if="reg.kind === 'keys'" class="field wide">
        <label for="r-jwks">{{ t('apps.jwksLabel') }}</label>
        <textarea id="r-jwks" v-model="reg.jwks" required rows="5" dir="ltr" spellcheck="false"
                  :aria-invalid="jwksInvalid" aria-describedby="r-jwks-help"></textarea>
        <p id="r-jwks-help" class="help">{{ jwksInvalid ? t('apps.jwksInvalid') : t('apps.jwksHelp') }}</p>
      </div>
      <div class="field wide check">
        <input id="r-consent" v-model="reg.consent" type="checkbox" aria-describedby="r-consent-help">
        <label for="r-consent">{{ t('apps.consent') }}</label>
        <p id="r-consent-help" class="help">{{ t('apps.consentHelp') }}</p>
      </div>
      <div v-if="editing && reg.kind === 'secret'" class="field wide check">
        <input id="r-rotate" v-model="reg.rotate" type="checkbox">
        <label for="r-rotate">{{ t('apps.rotate') }}</label>
      </div>
      <div class="buttons">
        <button class="primary" type="submit" :disabled="busy">
          <Icon :name="editing ? 'pen' : 'plus'" />{{ editing ? t('accounts.save') : t('apps.registerSubmit') }}
        </button>
        <button v-if="editing" type="button" @click="cancelEdit">{{ t('accounts.cancel') }}</button>
      </div>
    </form>
  </section>
  <section class="card">
    <h2>{{ t('apps.heading') }}</h2>
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th scope="col" class="num">{{ t('apps.org') }}</th>
            <th scope="col">{{ t('apps.app') }}</th>
            <th scope="col">{{ t('accounts.actions') }}</th>
          </tr>
        </thead>
        <tbody>
          <tr v-if="!state.org_apps.length"><td colspan="3" class="muted">{{ t('apps.empty') }}</td></tr>
          <tr v-for="[org, client] in state.org_apps" :key="org + '-' + client">
            <td class="num">{{ org }}</td>
            <td><bdi>{{ appName(client) ?? client }}</bdi> <span class="muted">({{ client }})</span></td>
            <td><div class="row-actions">
              <button type="button" class="danger" :disabled="busy" @click="run(() => act({ DisableApp: { org, client } }))">
                <Icon name="ban" />{{ t('apps.disable') }}
              </button>
              </div>
            </td>
          </tr>
        </tbody>
      </table>
    </div>
  </section>
  <section class="card">
    <h2>{{ t('apps.enable') }}</h2>
    <form class="grid" @submit.prevent="run(() => act({ EnableApp: { org: Number(form.org), client: Number(form.client) } }))">
      <div class="field">
        <label for="p-org">{{ t('apps.orgLabel') }}</label>
        <input id="p-org" v-model="form.org" inputmode="numeric" pattern="[0-9]+" required>
      </div>
      <div class="field">
        <label for="p-app">{{ t('apps.app') }}</label>
        <select id="p-app" v-model="form.client" required>
          <option v-for="a in state.apps" :key="a.num" :value="String(a.num)">{{ a.client_id }} ({{ a.num }})</option>
        </select>
      </div>
      <div class="buttons">
        <button class="primary" type="submit" :disabled="busy"><Icon name="plus" />{{ t('apps.submit') }}</button>
      </div>
    </form>
  </section>
</template>
