<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import Icon from '../Icon.vue'
import Notice from '../Notice.vue'
import { act, directories, setCredentials, type Outcome, type Scope, type State } from '../api'

const props = defineProps<{ state: State; reload: () => Promise<void> }>()
const emit = defineEmits<{ ended: [] }>()
const { t } = useI18n()

const outcome = ref<Outcome | null>(null)
const busy = ref(false)
const add = ref({ id: '', kind: 'org' as 'org' | 'central', org: '', level: '' })
const confirming = ref<number | null>(null)
const editing = ref<number | null>(null)
const cred = ref({ login: '', email: '', password: '', source: '' })
// Directories that may check an account's password; '' is a password set here.
const dirs = ref<string[]>([])
onMounted(async () => (dirs.value = await directories()))

const scopeText = (s: Scope) => (s === 'Central' ? t('app.central') : t('app.org', { n: s.Org }))

async function run(f: () => Promise<Outcome>) {
  busy.value = true
  outcome.value = await f()
  busy.value = false
  if (outcome.value === 'expired') return emit('ended')
  if (outcome.value === 'ok') await props.reload()
}

function invite() {
  const scope: Scope = add.value.kind === 'central' ? 'Central' : { Org: Number(add.value.org) }
  return run(async () => {
    const o = await act({ Invite: { id: Number(add.value.id), scope, level: Number(add.value.level) } })
    if (o === 'ok') add.value = { id: '', kind: add.value.kind, org: add.value.org, level: '' }
    return o
  })
}

function remove(id: number) {
  if (confirming.value !== id) return (confirming.value = id)
  confirming.value = null
  return run(() => act({ DeleteUser: { target: id } }))
}

function openCredentials(id: number, login: string | null) {
  editing.value = editing.value === id ? null : id
  cred.value = { login: login ?? '', email: '', password: '', source: '' }
}

function saveCredentials(id: number) {
  return run(async () => {
    const c = cred.value
    const o = await setCredentials(id, c.login, c.source ? null : c.password, c.email || null, c.source || null)
    if (o === 'ok') editing.value = null
    cred.value.password = ''
    return o
  })
}
</script>

<template>
  <section class="card">
    <h1>{{ t('tabs.accounts') }}</h1>
    <Notice :outcome="outcome" />
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th scope="col">{{ t('accounts.id') }}</th>
            <th scope="col">{{ t('accounts.login') }}</th>
            <th scope="col">{{ t('accounts.scope') }}</th>
            <th scope="col" class="num">{{ t('accounts.level') }}</th>
            <th scope="col" class="num">{{ t('accounts.sessions') }}</th>
            <th scope="col">{{ t('accounts.actions') }}</th>
          </tr>
        </thead>
        <tbody>
          <tr v-if="!state.users.length"><td colspan="6" class="muted">{{ t('accounts.empty') }}</td></tr>
          <template v-for="u in state.users" :key="u.id">
            <tr>
              <td class="num">{{ u.id }}</td>
              <td><bdi v-if="u.login">{{ u.login }}</bdi><span v-else class="muted">{{ t('accounts.noLogin') }}</span></td>
              <td>{{ scopeText(u.scope) }}</td>
              <td class="num">{{ u.level }}</td>
              <td class="num">{{ u.live_tokens }}</td>
              <td><div class="row-actions">
                <button type="button" class="ghost" :disabled="busy" @click="openCredentials(u.id, u.login)">
                  <Icon name="key" />{{ t('accounts.credentials') }}
                </button>
                <button type="button" class="ghost" :disabled="busy || !u.live_tokens" @click="run(() => act({ RevokeTokens: { target: u.id } }))">
                  <Icon name="ban" />{{ t('accounts.revoke') }}
                </button>
                <button type="button" class="danger" :disabled="busy || u.id === state.actor.id" @click="remove(u.id)">
                  <Icon name="trash-can" />{{ confirming === u.id ? t('accounts.confirmDelete') : t('accounts.delete') }}
                </button>
              </div>
            </td>
            </tr>
            <tr v-if="editing === u.id" class="editor">
              <td colspan="6">
                <form class="grid" @submit.prevent="saveCredentials(u.id)">
                  <div class="field">
                    <label :for="'l' + u.id">{{ t('accounts.loginLabel') }}</label>
                    <input :id="'l' + u.id" v-model="cred.login" required autocomplete="off" autocapitalize="none" spellcheck="false">
                  </div>
                  <div class="field">
                    <label :for="'e' + u.id">{{ t('accounts.emailLabel') }}</label>
                    <input :id="'e' + u.id" v-model="cred.email" type="email" autocomplete="off">
                  </div>
                  <div v-if="dirs.length" class="field">
                    <label :for="'s' + u.id">{{ t('accounts.sourceLabel') }}</label>
                    <select :id="'s' + u.id" v-model="cred.source">
                      <option value="">{{ t('accounts.sourceHere') }}</option>
                      <option v-for="d in dirs" :key="d" :value="d">{{ t('accounts.sourceDirectory', { name: d }) }}</option>
                    </select>
                  </div>
                  <div v-if="!cred.source" class="field">
                    <label :for="'p' + u.id">{{ t('accounts.passwordLabel') }}</label>
                    <input :id="'p' + u.id" v-model="cred.password" type="password" minlength="12" required autocomplete="new-password" :aria-describedby="'h' + u.id">
                    <p :id="'h' + u.id" class="help">{{ t('accounts.passwordHelp') }}</p>
                  </div>
                  <div class="buttons">
                    <button class="primary" type="submit" :disabled="busy">{{ t('accounts.save') }}</button>
                    <button class="ghost" type="button" @click="editing = null">{{ t('accounts.cancel') }}</button>
                  </div>
                </form>
              </td>
            </tr>
          </template>
        </tbody>
      </table>
    </div>
  </section>

  <section class="card">
    <h2>{{ t('accounts.add') }}</h2>
    <form class="grid" @submit.prevent="invite">
      <div class="field">
        <label for="a-id">{{ t('accounts.idLabel') }}</label>
        <input id="a-id" v-model="add.id" inputmode="numeric" pattern="[0-9]+" required>
      </div>
      <fieldset class="field">
        <legend>{{ t('accounts.scopeLabel') }}</legend>
        <label class="choice"><input v-model="add.kind" type="radio" value="org">{{ t('accounts.orgOption') }}</label>
        <label class="choice"><input v-model="add.kind" type="radio" value="central">{{ t('accounts.centralLabel') }}</label>
      </fieldset>
      <div v-if="add.kind === 'org'" class="field">
        <label for="a-org">{{ t('accounts.orgLabel') }}</label>
        <input id="a-org" v-model="add.org" inputmode="numeric" pattern="[0-9]+" required>
      </div>
      <div class="field">
        <label for="a-level">{{ t('accounts.levelLabel') }}</label>
        <input id="a-level" v-model="add.level" inputmode="numeric" pattern="[0-9]+" required aria-describedby="a-level-h">
        <p id="a-level-h" class="help">{{ t('accounts.levelHelp') }}</p>
      </div>
      <div class="buttons">
        <button class="primary" type="submit" :disabled="busy"><Icon name="plus" />{{ t('accounts.submitAdd') }}</button>
      </div>
    </form>
  </section>
</template>
