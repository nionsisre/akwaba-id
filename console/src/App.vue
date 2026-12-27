<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import logo from '../../crates/server/assets/logo.svg?raw'
import Icon from './Icon.vue'
import { resume, signIn, signOut } from './auth'
import { loadState, type Outcome, type Scope, type State } from './api'
import { LANGS, setLang } from './i18n'
import Accounts from './views/Accounts.vue'
import Apps from './views/Apps.vue'
import Roles from './views/Roles.vue'
import Password from './views/Password.vue'
import Passkeys from './views/Passkeys.vue'
import Consents from './views/Consents.vue'
import Links from './views/Links.vue'
import Email from './views/Email.vue'
import Totp from './views/Totp.vue'

const { t, locale } = useI18n()
const phase = ref<'loading' | 'out' | 'in'>('loading')
const state = ref<State>()
const problem = ref<Outcome | null>(null)
const tab = ref<'accounts' | 'apps' | 'roles' | 'password'>('accounts')
const tabs = [
  { id: 'accounts', icon: 'users' },
  { id: 'apps', icon: 'cubes' },
  { id: 'roles', icon: 'user-shield' },
  { id: 'password', icon: 'key' },
] as const


async function reload() {
  const r = await loadState()
  if (r.outcome === 'expired') {
    phase.value = 'out'
    problem.value = 'expired'
    return
  }
  if (r.state) state.value = r.state
  problem.value = r.outcome === 'ok' ? null : r.outcome
}

onMounted(async () => {
  try {
    if (await resume()) {
      phase.value = 'in'
      await reload()
    } else {
      phase.value = 'out'
    }
  } catch {
    phase.value = 'out'
    problem.value = 'network'
  }
})

const scopeText = (s: Scope) => (s === 'Central' ? t('app.central') : t('app.org', { n: s.Org }))
const who = computed(() =>
  state.value ? t('app.signedInAs', { id: state.value.actor.id, scope: scopeText(state.value.actor.scope), level: state.value.actor.level }) : '',
)

async function out() {
  await signOut()
  state.value = undefined
  phase.value = 'out'
}

function ended() {
  phase.value = 'out'
  problem.value = 'expired'
}
</script>

<template>
  <a class="skip" href="#content">{{ t('app.skip') }}</a>
  <header class="bar">
    <span class="brand" v-html="logo" />
    <span class="section">{{ t('app.title') }}</span>
    <span class="spacer" />
    <label class="lang">
      <Icon name="globe" />
      <span class="sr">{{ t('app.language') }}</span>
      <select :value="locale" @change="setLang(($event.target as HTMLSelectElement).value)">
        <option v-for="[code, name] in LANGS" :key="code" :value="code" :lang="code">{{ name }}</option>
      </select>
    </label>
    <template v-if="phase === 'in'">
      <span class="who">{{ who }}</span>
      <button class="ghost" type="button" @click="out"><Icon name="right-from-bracket" />{{ t('app.signOut') }}</button>
    </template>
  </header>

  <main id="content" tabindex="-1">
    <p v-if="phase === 'loading'" class="muted" role="status">{{ t('app.loading') }}</p>

    <section v-else-if="phase === 'out'" class="card welcome">
      <h1>{{ t('app.title') }}</h1>
      <p>{{ t('app.intro') }}</p>
      <p v-if="problem" class="notice bad" role="alert"><Icon name="circle-exclamation" />{{ t('outcome.' + problem) }}</p>
      <button class="primary" type="button" @click="signIn(locale)"><Icon name="right-to-bracket" />{{ t('app.signIn') }}</button>
      <p class="proof">{{ t('app.proof') }}</p>
    </section>

    <template v-else>
      <nav class="tabs" :aria-label="t('app.title')">
        <button
          v-for="x in tabs"
          :key="x.id"
          type="button"
          :aria-current="tab === x.id ? 'page' : undefined"
          @click="tab = x.id"
        >
          <Icon :name="x.icon" />{{ t('tabs.' + x.id) }}
        </button>
      </nav>
      <p v-if="problem" class="notice bad" role="alert"><Icon name="circle-exclamation" />{{ t('outcome.' + problem) }}</p>
      <template v-if="state">
        <Accounts v-if="tab === 'accounts'" :state="state" :reload="reload" @ended="ended" />
        <Apps v-else-if="tab === 'apps'" :state="state" :reload="reload" @ended="ended" />
        <Roles v-else-if="tab === 'roles'" :state="state" :reload="reload" @ended="ended" />
        <template v-else><Password @ended="ended" /><Email @ended="ended" /><Passkeys @ended="ended" /><Links @ended="ended" /><Totp @ended="ended" /><Consents @ended="ended" /></template>
      </template>
      <p class="proof">{{ t('app.proof') }}</p>
    </template>
  </main>
</template>
