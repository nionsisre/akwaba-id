<script setup lang="ts">
import { ref } from 'vue'
import { useI18n } from 'vue-i18n'
import Icon from '../Icon.vue'
import Notice from '../Notice.vue'
import { act, type Outcome, type State } from '../api'

const props = defineProps<{ state: State; reload: () => Promise<void> }>()
const emit = defineEmits<{ ended: [] }>()
const { t } = useI18n()
const outcome = ref<Outcome | null>(null)
const busy = ref(false)
const form = ref({ target: '', client: '', rank: '' })

async function run(f: () => Promise<Outcome>) {
  busy.value = true
  outcome.value = await f()
  busy.value = false
  if (outcome.value === 'expired') return emit('ended')
  if (outcome.value === 'ok') await props.reload()
}

const grant = () =>
  run(() => act({ GrantRole: { target: Number(form.value.target), client: Number(form.value.client), rank: Number(form.value.rank) } }))
</script>

<template>
  <section class="card">
    <h1>{{ t('roles.heading') }}</h1>
    <Notice :outcome="outcome" />
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th scope="col" class="num">{{ t('roles.account') }}</th>
            <th scope="col" class="num">{{ t('roles.app') }}</th>
            <th scope="col" class="num">{{ t('roles.rank') }}</th>
            <th scope="col">{{ t('accounts.actions') }}</th>
          </tr>
        </thead>
        <tbody>
          <tr v-if="!state.app_roles.length"><td colspan="4" class="muted">{{ t('roles.empty') }}</td></tr>
          <tr v-for="[target, client, rank] in state.app_roles" :key="target + '-' + client + '-' + rank">
            <td class="num">{{ target }}</td>
            <td class="num">{{ client }}</td>
            <td class="num">{{ rank }}</td>
            <td><div class="row-actions">
              <button type="button" class="danger" :disabled="busy" @click="run(() => act({ RevokeRole: { target, client, rank } }))">
                <Icon name="ban" />{{ t('roles.revoke') }}
              </button>
              </div>
            </td>
          </tr>
        </tbody>
      </table>
    </div>
  </section>
  <section class="card">
    <h2>{{ t('roles.grant') }}</h2>
    <form class="grid" @submit.prevent="grant">
      <div class="field">
        <label for="r-user">{{ t('roles.accountLabel') }}</label>
        <input id="r-user" v-model="form.target" inputmode="numeric" pattern="[0-9]+" required>
      </div>
      <div class="field">
        <label for="r-app">{{ t('roles.appLabel') }}</label>
        <input id="r-app" v-model="form.client" inputmode="numeric" pattern="[0-9]+" required>
      </div>
      <div class="field">
        <label for="r-rank">{{ t('roles.rankLabel') }}</label>
        <input id="r-rank" v-model="form.rank" inputmode="numeric" pattern="[0-9]+" required>
      </div>
      <div class="buttons">
        <button class="primary" type="submit" :disabled="busy"><Icon name="plus" />{{ t('roles.submit') }}</button>
      </div>
    </form>
  </section>
</template>
