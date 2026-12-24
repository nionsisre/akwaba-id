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
const form = ref({ org: '', client: '' })

async function run(f: () => Promise<Outcome>) {
  busy.value = true
  outcome.value = await f()
  busy.value = false
  if (outcome.value === 'expired') return emit('ended')
  if (outcome.value === 'ok') await props.reload()
}
</script>

<template>
  <section class="card">
    <h1>{{ t('apps.heading') }}</h1>
    <Notice :outcome="outcome" />
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th scope="col" class="num">{{ t('apps.org') }}</th>
            <th scope="col" class="num">{{ t('apps.app') }}</th>
            <th scope="col">{{ t('accounts.actions') }}</th>
          </tr>
        </thead>
        <tbody>
          <tr v-if="!state.org_apps.length"><td colspan="3" class="muted">{{ t('apps.empty') }}</td></tr>
          <tr v-for="[org, client] in state.org_apps" :key="org + '-' + client">
            <td class="num">{{ org }}</td>
            <td class="num">{{ client }}</td>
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
        <label for="p-app">{{ t('apps.appLabel') }}</label>
        <input id="p-app" v-model="form.client" inputmode="numeric" pattern="[0-9]+" required>
      </div>
      <div class="buttons">
        <button class="primary" type="submit" :disabled="busy"><Icon name="plus" />{{ t('apps.submit') }}</button>
      </div>
    </form>
  </section>
</template>
