<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import Icon from '../Icon.vue'
import Notice from '../Notice.vue'
import { listConsents, withdrawConsent, type ConsentInfo, type Outcome } from '../api'

const emit = defineEmits<{ ended: [] }>()
const { t, locale } = useI18n()
const list = ref<ConsentInfo[]>([])
const outcome = ref<Outcome | null>(null)
const busy = ref(false)
const confirming = ref<string | null>(null)

async function load() {
  const r = await listConsents()
  if (r.outcome === 'expired') return emit('ended')
  list.value = r.consents ?? []
}
onMounted(load)

const date = (s: number) => new Date(s * 1000).toLocaleDateString(locale.value, { dateStyle: 'medium' })

async function withdraw(id: string) {
  if (confirming.value !== id) {
    confirming.value = id
    return
  }
  confirming.value = null
  busy.value = true
  outcome.value = await withdrawConsent(id)
  busy.value = false
  if (outcome.value === 'expired') return emit('ended')
  await load()
}
</script>

<template>
  <section class="card narrow">
    <h2>{{ t('consents.heading') }}</h2>
    <p class="help">{{ t('consents.intro') }}</p>
    <Notice :outcome="outcome" />
    <p v-if="!list.length" class="muted">{{ t('consents.none') }}</p>
    <div v-else class="table-wrap">
      <table>
        <thead>
          <tr>
            <th scope="col">{{ t('consents.app') }}</th>
            <th scope="col">{{ t('consents.scopes') }}</th>
            <th scope="col">{{ t('consents.since') }}</th>
            <th scope="col">{{ t('accounts.actions') }}</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="c in list" :key="c.client_id">
            <td><bdi>{{ c.client_id }}</bdi></td>
            <td><code v-for="s in c.scopes" :key="s" class="scope" dir="ltr">{{ s }}</code></td>
            <td>{{ date(c.at) }}</td>
            <td><div class="row-actions">
              <button type="button" class="danger" :disabled="busy" @click="withdraw(c.client_id)">
                <Icon name="trash-can" />{{ confirming === c.client_id ? t('consents.confirm') : t('consents.withdraw') }}
              </button>
            </div></td>
          </tr>
        </tbody>
      </table>
    </div>
  </section>
</template>
