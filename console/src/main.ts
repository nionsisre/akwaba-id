import { createApp } from 'vue'
import App from './App.vue'
import { i18n, setLang } from './i18n'
import { LINKED } from './api'
import './style.css'

// Back from linking an identity at a provider: the outcome waits for the Links view
// (the console signs in again first, which leaves this address).
const linked = new URLSearchParams(location.search).get('linked')
if (linked) sessionStorage.setItem(LINKED, linked)

setLang(i18n.global.locale.value)
createApp(App).use(i18n).mount('#app')
