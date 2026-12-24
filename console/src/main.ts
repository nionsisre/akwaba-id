import { createApp } from 'vue'
import App from './App.vue'
import { i18n, setLang } from './i18n'
import './style.css'

setLang(i18n.global.locale.value)
createApp(App).use(i18n).mount('#app')
