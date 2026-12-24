import { defineConfig } from 'vite'
import vue from '@vitejs/plugin-vue'

// The console is served by the server itself at /console/, under a policy that allows
// only its own script and style: fixed file names, no inline code, no external origin.
export default defineConfig({
  plugins: [vue()],
  base: './',
  build: {
    outDir: '../crates/server/assets/console',
    emptyOutDir: true,
    assetsInlineLimit: 0,
    modulePreload: { polyfill: false },
    rolldownOptions: {
      output: { entryFileNames: 'app.js', chunkFileNames: 'app-[name].js', assetFileNames: 'app.[ext]' },
    },
  },
})
