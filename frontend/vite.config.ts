import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import tailwindcss from '@tailwindcss/vite'
import { fileURLToPath } from 'node:url'
import { mockPlugin } from './mock/plugin.ts'

const out = fileURLToPath(new URL('../internal/webui/dist', import.meta.url))

export default defineConfig(({ command }) => {
  const mock = process.env.VITE_MOCK === '1' && command === 'serve'
  return {
    base: './',
    plugins: [react(), tailwindcss(), ...(mock ? [mockPlugin()] : [])],
    build: { outDir: out, emptyOutDir: true, sourcemap: false, chunkSizeWarningLimit: 1500 },
    server: {
      host: '127.0.0.1',
      proxy: mock ? undefined : { '/api': { target: 'http://127.0.0.1:8080', changeOrigin: false } },
    },
  }
})
