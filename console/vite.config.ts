import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// Üretimde konsol api-gateway tarafından sunulur; geliştirmede istekler ona aktarılır.
export default defineConfig({
  plugins: [react()],
  server: { proxy: { '/api': { target: process.env.API_URL ?? 'http://localhost:8080', ws: true } } },
})
