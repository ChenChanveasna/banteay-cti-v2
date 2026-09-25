import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// The dev server forwards /api to `banteay serve`, so the browser sees one origin and the
// token never has to cross origins. BANTEAY_API points it at another API (e.g. a test instance).
export default defineConfig({
  plugins: [react()],
  server: { port: 5173, proxy: { '/api': { target: process.env.BANTEAY_API ?? 'http://127.0.0.1:8000', changeOrigin: true } } },
  build: { outDir: 'dist', chunkSizeWarningLimit: 1200 },
})
