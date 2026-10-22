import React from 'react'
import ReactDOM from 'react-dom/client'
import { CssBaseline, ThemeProvider } from '@mui/material'
import { BrowserRouter } from 'react-router-dom'
// Khmer glyphs, bundled: most machines (this Kali box too) have no Khmer system font, so file names
// such as លិខិតអញ្ជើញ….exe showed as boxes. Khmer range only; the browser fetches it on first use.
import '@fontsource/noto-sans-khmer/khmer-400.css'
import '@fontsource/noto-sans-khmer/khmer-700.css'
import App from './App'
import { AuthProvider } from './auth'
import { DarkwebProvider } from './darkweb'
import { theme } from './theme'

ReactDOM.createRoot(document.getElementById('root')!).render(
  <React.StrictMode>
    <ThemeProvider theme={theme}>
      <CssBaseline />
      <BrowserRouter>
        <AuthProvider>
          <DarkwebProvider>
            <App />
          </DarkwebProvider>
        </AuthProvider>
      </BrowserRouter>
    </ThemeProvider>
  </React.StrictMode>,
)
