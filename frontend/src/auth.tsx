/**
 * Who is logged in. `can()` only decides what to SHOW: the server checks every permission again
 * (invariant 13), so hiding a button is a convenience, never the protection.
 */
import { createContext, useContext, useEffect, useState } from 'react'
import type { ReactNode } from 'react'
import { request, setUnauthorizedHandler, token } from './api'
import type { TokenResponse, User } from './api'

interface Auth {
  user: User | null
  loading: boolean
  login: (username: string, password: string) => Promise<void>
  /** Store the new token and account after a password change (the old token stops working). */
  signedIn: (res: TokenResponse) => void
  logout: () => void
  can: (permission: string) => boolean
}

const AuthContext = createContext<Auth | null>(null)

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<User | null>(null)
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    setUnauthorizedHandler(() => setUser(null))
    if (!token.get()) { setLoading(false); return }
    request<User>('/auth/me')
      .then(setUser)
      .catch(() => { token.clear(); setUser(null) })
      .finally(() => setLoading(false))
  }, [])

  const signedIn = (res: TokenResponse) => { token.set(res.access_token); setUser(res.user) }
  const login = async (username: string, password: string) =>
    signedIn(await request<TokenResponse>('/auth/login', {
      method: 'POST', body: JSON.stringify({ username, password }) }))
  const logout = () => { token.clear(); setUser(null) }
  const can = (permission: string) => !!user?.permissions.includes(permission)

  return <AuthContext.Provider value={{ user, loading, login, signedIn, logout, can }}>
    {children}
  </AuthContext.Provider>
}

export function useAuth(): Auth {
  const auth = useContext(AuthContext)
  if (!auth) throw new Error('useAuth must be used inside <AuthProvider>')
  return auth
}
