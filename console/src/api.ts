// Calls to the administration API. The server decides every action with the proved
// model; the console only shows what it is allowed to see and reports refusals.
import { accessToken, base } from './auth'

export type Scope = 'Central' | { Org: number }
export interface Account { id: number; scope: Scope; level: number; login: string | null; live_tokens: number }
export interface State {
  actor: { id: number; scope: Scope; level: number }
  users: Account[]
  org_apps: [number, number][]
  app_roles: [number, number, number][]
}

export type Outcome = 'ok' | 'forbidden' | 'expired' | 'conflict' | 'weak_password' | 'invalid' | 'network'

async function call(path: string, body?: unknown): Promise<{ outcome: Outcome; data?: unknown }> {
  const t = await accessToken()
  if (!t) return { outcome: 'expired' }
  let r: Response
  try {
    r = await fetch(base + path, {
      method: body === undefined ? 'GET' : 'POST',
      headers: { Authorization: `Bearer ${t}`, ...(body === undefined ? {} : { 'Content-Type': 'application/json' }) },
      body: body === undefined ? undefined : JSON.stringify(body),
    })
  } catch {
    return { outcome: 'network' }
  }
  const data = await r.json().catch(() => undefined)
  if (r.ok) return { outcome: 'ok', data }
  const err = (data as { error?: string } | undefined)?.error
  if (r.status === 401) return { outcome: 'expired' }
  if (r.status === 403) return { outcome: 'forbidden' }
  if (r.status === 409) return { outcome: 'conflict' }
  if (err === 'weak_password') return { outcome: 'weak_password' }
  return { outcome: 'invalid' }
}

export async function loadState(): Promise<{ outcome: Outcome; state?: State }> {
  const r = await call('/admin/state')
  return { outcome: r.outcome, state: r.data as State | undefined }
}

export type Action =
  | { Invite: { id: number; scope: Scope; level: number } }
  | { DeleteUser: { target: number } }
  | { RevokeTokens: { target: number } }
  | { EnableApp: { org: number; client: number } }
  | { DisableApp: { org: number; client: number } }
  | { GrantRole: { target: number; client: number; rank: number } }
  | { RevokeRole: { target: number; client: number; rank: number } }

export const act = (a: Action) => call('/admin/actions', a).then((r) => r.outcome)
export const setCredentials = (user_id: number, login: string, password: string, email: string | null) =>
  call('/admin/credentials', { user_id, login, password, email }).then((r) => r.outcome)
export const changePassword = (current_password: string, new_password: string) =>
  call('/account/password', { current_password, new_password }).then((r) => r.outcome)
