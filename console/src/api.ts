// Calls to the administration API. The server decides every action with the proved
// model; the console only shows what it is allowed to see and reports refusals.
import { accessToken, base } from './auth'

export type Scope = 'Central' | { Org: number }
export interface Account { id: number; scope: Scope; level: number; login: string | null; live_tokens: number }
export type AppKind = 'public' | 'secret' | 'keys'
export interface App {
  client_id: string
  num: number
  kind: AppKind
  redirect_uris: string[]
  post_logout_redirect_uris: string[]
  exchange_to: string[]
  jwks: object[]
  consent: boolean
}
export interface AppSettings {
  kind: AppKind
  redirect_uris: string[]
  post_logout_redirect_uris: string[]
  jwks: object[]
  exchange_to: string[]
  rotate_secret?: boolean
  consent: boolean
}
export interface State {
  actor: { id: number; scope: Scope; level: number }
  apps: App[]
  users: Account[]
  org_apps: [number, number][]
  app_roles: [number, number, number][]
}

export type Outcome = 'ok' | 'forbidden' | 'expired' | 'conflict' | 'weak_password' | 'invalid' | 'network' | 'directory' | 'unavailable'

async function call(path: string, body?: unknown, method?: string): Promise<{ outcome: Outcome; data?: unknown }> {
  const t = await accessToken()
  if (!t) return { outcome: 'expired' }
  let r: Response
  try {
    r = await fetch(base + path, {
      method: method ?? (body === undefined ? 'GET' : 'POST'),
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
  if (err === 'managed_by_directory') return { outcome: 'directory' }
  if (err === 'directory_unavailable') return { outcome: 'unavailable' }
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
/** Credentials of an account: a password set here, or the directory that checks it. */
export const setCredentials = (user_id: number, login: string, password: string | null, email: string | null, directory: string | null) =>
  call('/admin/credentials', directory ? { user_id, login, email, directory } : { user_id, login, password, email }).then((r) => r.outcome)

/** The directories of the server, by name (from the console's own configuration). */
export async function directories(): Promise<string[]> {
  try {
    const c = await (await fetch(base + '/console/config.json')).json()
    return (c as { directories?: string[] }).directories ?? []
  } catch {
    return []
  }
}
export interface AppAnswer { outcome: Outcome; secret?: string; num?: number }
const appAnswer = (r: { outcome: Outcome; data?: unknown }): AppAnswer => {
  const d = r.data as { client_secret?: string; num?: number } | undefined
  return { outcome: r.outcome, secret: d?.client_secret, num: d?.num }
}
export const registerApp = (client_id: string, s: AppSettings) =>
  call('/admin/apps', { client_id, ...s }).then(appAnswer)
export const updateApp = (client_id: string, s: AppSettings) =>
  call('/admin/apps/' + encodeURIComponent(client_id), s, 'PUT').then(appAnswer)
export const retireApp = (client_id: string) =>
  call('/admin/apps/' + encodeURIComponent(client_id), undefined, 'DELETE').then((r) => r.outcome)
export const changePassword = (current_password: string, new_password: string) =>
  call('/account/password', { current_password, new_password }).then((r) => r.outcome)

export interface PasskeyInfo { id: string; name: string; created: number; last_used: number | null; synced: boolean }
export async function listPasskeys(): Promise<{ outcome: Outcome; available?: boolean; passkeys?: PasskeyInfo[] }> {
  const r = await call('/account/passkeys')
  const d = r.data as { available: boolean; passkeys: PasskeyInfo[] } | undefined
  return { outcome: r.outcome, available: d?.available, passkeys: d?.passkeys }
}
export const removePasskey = (id: string) =>
  call('/account/passkeys/' + encodeURIComponent(id), undefined, 'DELETE').then((r) => r.outcome)

const b64 = (buf: ArrayBuffer) => {
  let s = ''
  for (const b of new Uint8Array(buf)) s += String.fromCharCode(b)
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}
const unb64 = (s: string) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0))

/** Create a passkey: the server's options (current password required), the browser's
 * ceremony, then the server checks and stores the public key. `cancelled`: the person
 * closed the browser's dialog or the authenticator refused. */
export async function addPasskey(current_password: string, name: string): Promise<Outcome | 'cancelled'> {
  const o = await call('/account/passkeys/options', { current_password })
  if (o.outcome !== 'ok') return o.outcome
  const opt = o.data as {
    challenge: string; rp: { id: string; name: string }; user: { id: string; name: string; displayName: string }
    pubKeyCredParams: { type: 'public-key'; alg: number }[]
    authenticatorSelection: AuthenticatorSelectionCriteria; timeout: number
    excludeCredentials: { type: 'public-key'; id: string }[]
  }
  let c: PublicKeyCredential
  try {
    c = (await navigator.credentials.create({
      publicKey: {
        challenge: unb64(opt.challenge),
        rp: opt.rp,
        user: { ...opt.user, id: unb64(opt.user.id) },
        pubKeyCredParams: opt.pubKeyCredParams,
        authenticatorSelection: opt.authenticatorSelection,
        attestation: 'none',
        timeout: opt.timeout,
        excludeCredentials: opt.excludeCredentials.map((x) => ({ type: x.type, id: unb64(x.id) })),
      },
    })) as PublicKeyCredential
  } catch {
    return 'cancelled'
  }
  const r = c.response as AuthenticatorAttestationResponse
  return call('/account/passkeys', {
    name,
    client_data: b64(r.clientDataJSON),
    attestation_object: b64(r.attestationObject),
  }).then((x) => x.outcome)
}

export interface ConsentInfo { client_id: string; scopes: string[]; at: number }
export async function listConsents(): Promise<{ outcome: Outcome; consents?: ConsentInfo[] }> {
  const r = await call('/account/consents')
  return { outcome: r.outcome, consents: (r.data as { consents: ConsentInfo[] } | undefined)?.consents }
}
export const withdrawConsent = (client_id: string) =>
  call('/account/consents/' + encodeURIComponent(client_id), undefined, 'DELETE').then((r) => r.outcome)

/** Mail a confirmation link to the account's address. `error`: why not (no_email,
 * already_verified, mail_unavailable). */
export async function sendVerification(lang: string): Promise<{ outcome: Outcome; error?: string }> {
  const t = await accessToken()
  if (!t) return { outcome: 'expired' }
  try {
    const r = await fetch(base + '/account/email/verification', {
      method: 'POST',
      headers: { Authorization: `Bearer ${t}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ lang }),
    })
    if (r.ok) return { outcome: 'ok' }
    if (r.status === 401) return { outcome: 'expired' }
    const d = (await r.json().catch(() => undefined)) as { error?: string } | undefined
    return { outcome: r.status === 409 ? 'conflict' : 'invalid', error: d?.error }
  } catch {
    return { outcome: 'network' }
  }
}

export interface TotpState { available: boolean; enabled: boolean; created: number | null; recovery_left: number }
export async function totpState(): Promise<{ outcome: Outcome; state?: TotpState }> {
  const r = await call('/account/totp')
  return { outcome: r.outcome, state: r.data as TotpState | undefined }
}
export interface TotpOptions { secret: string; uri: string; qr: string[] }
export async function totpOptions(current_password: string): Promise<{ outcome: Outcome; options?: TotpOptions }> {
  const r = await call('/account/totp/options', { current_password })
  return { outcome: r.outcome, options: r.data as TotpOptions | undefined }
}
export async function totpConfirm(code: string): Promise<{ outcome: Outcome; codes?: string[] }> {
  const r = await call('/account/totp', { code })
  return { outcome: r.outcome, codes: (r.data as { recovery_codes: string[] } | undefined)?.recovery_codes }
}
export const totpRemove = (current_password: string) =>
  call('/account/totp', { current_password }, 'DELETE').then((r) => r.outcome)

export interface LinkInfo { subject: number; provider: string | null; label: string | null; email: string | null; linked_at: number | null }
export interface ProviderInfo { provider: string; label: string }
export async function listLinks(): Promise<{ outcome: Outcome; links?: LinkInfo[]; providers?: ProviderInfo[] }> {
  const r = await call('/account/links')
  const d = r.data as { links: LinkInfo[]; providers: ProviderInfo[] } | undefined
  return { outcome: r.outcome, links: d?.links, providers: d?.providers }
}
export const unlink = (subject: number) =>
  call('/account/links/' + subject, undefined, 'DELETE').then((r) => r.outcome)

/** Start linking an identity of `provider` (current password required): the browser goes
 *  to the provider, then comes back to the console with `?linked=`. */
export async function startLink(provider: string, current_password: string): Promise<Outcome> {
  const return_to = location.origin + location.pathname
  const r = await call('/account/links/options', { provider, current_password, return_to })
  const url = (r.data as { url?: string } | undefined)?.url
  if (r.outcome !== 'ok' || !url) return r.outcome
  location.assign(url)
  return 'ok'
}

/** The outcome of the last linking, `ok`, `taken` or `failed`, kept across the console's
 *  own sign-in (see `main.ts`), read once. */
export const LINKED = 'akwaba-linked'
export function takeLinked(): string | null {
  const v = sessionStorage.getItem(LINKED)
  sessionStorage.removeItem(LINKED)
  return v
}
