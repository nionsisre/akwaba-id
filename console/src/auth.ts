// Sign-in of the console: authorization code with PKCE (S256), as a public client.
// Tokens stay in memory only; a reload signs in again. Nothing is kept in storage
// except, for the duration of one redirect, the PKCE verifier and the state.

export interface Session {
  access: string
  refresh?: string
  expiresAt: number
}

interface Discovery {
  issuer: string
  authorization_endpoint: string
  token_endpoint: string
  revocation_endpoint?: string
}

const PENDING = 'akwaba-id-console-pending'
export const base = location.origin + location.pathname.replace(/\/console\/.*$/, '')
const redirectUri = base + '/console/'
let disco: Discovery | undefined
let clientId = ''
let session: Session | undefined

function b64url(bytes: Uint8Array): string {
  let s = ''
  for (const b of bytes) s += String.fromCharCode(b)
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

function random(n = 32): string {
  return b64url(crypto.getRandomValues(new Uint8Array(n)))
}

async function setup(): Promise<void> {
  if (disco) return
  const [d, c] = await Promise.all([
    fetch(base + '/.well-known/openid-configuration').then((r) => r.json()),
    fetch(base + '/console/config.json').then((r) => r.json()),
  ])
  disco = d as Discovery
  clientId = (c as { client_id: string }).client_id
}

export async function signIn(lang: string): Promise<void> {
  await setup()
  const verifier = random()
  const challenge = b64url(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier))))
  const state = random(16)
  sessionStorage.setItem(PENDING, JSON.stringify({ verifier, state }))
  const q = new URLSearchParams({
    response_type: 'code',
    client_id: clientId,
    redirect_uri: redirectUri,
    scope: 'openid',
    state,
    nonce: random(16),
    code_challenge: challenge,
    code_challenge_method: 'S256',
    ui_locales: lang,
  })
  location.assign(`${disco!.authorization_endpoint}?${q}`)
}

async function tokenRequest(body: Record<string, string>): Promise<Session> {
  const r = await fetch(disco!.token_endpoint, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ ...body, client_id: clientId }),
  })
  if (!r.ok) throw new Error('token')
  const t = await r.json()
  return { access: t.access_token, refresh: t.refresh_token, expiresAt: Date.now() + (t.expires_in ?? 300) * 1000 }
}

/** Finish a sign-in if the page is the redirect back; returns whether a session exists. */
export async function resume(): Promise<boolean> {
  await setup()
  const q = new URLSearchParams(location.search)
  const pending = sessionStorage.getItem(PENDING)
  sessionStorage.removeItem(PENDING)
  if (!q.has('code') && !q.has('error')) return !!session
  history.replaceState(null, '', redirectUri)
  if (!pending || q.has('error')) return false
  const p = JSON.parse(pending) as { verifier: string; state: string }
  // RFC 9207: the response must come from our server, for our request.
  if (q.get('state') !== p.state || q.get('iss') !== disco!.issuer) return false
  session = await tokenRequest({
    grant_type: 'authorization_code',
    code: q.get('code')!,
    redirect_uri: redirectUri,
    code_verifier: p.verifier,
  })
  return true
}

/** A live access token, refreshed shortly before it expires. */
export async function accessToken(): Promise<string | undefined> {
  if (!session) return undefined
  if (Date.now() > session.expiresAt - 30_000) {
    if (!session.refresh) return (session = undefined)
    try {
      session = await tokenRequest({ grant_type: 'refresh_token', refresh_token: session.refresh })
    } catch {
      return (session = undefined)
    }
  }
  return session.access
}

export async function signOut(): Promise<void> {
  const s = session
  session = undefined
  if (s?.refresh && disco?.revocation_endpoint) {
    await fetch(disco.revocation_endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ token: s.refresh, token_type_hint: 'refresh_token', client_id: clientId }),
    }).catch(() => undefined)
  }
}
