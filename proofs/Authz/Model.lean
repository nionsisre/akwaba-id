/-
Authorization model of a multi-tenant OpenID Connect provider.

Everything in this file is executable. The Rust implementation is meant to be
tested against these functions (differential testing): same state, same request,
same decision.

Conventions
* An account lives either at the operator (`Scope.central`) or inside exactly one
  organization (`Scope.org o`).
* Account levels: a smaller level is more powerful (0 is the top operator).
* Application role ranks: a larger rank is more powerful.
* Which levels hold which permission is a parameter (`Policy`): every theorem
  holds for every policy.
* Applications are registered by the operator (`apps`); an organization enables
  registered ones, and accounts sign in only to registered ones.
* External identity providers (social sign-in) are registered by the operator
  (`providers`). An external identity, a subject at a provider, is linked to at most
  one account (`links`), by that account itself or by an administrator who manages
  it; signing in through a provider opens only the linked account.
-/
namespace Authz

abbrev OrgId := Nat
abbrev UserId := Nat
abbrev ClientId := Nat
abbrev ProviderId := Nat
/-- A subject identifier at an external provider (the provider's `sub`). -/
abbrev Subject := Nat

inductive Scope where
  | central
  | org (o : OrgId)
  deriving DecidableEq, Repr

inductive Perm where
  | manageUsers
  | manageOrgApps
  | manageAppRoles
  | manageApps
  deriving DecidableEq, Repr

structure User where
  id    : UserId
  scope : Scope
  level : Nat
  deriving DecidableEq, Repr

abbrev Policy := Nat → Perm → Bool

/-- An access token: who, for which application, carrying which ranks. -/
structure Token where
  id     : Nat
  user   : UserId
  client : ClientId
  ranks  : List Nat
  deriving DecidableEq, Repr

/-- External identity `(provider, subject)` linked to account `user`. -/
structure Link where
  provider : ProviderId
  subject  : Subject
  user     : UserId
  deriving DecidableEq, Repr

structure State where
  users    : List User
  /-- `(o, c)`: application `c` is enabled for organization `o`. -/
  orgApps  : List (OrgId × ClientId)
  /-- `(u, c, r)`: account `u` holds rank `r` on application `c`. -/
  appRoles : List (UserId × ClientId × Nat)
  /-- Live access tokens. -/
  tokens   : List Token := []
  /-- Registered applications. -/
  apps     : List ClientId := []
  /-- Registered external identity providers. -/
  providers : List ProviderId := []
  /-- Linked external identities. -/
  links    : List Link := []

inductive Action where
  | invite     (id : UserId) (scope : Scope) (level : Nat)
  | enableApp  (o : OrgId) (c : ClientId)
  | disableApp (o : OrgId) (c : ClientId)
  | grantRole  (target : UserId) (c : ClientId) (rank : Nat)
  | revokeRole (target : UserId) (c : ClientId) (rank : Nat)
  /-- Delete an account: its roles and tokens go with it. -/
  | deleteUser (target : UserId)
  /-- Revoke every token of an account. -/
  | revokeTokens (target : UserId)
  /-- The acting account signs in to application `c` and receives token `tid`. -/
  | login (c : ClientId) (tid : Nat)
  /-- Register an application. -/
  | registerApp (c : ClientId)
  /-- Retire an application: its enablements, roles and tokens go with it. -/
  | retireApp (c : ClientId)
  /-- Change a registered application's settings (addresses, credentials), which live
  outside the model: the model only decides who may. -/
  | updateApp (c : ClientId)
  /-- Register an external identity provider. -/
  | registerProvider (p : ProviderId)
  /-- Retire a provider: its links go with it. -/
  | retireProvider (p : ProviderId)
  /-- Link the external identity `(p, sub)` to account `target`. The proof that the
  person controls `(p, sub)` (a verified ID token) lives outside the model. -/
  | linkIdentity (p : ProviderId) (sub : Subject) (target : UserId)
  /-- Remove the link of `(p, sub)` to account `target`. -/
  | unlinkIdentity (p : ProviderId) (sub : Subject) (target : UserId)
  /-- The acting account signs in to `c` through its linked identity `(p, sub)`. -/
  | externalLogin (p : ProviderId) (sub : Subject) (c : ClientId) (tid : Nat)

/-- The administrative permission an action requires (`none`: signing in, which needs
no administrative permission but has its own conditions). -/
def required : Action → Option Perm
  | .invite ..       => some .manageUsers
  | .enableApp ..    => some .manageOrgApps
  | .disableApp ..   => some .manageOrgApps
  | .grantRole ..    => some .manageAppRoles
  | .revokeRole ..   => some .manageAppRoles
  | .deleteUser ..   => some .manageUsers
  | .revokeTokens .. => some .manageUsers
  | .login ..        => none
  | .registerApp ..  => some .manageApps
  | .retireApp ..    => some .manageApps
  | .updateApp ..    => some .manageApps
  | .registerProvider .. => some .manageApps
  | .retireProvider ..   => some .manageApps
  | .linkIdentity ..     => none
  | .unlinkIdentity ..   => none
  | .externalLogin ..    => none

def isCentral (a : User) : Bool :=
  match a.scope with
  | .central => true
  | .org _   => false

/-- `a` may act on something that lives in scope `sc`. -/
def covers (a : User) (sc : Scope) : Bool :=
  match a.scope with
  | .central => true
  | .org o   => decide (sc = .org o)

def enabled (s : State) (o : OrgId) (c : ClientId) : Bool :=
  decide ((o, c) ∈ s.orgApps)

def registered (s : State) (c : ClientId) : Bool :=
  decide (c ∈ s.apps)

/-- An account may hold roles on `c` only if its organization has enabled `c`. -/
def clientOk (s : State) (v : User) (c : ClientId) : Bool :=
  match v.scope with
  | .central => true
  | .org o   => enabled s o c

/-- Highest rank held by account `uid` on application `c` (0 if none). -/
def maxRank (s : State) (uid : UserId) (c : ClientId) : Nat :=
  s.appRoles.foldr (fun r m => if r.1 = uid ∧ r.2.1 = c then max r.2.2 m else m) 0

def providerOk (s : State) (p : ProviderId) : Bool :=
  decide (p ∈ s.providers)

/-- Some account carries `(p, sub)`. -/
def linked (s : State) (p : ProviderId) (sub : Subject) : Bool :=
  s.links.any (fun l => l.provider == p && l.subject == sub)

/-- Every account carrying identifier `t` is covered by `a` and not more powerful than `a`. -/
def managesAll (s : State) (a : User) (t : UserId) : Bool :=
  s.users.all (fun v => v.id != t || (covers a v.scope && decide (a.level ≤ v.level)))

/-- `a` may act on the external identities of account `t`: `t` is `a` itself, or `a`
manages users and manages every account carrying `t`. -/
def mayLink (P : Policy) (s : State) (a : User) (t : UserId) : Bool :=
  decide (t = a.id) || (P a.level .manageUsers && managesAll s a t)

/-- The acting account is a real, consistent account (as for `login`). -/
def present (s : State) (a : User) : Bool :=
  decide (a ∈ s.users) && s.users.all (fun v => v.id != a.id || decide (v = a))

/-- Role ranks put in a token issued to account `u` for application `c`. -/
def claims (s : State) (u : User) (c : ClientId) : List Nat :=
  if clientOk s u c then
    (s.appRoles.filter (fun x => decide (x.1 = u.id ∧ x.2.1 = c))).map (fun x => x.2.2)
  else []

/-- The authorization decision. Default deny: anything not matched is refused. -/
def authorize (P : Policy) (s : State) (a : User) : Action → Bool
  | .invite id sc lvl =>
      P a.level .manageUsers && covers a sc && decide (a.level ≤ lvl)
        && s.users.all (fun v => v.id != id)
  | .enableApp o c =>
      P a.level .manageOrgApps && covers a (.org o) && registered s c
  | .disableApp o _ =>
      P a.level .manageOrgApps && covers a (.org o)
  | .grantRole t c r =>
      P a.level .manageAppRoles && s.users.any (fun v => v.id == t) && managesAll s a t
        && s.users.all (fun v => v.id != t || clientOk s v c)
        && (isCentral a || decide (r ≤ maxRank s a.id c))
  | .revokeRole t c r =>
      P a.level .manageAppRoles && s.users.any (fun v => v.id == t) && managesAll s a t
        && (isCentral a || decide (r ≤ maxRank s a.id c))
  | .deleteUser t =>
      P a.level .manageUsers && s.users.any (fun v => v.id == t) && managesAll s a t
        && decide (t ≠ a.id)
  | .revokeTokens t =>
      P a.level .manageUsers && s.users.any (fun v => v.id == t) && managesAll s a t
  | .login c tid =>
      decide (a ∈ s.users) && s.users.all (fun v => v.id != a.id || decide (v = a))
        && clientOk s a c && s.tokens.all (fun k => k.id != tid) && registered s c
  | .externalLogin p sub c tid =>
      decide (a ∈ s.users) && s.users.all (fun v => v.id != a.id || decide (v = a))
        && clientOk s a c && s.tokens.all (fun k => k.id != tid) && registered s c
        && providerOk s p && decide (⟨p, sub, a.id⟩ ∈ s.links)
  | .registerApp c =>
      P a.level .manageApps && isCentral a && !registered s c
  | .retireApp c =>
      P a.level .manageApps && isCentral a && registered s c
  | .updateApp c =>
      P a.level .manageApps && isCentral a && registered s c
  | .registerProvider p =>
      P a.level .manageApps && isCentral a && !providerOk s p
  | .retireProvider p =>
      P a.level .manageApps && isCentral a && providerOk s p
  | .linkIdentity p sub t =>
      present s a && providerOk s p && !linked s p sub
        && s.users.any (fun v => v.id == t) && mayLink P s a t
  | .unlinkIdentity p sub t =>
      present s a && decide (⟨p, sub, t⟩ ∈ s.links) && mayLink P s a t

def step (s : State) (a : User) : Action → State
  | .invite id sc lvl => { s with users := ⟨id, sc, lvl⟩ :: s.users }
  | .enableApp o c    => { s with orgApps := (o, c) :: s.orgApps }
  | .disableApp o c   => { s with orgApps := s.orgApps.filter (fun p => p != (o, c)) }
  | .grantRole t c r  => { s with appRoles := (t, c, r) :: s.appRoles }
  | .revokeRole t c r => { s with appRoles := s.appRoles.filter (fun x => x != (t, c, r)) }
  | .deleteUser t     => { s with users    := s.users.filter (fun v => v.id != t),
                                  appRoles := s.appRoles.filter (fun x => x.1 != t),
                                  tokens   := s.tokens.filter (fun k => k.user != t),
                                  links    := s.links.filter (fun l => l.user != t) }
  | .revokeTokens t   => { s with tokens := s.tokens.filter (fun k => k.user != t) }
  | .login c tid      => { s with tokens := ⟨tid, a.id, c, claims s a c⟩ :: s.tokens }
  | .registerApp c    => { s with apps := c :: s.apps }
  | .retireApp c      => { s with apps     := s.apps.filter (fun x => x != c),
                                  orgApps  := s.orgApps.filter (fun p => p.2 != c),
                                  appRoles := s.appRoles.filter (fun x => x.2.1 != c),
                                  tokens   := s.tokens.filter (fun k => k.client != c) }
  | .updateApp _      => s
  | .registerProvider p => { s with providers := p :: s.providers }
  | .retireProvider p   => { s with providers := s.providers.filter (fun x => x != p),
                                    links     := s.links.filter (fun l => l.provider != p) }
  | .linkIdentity p sub t => { s with links := ⟨p, sub, t⟩ :: s.links }
  | .unlinkIdentity p sub t => { s with links := s.links.filter (fun l => l != ⟨p, sub, t⟩) }
  | .externalLogin _ _ c tid => { s with tokens := ⟨tid, a.id, c, claims s a c⟩ :: s.tokens }

/-- Run a trace of requests; stop at the first refusal. -/
def run (P : Policy) : State → List (User × Action) → Option State
  | s, []             => some s
  | s, (a, act) :: tr => if authorize P s a act then run P (step s a act) tr else none

end Authz
