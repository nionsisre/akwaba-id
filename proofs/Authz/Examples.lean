import Authz.Model

/-!
# Executable examples: a classic multi-tenant authorization flaw, replayed

A common flaw in multi-tenant back offices: administration routes are guarded only
by "is authenticated", so any signed-in account can manage organizations,
applications and roles of every tenant, and grant itself any role. The examples
below replay that scenario against the model; every attack is refused, every
legitimate request is accepted. Each line is checked by the Lean kernel (`decide`).

Setup (levels: smaller is more powerful; ranks: larger is more powerful)
* account 1: operator, central, level 1
* account 2: administrator of organization 7, level 10
* account 3: employee of organization 8 (another tenant), level 20
* account 4: employee of organization 7, level 20
* applications 100 and 101 registered; 100 enabled for organizations 7 and 8, 101 for
  nobody; application 102 not registered
* ranks on application 100: account 2 holds 3 (admin), account 4 holds 1 (viewer),
  account 3 holds 2
-/
namespace Authz.Examples

/-- A typical policy: users and roles are managed from level 10 up, applications are
enabled for an organization by the operator only. -/
def policy : Policy
  | lvl, .manageUsers    => decide (lvl ≤ 10)
  | lvl, .manageAppRoles => decide (lvl ≤ 10)
  | lvl, .manageOrgApps  => decide (lvl ≤ 1)
  | lvl, .manageApps     => decide (lvl ≤ 1)

def operator  : User := ⟨1, .central, 1⟩
def orgAdmin  : User := ⟨2, .org 7, 10⟩
def otherEmp  : User := ⟨3, .org 8, 20⟩
def employee  : User := ⟨4, .org 7, 20⟩

def s0 : State where
  users    := [operator, orgAdmin, otherEmp, employee]
  orgApps  := [(7, 100), (8, 100)]
  appRoles := [(2, 100, 3), (4, 100, 1), (3, 100, 2)]
  apps     := [100, 101]

/-! ## Attacks, all refused -/

/-- An organization administrator gives a role to an account of another tenant. -/
example : authorize policy s0 orgAdmin (.grantRole 3 100 1) = false := by decide

/-- It removes a role from an account of another tenant. -/
example : authorize policy s0 orgAdmin (.revokeRole 3 100 2) = false := by decide

/-- It grants a rank above its own (4 on application 100, it holds 3). -/
example : authorize policy s0 orgAdmin (.grantRole 4 100 4) = false := by decide

/-- It grants a role on an application its organization has not enabled. -/
example : authorize policy s0 orgAdmin (.grantRole 4 101 1) = false := by decide

/-- It enables an application for its own organization (operator only here). -/
example : authorize policy s0 orgAdmin (.enableApp 7 101) = false := by decide

/-- It enables an application for another tenant. -/
example : authorize policy s0 orgAdmin (.enableApp 8 101) = false := by decide

/-- It invites a central administrator. -/
example : authorize policy s0 orgAdmin (.invite 9 .central 1) = false := by decide

/-- It invites into another tenant. -/
example : authorize policy s0 orgAdmin (.invite 9 (.org 8) 20) = false := by decide

/-- It invites into its own organization above its own level. -/
example : authorize policy s0 orgAdmin (.invite 9 (.org 7) 5) = false := by decide

/-- It reuses the identifier of an existing account (here the operator's). -/
example : authorize policy s0 orgAdmin (.invite 1 (.org 7) 20) = false := by decide

/-- It touches the operator's roles. -/
example : authorize policy s0 orgAdmin (.revokeRole 1 100 1) = false := by decide

/-- A plain employee, signed in but without the permission, grants itself admin. -/
example : authorize policy s0 employee (.grantRole 4 100 3) = false := by decide

/-- A role on an account that does not exist. -/
example : authorize policy s0 operator (.grantRole 42 100 1) = false := by decide

/-- An organization administrator registers an application, or retires one used by
every tenant. -/
example : authorize policy s0 orgAdmin (.registerApp 102) = false := by decide
example : authorize policy s0 orgAdmin (.retireApp 100) = false := by decide
example : authorize policy s0 orgAdmin (.updateApp 100) = false := by decide

/-- The operator enables an application that is not registered. -/
example : authorize policy s0 operator (.enableApp 7 102) = false := by decide

/-- The operator registers the same application twice. -/
example : authorize policy s0 operator (.registerApp 100) = false := by decide

/-! ## Legitimate requests, all accepted -/

example : authorize policy s0 orgAdmin (.invite 9 (.org 7) 20) = true := by decide
example : authorize policy s0 orgAdmin (.grantRole 4 100 2) = true := by decide
example : authorize policy s0 orgAdmin (.revokeRole 4 100 1) = true := by decide
example : authorize policy s0 operator (.enableApp 8 101) = true := by decide
example : authorize policy s0 operator (.grantRole 3 100 3) = true := by decide
example : authorize policy s0 operator (.registerApp 102) = true := by decide

/-! ## Sequences of requests -/

/-- The organization administrator invites a colleague, who then tries to reach the
other tenant: the run stops at the refusal. -/
example :
    (run policy s0
      [ (orgAdmin, .invite 9 (.org 7) 10),
        (⟨9, .org 7, 10⟩, .grantRole 3 100 1) ]).isNone = true := by decide

/-- A legitimate administration session goes through. -/
example :
    (run policy s0
      [ (orgAdmin, .invite 9 (.org 7) 20),
        (orgAdmin, .grantRole 9 100 1),
        (orgAdmin, .revokeRole 4 100 1) ]).isSome = true := by decide

/-! ## Tokens -/

/-- Ranks carried by a token for application 100. -/
example : claims s0 orgAdmin 100 = [3] := by decide

/-- No rank for an application the organization has not enabled, even if a role
entry exists for it. -/
example :
    claims { s0 with appRoles := (4, 101, 3) :: s0.appRoles } employee 101 = [] := by decide

/-- Disabling the application empties the token at once, roles kept for later. -/
example : claims (step s0 operator (.disableApp 8 100)) otherEmp 100 = [] := by decide

/-! ## Deletion, revocation, sign-in -/

/-- An organization administrator deletes an account of another tenant: refused. -/
example : authorize policy s0 orgAdmin (.deleteUser 3) = false := by decide

/-- It deletes the operator: refused. -/
example : authorize policy s0 orgAdmin (.deleteUser 1) = false := by decide

/-- It revokes the tokens of another tenant's account: refused. -/
example : authorize policy s0 orgAdmin (.revokeTokens 3) = false := by decide

/-- It deletes an employee of its own organization: accepted. -/
example : authorize policy s0 orgAdmin (.deleteUser 4) = true := by decide

/-- Signing in under someone else's identifier (an impostor record): refused. -/
example : authorize policy s0 ⟨3, .org 7, 1⟩ (.login 100 1) = false := by decide

/-- Signing in to an application the organization has not enabled: refused. -/
example : authorize policy s0 employee (.login 101 1) = false := by decide

/-- Signing in normally: accepted, and the token carries rank 1 only. -/
example : authorize policy s0 employee (.login 100 1) = true := by decide
example : (step s0 employee (.login 100 1)).tokens = [⟨1, 4, 100, [1]⟩] := by decide

/-- After sign-in, deleting the account removes its token and its roles. -/
example :
    (step (step s0 employee (.login 100 1)) orgAdmin (.deleteUser 4)).tokens = [] ∧
    (step (step s0 employee (.login 100 1)) orgAdmin (.deleteUser 4)).appRoles
      = [(2, 100, 3), (3, 100, 2)] := by decide

/-- Revocation removes the token and keeps the account. -/
example :
    (step (step s0 employee (.login 100 1)) orgAdmin (.revokeTokens 4)).tokens = [] ∧
    employee ∈ (step (step s0 employee (.login 100 1)) orgAdmin (.revokeTokens 4)).users := by
  decide

/-- Retiring application 100 after a sign-in: no enablement, role or token of it is left,
other applications untouched. -/
example :
    let s := step (step s0 employee (.login 100 1)) operator (.retireApp 100)
    s.tokens = [] ∧ s.orgApps = [] ∧ s.appRoles = [] ∧ s.apps = [101] := by decide

/-- Then signing in to it is refused. -/
example :
    authorize policy (step s0 operator (.retireApp 100)) employee (.login 100 2) = false := by
  decide


/-! ## Social sign-in: account takeover attempts, all refused

Provider 50 (say, Google) is registered. Subject 7001 is the operator's Google account,
already linked to account 1; subject 7002 is not linked yet. -/

def s1 : State := { s0 with providers := [50], links := [⟨50, 7001, 1⟩] }

/-- An organization administrator links its own Google account to the operator's
account, to sign in as the operator. -/
example : authorize policy s1 orgAdmin (.linkIdentity 50 7002 1) = false := by decide

/-- It links a Google account to an account of another tenant. -/
example : authorize policy s1 orgAdmin (.linkIdentity 50 7002 3) = false := by decide

/-- An employee links a Google account to its administrator's account. -/
example : authorize policy s1 employee (.linkIdentity 50 7002 2) = false := by decide

/-- Anyone links the operator's Google account a second time, to another account. -/
example : authorize policy s1 employee (.linkIdentity 50 7001 4) = false := by decide

/-- It removes the operator's link. -/
example : authorize policy s1 orgAdmin (.unlinkIdentity 50 7001 1) = false := by decide

/-- It signs in through the operator's Google account. -/
example : authorize policy s1 orgAdmin (.externalLogin 50 7001 100 1) = false := by decide

/-- It registers a provider of its own (operator only). -/
example : authorize policy s1 orgAdmin (.registerProvider 51) = false := by decide

/-- It links through a provider that is not registered. -/
example : authorize policy s1 employee (.linkIdentity 51 7002 4) = false := by decide

/-! ## Social sign-in: legitimate requests, accepted -/

/-- An employee links its own Google account, then signs in with it: the token is its own. -/
example : authorize policy s1 employee (.linkIdentity 50 7002 4) = true := by decide
example :
    let s := step s1 employee (.linkIdentity 50 7002 4)
    authorize policy s employee (.externalLogin 50 7002 100 1) = true ∧
    (step s employee (.externalLogin 50 7002 100 1)).tokens = [⟨1, 4, 100, [1]⟩] := by decide

/-- Its administrator may also link one for it, inside its organization. -/
example : authorize policy s1 orgAdmin (.linkIdentity 50 7002 4) = true := by decide

/-- Deleting the account removes its link; retiring the provider removes every link. -/
example :
    (step (step s1 employee (.linkIdentity 50 7002 4)) orgAdmin (.deleteUser 4)).links
      = [⟨50, 7001, 1⟩] ∧
    (step s1 operator (.retireProvider 50)).links = [] := by decide

end Authz.Examples
