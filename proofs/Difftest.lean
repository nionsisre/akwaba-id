import Authz.Model

/-!
Differential testing oracle: the Lean model, compiled.

Reads one case per line on standard input, writes one line per case:
the decision (0 or 1), the state after `step` (computed even when refused, so that
the effect function is compared too), and the token claims of the acting account for
applications 0, 1 and 2. The text format is shared with `crates/authz/tests/differential.rs`.

Case: t_users t_orgApps t_roles t_apps  state  actor  action
  policy     level ≤ t_x grants permission x
  state      nU (id tag org level)*  nA (org client)*  nR (user client rank)*
             nT (id user client nRanks rank*)*  nP (client)*  nV (provider)*
             nL (provider subject user)*
  actor      id tag org level        (tag 0 central, 1 org)
  action     0 id tag org level | 1 org c | 2 org c | 3 t c r | 4 t c r | 5 t | 6 t | 7 c tid | 8 c | 9 c | 10 c
             | 11 p | 12 p | 13 p sub t | 14 p sub t | 15 p sub c tid
-/
open Authz

abbrev Parser := StateT (List Nat) (Except String)

def nat : Parser Nat := do
  match (← get) with
  | [] => throw "unexpected end of line"
  | x :: xs => set xs; pure x

def many {α : Type} (n : Nat) (p : Parser α) : Parser (List α) := do
  let mut acc : Array α := #[]
  for _ in [0:n] do
    acc := acc.push (← p)
  pure acc.toList

def scope : Parser Scope := do
  let tag ← nat
  let o ← nat
  pure (if tag = 0 then .central else .org o)

def user : Parser User := do
  let id ← nat
  let sc ← scope
  let lvl ← nat
  pure ⟨id, sc, lvl⟩

def token : Parser Token := do
  let id ← nat
  let u ← nat
  let c ← nat
  let n ← nat
  let rs ← many n nat
  pure ⟨id, u, c, rs⟩

def state : Parser State := do
  let us ← many (← nat) user
  let as ← many (← nat) (do let o ← nat; let c ← nat; pure (o, c))
  let rs ← many (← nat) (do let u ← nat; let c ← nat; let r ← nat; pure (u, c, r))
  let ts ← many (← nat) token
  let ps ← many (← nat) nat
  let vs ← many (← nat) nat
  let ls ← many (← nat) (do let p ← nat; let sub ← nat; let u ← nat; pure (⟨p, sub, u⟩ : Link))
  pure { users := us, orgApps := as, appRoles := rs, tokens := ts, apps := ps,
         providers := vs, links := ls }

def action : Parser Action := do
  match (← nat) with
  | 0 => do let id ← nat; let sc ← scope; let l ← nat; pure (.invite id sc l)
  | 1 => do let o ← nat; let c ← nat; pure (.enableApp o c)
  | 2 => do let o ← nat; let c ← nat; pure (.disableApp o c)
  | 3 => do let t ← nat; let c ← nat; let r ← nat; pure (.grantRole t c r)
  | 4 => do let t ← nat; let c ← nat; let r ← nat; pure (.revokeRole t c r)
  | 5 => do pure (.deleteUser (← nat))
  | 6 => do pure (.revokeTokens (← nat))
  | 7 => do let c ← nat; let tid ← nat; pure (.login c tid)
  | 8 => do pure (.registerApp (← nat))
  | 9 => do pure (.retireApp (← nat))
  | 10 => do pure (.updateApp (← nat))
  | 11 => do pure (.registerProvider (← nat))
  | 12 => do pure (.retireProvider (← nat))
  | 13 => do let p ← nat; let sub ← nat; let t ← nat; pure (.linkIdentity p sub t)
  | 14 => do let p ← nat; let sub ← nat; let t ← nat; pure (.unlinkIdentity p sub t)
  | 15 => do let p ← nat; let sub ← nat; let c ← nat; let tid ← nat; pure (.externalLogin p sub c tid)
  | k => throw s!"unknown action {k}"

def policyOf (tu to tr tp : Nat) : Policy
  | lvl, .manageUsers    => decide (lvl ≤ tu)
  | lvl, .manageOrgApps  => decide (lvl ≤ to)
  | lvl, .manageAppRoles => decide (lvl ≤ tr)
  | lvl, .manageApps     => decide (lvl ≤ tp)

def serScope : Scope → List Nat
  | .central => [0, 0]
  | .org o   => [1, o]

def serState (s : State) : List Nat :=
  [s.users.length] ++ (s.users.flatMap fun u => [u.id] ++ serScope u.scope ++ [u.level])
  ++ [s.orgApps.length] ++ (s.orgApps.flatMap fun p => [p.1, p.2])
  ++ [s.appRoles.length] ++ (s.appRoles.flatMap fun x => [x.1, x.2.1, x.2.2])
  ++ [s.tokens.length] ++ (s.tokens.flatMap fun k => [k.id, k.user, k.client, k.ranks.length] ++ k.ranks)
  ++ [s.apps.length] ++ s.apps
  ++ [s.providers.length] ++ s.providers
  ++ [s.links.length] ++ (s.links.flatMap fun l => [l.provider, l.subject, l.user])

def oneCase : Parser String := do
  let tu ← nat
  let to ← nat
  let tr ← nat
  let tp ← nat
  let s ← state
  let a ← user
  let act ← action
  let P := policyOf tu to tr tp
  let d : Nat := if authorize P s a act then 1 else 0
  let cl := [0, 1, 2].flatMap fun c => let r := claims s a c; [r.length] ++ r
  let out := [d] ++ serState (step s a act) ++ cl
  pure (" ".intercalate (out.map toString))

partial def loop (i o : IO.FS.Stream) : IO Unit := do
  let line ← i.getLine
  if line.isEmpty then return
  let toks := ((line.splitOn " ").map String.trimAscii).filter (fun w => !w.isEmpty)
  let nums := toks.map (fun w => w.toString.toNat!)
  match oneCase.run' nums with
  | .error e => o.putStrLn s!"ERR {e}"
  | .ok r => o.putStrLn r
  o.flush
  loop i o

def main : IO Unit := do
  loop (← IO.getStdin) (← IO.getStdout)
