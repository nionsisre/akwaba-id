import Authz.Theorems

/-!
# Provisioning from a directory

A directory never acts on the model by itself. The server turns the groups of a person
into ordinary requests (`invite`, `grantRole`, `revokeRole`, `deleteUser`) made by one
administrator account the operator names, each one authorized as any request of that
account. So everything `confinement` and the theorems per request say of that account
holds of the directory; this file adds bounds over the whole synchronization.

* `provision_levels`: over any sequence of requests by one account `a`, every account
  created is at a level `a` may invite to: never more powerful than `a`.
* `provision_ranks`: when `a` belongs to an organization, every role created over the
  sequence has a rank `a` itself held on that application before the sequence began,
  whatever `a` granted along the way (to itself included).
-/
namespace Authz

/-- The highest rank of `uid` on `c` in a list of roles, as `maxRank` computes it. -/
def rankIn (l : List (UserId × ClientId × Nat)) (uid : UserId) (c : ClientId) : Nat :=
  l.foldr (fun r m => if r.1 = uid ∧ r.2.1 = c then max r.2.2 m else m) 0

theorem maxRank_eq (s : State) (uid : UserId) (c : ClientId) :
    maxRank s uid c = rankIn s.appRoles uid c := rfl

/-- Removing roles never raises a highest rank. -/
theorem rankIn_filter (l : List (UserId × ClientId × Nat)) (q : UserId × ClientId × Nat → Bool)
    (uid : UserId) (c : ClientId) : rankIn (l.filter q) uid c ≤ rankIn l uid c := by
  induction l with
  | nil => simp [rankIn]
  | cons x l ih =>
    simp only [rankIn] at ih ⊢
    by_cases hq : q x = true
    · have hf : (x :: l).filter q = x :: l.filter q := by simp [hq]
      rw [hf, List.foldr_cons, List.foldr_cons]
      split
      · exact Nat.max_le.mpr ⟨Nat.le_max_left _ _, Nat.le_trans ih (Nat.le_max_right _ _)⟩
      · exact ih
    · have hf : (x :: l).filter q = l.filter q := by simp [hq]
      rw [hf, List.foldr_cons]
      split
      · exact Nat.le_trans ih (Nat.le_max_right _ _)
      · exact ih

/-- Adding a role of rank at most the current highest one keeps it. -/
theorem rankIn_cons_le {l : List (UserId × ClientId × Nat)} {uid : UserId} {c : ClientId}
    (x : UserId × ClientId × Nat) (hx : x.1 = uid → x.2.1 = c → x.2.2 ≤ rankIn l uid c) :
    rankIn (x :: l) uid c ≤ rankIn l uid c := by
  show (if x.1 = uid ∧ x.2.1 = c then max x.2.2 (rankIn l uid c) else rankIn l uid c)
    ≤ rankIn l uid c
  split
  · rename_i h
    exact Nat.max_le.mpr ⟨hx h.1 h.2, Nat.le_refl _⟩
  · exact Nat.le_refl _

/-! ## Levels -/

/-- One request creates no account more powerful than the one making it. -/
theorem levels_step {P : Policy} {s : State} {a : User} {act : Action}
    (hA : authorize P s a act = true) :
    ∀ u ∈ (step s a act).users, u ∉ s.users → a.level ≤ u.level := by
  intro u hu hn
  cases act with
  | invite id sc lvl =>
    simp only [step, List.mem_cons] at hu
    rcases hu with rfl | hu
    · exact invite_no_escalation hA
    · exact absurd hu hn
  | deleteUser t =>
    simp only [step, List.mem_filter] at hu
    exact absurd hu.1 hn
  | _ => exact absurd (by simpa [step] using hu) hn

theorem provision_levels (P : Policy) (a : User) :
    ∀ (tr : List (User × Action)) (s s' : State),
      (∀ p ∈ tr, p.1 = a) → run P s tr = some s' →
      ∀ u ∈ s'.users, u ∉ s.users → a.level ≤ u.level := by
  intro tr
  induction tr with
  | nil =>
    intro s s' _ hr u hu hn
    simp only [run, Option.some.injEq] at hr
    subst hr
    exact absurd hu hn
  | cons p tr ih =>
    intro s s' hby hr u hu hn
    obtain ⟨b, act⟩ := p
    have hb : b = a := hby (b, act) (List.mem_cons_self ..)
    subst hb
    simp only [run] at hr
    split at hr
    · rename_i hA
      have hrest : ∀ q ∈ tr, q.1 = b := fun q hq => hby q (List.mem_cons_of_mem _ hq)
      by_cases h1 : u ∈ (step s b act).users
      · exact levels_step hA u h1 hn
      · exact ih (step s b act) s' hrest hr u hu h1
    · exact absurd hr (by simp)

/-! ## Ranks -/

/-- One request by an account of an organization never raises that account's own
highest rank on an application, and every role it creates is within that rank. -/
theorem ranks_step {P : Policy} {s : State} {a : User} {o : OrgId} {act : Action}
    (h : a.scope = .org o) (hA : authorize P s a act = true) :
    (∀ c, maxRank (step s a act) a.id c ≤ maxRank s a.id c) ∧
    (∀ x ∈ (step s a act).appRoles, x ∉ s.appRoles → x.2.2 ≤ maxRank s a.id x.2.1) := by
  cases act with
  | grantRole t c r =>
    have hr : r ≤ maxRank s a.id c := (role_confined h (Or.inl hA)).2
    refine ⟨fun c' => ?_, fun x hx hn => ?_⟩
    · simp only [maxRank_eq, step]
      apply rankIn_cons_le
      intro _ hc
      simp only at hc
      subst hc
      exact hr
    · simp only [step, List.mem_cons] at hx
      rcases hx with rfl | hx
      · exact hr
      · exact absurd hx hn
  | revokeRole t c r =>
    refine ⟨fun c' => ?_, fun x hx hn => ?_⟩
    · simp only [maxRank_eq, step]; exact rankIn_filter _ _ _ _
    · simp only [step, List.mem_filter] at hx; exact absurd hx.1 hn
  | deleteUser t =>
    refine ⟨fun c' => ?_, fun x hx hn => ?_⟩
    · simp only [maxRank_eq, step]; exact rankIn_filter _ _ _ _
    · simp only [step, List.mem_filter] at hx; exact absurd hx.1 hn
  | registerApp c => simp [authorize, isCentral_org h] at hA
  | retireApp c => simp [authorize, isCentral_org h] at hA
  | _ => exact ⟨fun _ => Nat.le_refl _, fun x hx hn => absurd (by simpa [step] using hx) hn⟩

theorem provision_ranks (P : Policy) (a : User) (o : OrgId) (h : a.scope = .org o) :
    ∀ (tr : List (User × Action)) (s s' : State),
      (∀ p ∈ tr, p.1 = a) → run P s tr = some s' →
      (∀ c, maxRank s' a.id c ≤ maxRank s a.id c) ∧
      (∀ x ∈ s'.appRoles, x ∉ s.appRoles → x.2.2 ≤ maxRank s a.id x.2.1) := by
  intro tr
  induction tr with
  | nil =>
    intro s s' _ hr
    simp only [run, Option.some.injEq] at hr
    subst hr
    exact ⟨fun _ => Nat.le_refl _, fun x hx hn => absurd hx hn⟩
  | cons p tr ih =>
    intro s s' hby hr
    obtain ⟨b, act⟩ := p
    have hb : b = a := hby (b, act) (List.mem_cons_self ..)
    subst hb
    simp only [run] at hr
    split at hr
    · rename_i hA
      have hrest : ∀ q ∈ tr, q.1 = b := fun q hq => hby q (List.mem_cons_of_mem _ hq)
      obtain ⟨m1, n1⟩ := ranks_step h hA
      obtain ⟨m2, n2⟩ := ih (step s b act) s' hrest hr
      refine ⟨fun c => Nat.le_trans (m2 c) (m1 c), fun x hx hn => ?_⟩
      by_cases h1 : x ∈ (step s b act).appRoles
      · exact n1 x h1 hn
      · exact Nat.le_trans (n2 x hx h1) (m1 x.2.1)
    · exact absurd hr (by simp)

end Authz
