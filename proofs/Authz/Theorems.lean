import Authz.Model

/-!
# Properties of the authorization model

* `default_deny`: no administrative action without the permission it requires.
* `invite_confined`, `app_confined`, `role_confined`, `admin_confined`: an account of
  organization `o` only acts inside `o`, never invites above its own level, never
  touches a more powerful account, never grants an application rank above its own.
* `confinement`: the same over any sequence of requests made by accounts of `o`
  (including accounts created along the way, and sign-ins): nothing outside `o`
  changes, no outside account appears or disappears, no outside role or token moves.
* `delete_complete`, `revoke_complete`: a deleted account leaves no account, role or
  token behind; a revocation leaves no token of the account.
* `login_sound`, `claims_sound`, `claims_gated`: a token belongs to the account that
  signed in and only carries ranks really held on the requested application, none if
  the organization has not enabled it.
* `apps_central`, `retire_complete`, `login_registered`, `enable_registered`: only the
  operator registers, changes or retires applications; a retired application leaves no
  enablement, role or token behind; nobody signs in to, or enables, an application
  that is not registered. `confinement` also keeps the registry unchanged.

All statements hold for every role policy.
-/
namespace Authz

theorem covers_org {a : User} {o : OrgId} {sc : Scope} (h : a.scope = .org o)
    (hc : covers a sc = true) : sc = .org o := by
  simpa [covers, h] using hc

theorem isCentral_org {a : User} {o : OrgId} (h : a.scope = .org o) : isCentral a = false := by
  simp [isCentral, h]

/-- Filtering first by a weaker predicate changes nothing. -/
theorem filter_keep {α : Type} (l : List α) (p q : α → Bool)
    (h : ∀ x, p x = true → q x = true) : (l.filter q).filter p = l.filter p := by
  rw [List.filter_filter]
  apply List.filter_congr
  intro x _
  by_cases hp : p x = true
  · simp [hp, h x hp]
  · simp at hp; simp [hp]

/-- Default deny. -/
theorem default_deny (P : Policy) (s : State) (a : User) (act : Action) (p : Perm)
    (hp : required act = some p) (h : authorize P s a act = true) : P a.level p = true := by
  cases act <;> simp only [required, Option.some.injEq, reduceCtorEq] at hp <;> subst hp <;>
    simp only [authorize, Bool.and_eq_true] at h
  · exact h.1.1.1
  · exact h.1.1
  · exact h.1
  · exact h.1.1.1.1
  · exact h.1.1.1
  · exact h.1.1.1
  · exact h.1.1
  · exact h.1.1
  · exact h.1.1
  · exact h.1.1
  · exact h.1.1
  · exact h.1.1

theorem invite_confined {P : Policy} {s : State} {a : User} {o : OrgId}
    {id : UserId} {sc : Scope} {lvl : Nat} (h : a.scope = .org o)
    (hA : authorize P s a (.invite id sc lvl) = true) : sc = .org o ∧ a.level ≤ lvl := by
  simp only [authorize, Bool.and_eq_true] at hA
  exact ⟨covers_org h hA.1.1.2, of_decide_eq_true hA.1.2⟩

/-- Nobody, central staff included, invites above its own level. -/
theorem invite_no_escalation {P : Policy} {s : State} {a : User}
    {id : UserId} {sc : Scope} {lvl : Nat}
    (hA : authorize P s a (.invite id sc lvl) = true) : a.level ≤ lvl := by
  simp only [authorize, Bool.and_eq_true] at hA
  exact of_decide_eq_true hA.1.2

theorem app_confined {P : Policy} {s : State} {a : User} {o o' : OrgId} {c : ClientId}
    (h : a.scope = .org o)
    (hA : authorize P s a (.enableApp o' c) = true ∨ authorize P s a (.disableApp o' c) = true) :
    o' = o := by
  rcases hA with hA | hA <;> simp only [authorize, Bool.and_eq_true] at hA
  · simpa using covers_org h hA.1.2
  · simpa using covers_org h hA.2

theorem managesAll_spec {s : State} {a : User} {o : OrgId} {t : UserId}
    (h : a.scope = .org o) (hm : managesAll s a t = true) :
    ∀ v ∈ s.users, v.id = t → v.scope = .org o ∧ a.level ≤ v.level := by
  intro v hv hvt
  simp only [managesAll, List.all_eq_true] at hm
  have hx := hm v hv
  rw [Bool.or_eq_true] at hx
  rcases hx with hx | hx
  · simp [hvt] at hx
  · rw [Bool.and_eq_true] at hx
    exact ⟨covers_org h hx.1, of_decide_eq_true hx.2⟩

theorem role_confined {P : Policy} {s : State} {a : User} {o : OrgId}
    {t : UserId} {c : ClientId} {r : Nat} (h : a.scope = .org o)
    (hA : authorize P s a (.grantRole t c r) = true ∨ authorize P s a (.revokeRole t c r) = true) :
    (∀ v ∈ s.users, v.id = t → v.scope = .org o ∧ a.level ≤ v.level) ∧ r ≤ maxRank s a.id c := by
  rcases hA with hA | hA
  · simp only [authorize, Bool.and_eq_true, Bool.or_eq_true] at hA
    refine ⟨managesAll_spec h hA.1.1.2, ?_⟩
    rcases hA.2 with hc | hr
    · simp [isCentral_org h] at hc
    · exact of_decide_eq_true hr
  · simp only [authorize, Bool.and_eq_true, Bool.or_eq_true] at hA
    refine ⟨managesAll_spec h hA.1.2, ?_⟩
    rcases hA.2 with hc | hr
    · simp [isCentral_org h] at hc
    · exact of_decide_eq_true hr

/-- Deleting an account or revoking its tokens: only inside one's organization, and
never on a more powerful account. -/
theorem admin_confined {P : Policy} {s : State} {a : User} {o : OrgId} {t : UserId}
    (h : a.scope = .org o)
    (hA : authorize P s a (.deleteUser t) = true ∨ authorize P s a (.revokeTokens t) = true) :
    ∀ v ∈ s.users, v.id = t → v.scope = .org o ∧ a.level ≤ v.level := by
  rcases hA with hA | hA <;> simp only [authorize, Bool.and_eq_true] at hA
  · exact managesAll_spec h hA.1.2
  · exact managesAll_spec h hA.2

/-- Nobody deletes its own account through administration. -/
theorem no_self_delete {P : Policy} {s : State} {a : User} :
    authorize P s a (.deleteUser a.id) = false := by
  simp [authorize]

/-- A granted role always targets an account whose organization has enabled the application. -/
theorem grant_needs_enabled {P : Policy} {s : State} {a : User} {t : UserId} {c : ClientId} {r : Nat}
    (hA : authorize P s a (.grantRole t c r) = true) :
    ∀ v ∈ s.users, v.id = t → clientOk s v c = true := by
  intro v hv hvt
  simp only [authorize, Bool.and_eq_true] at hA
  have hx := (List.all_eq_true.mp hA.1.2) v hv
  rw [Bool.or_eq_true] at hx
  rcases hx with hx | hx
  · simp [hvt] at hx
  · exact hx

/-- Signing in: the acting account is registered under its identifier, and only it. -/
theorem login_spec {P : Policy} {s : State} {a : User} {c : ClientId} {tid : Nat}
    (hA : authorize P s a (.login c tid) = true) :
    a ∈ s.users ∧ (∀ v ∈ s.users, v.id = a.id → v = a) ∧ clientOk s a c = true := by
  simp only [authorize, Bool.and_eq_true] at hA
  refine ⟨of_decide_eq_true hA.1.1.1.1, ?_, hA.1.1.2⟩
  intro v hv hvid
  have hx := (List.all_eq_true.mp hA.1.1.1.2) v hv
  rw [Bool.or_eq_true] at hx
  rcases hx with hx | hx
  · simp [hvid] at hx
  · exact of_decide_eq_true hx

theorem externalLogin_spec {P : Policy} {s : State} {a : User} {p : ProviderId} {sub : Subject}
    {c : ClientId} {tid : Nat} (hA : authorize P s a (.externalLogin p sub c tid) = true) :
    a ∈ s.users ∧ (∀ v ∈ s.users, v.id = a.id → v = a) ∧ clientOk s a c = true ∧
      (⟨p, sub, a.id⟩ : Link) ∈ s.links := by
  simp only [authorize, Bool.and_eq_true] at hA
  refine ⟨of_decide_eq_true hA.1.1.1.1.1.1, ?_, hA.1.1.1.1.2, of_decide_eq_true hA.2⟩
  intro v hv hvid
  have hx := (List.all_eq_true.mp hA.1.1.1.1.1.2) v hv
  rw [Bool.or_eq_true] at hx
  rcases hx with hx | hx
  · simp [hvid] at hx
  · exact of_decide_eq_true hx

/-! ## Applications -/

/-- Only operator accounts register or retire applications. -/
theorem apps_central {P : Policy} {s : State} {a : User} {o : OrgId} {c : ClientId}
    (h : a.scope = .org o) :
    authorize P s a (.registerApp c) = false ∧ authorize P s a (.retireApp c) = false ∧
      authorize P s a (.updateApp c) = false := by
  simp [authorize, isCentral_org h]

/-- Nobody signs in to an application that is not registered. -/
theorem login_registered {P : Policy} {s : State} {a : User} {c : ClientId} {tid : Nat}
    (hA : authorize P s a (.login c tid) = true) : c ∈ s.apps := by
  simp only [authorize, Bool.and_eq_true] at hA
  exact of_decide_eq_true hA.2

/-- An organization enables only registered applications. -/
theorem enable_registered {P : Policy} {s : State} {a : User} {o : OrgId} {c : ClientId}
    (hA : authorize P s a (.enableApp o c) = true) : c ∈ s.apps := by
  simp only [authorize, Bool.and_eq_true] at hA
  exact of_decide_eq_true hA.2

/-- A retired application leaves no registration, enablement, role or token behind. -/
theorem retire_complete (s : State) (a : User) (c : ClientId) :
    c ∉ (step s a (.retireApp c)).apps ∧
    (∀ p ∈ (step s a (.retireApp c)).orgApps, p.2 ≠ c) ∧
    (∀ x ∈ (step s a (.retireApp c)).appRoles, x.2.1 ≠ c) ∧
    (∀ k ∈ (step s a (.retireApp c)).tokens, k.client ≠ c) := by
  refine ⟨by simp [step], ?_, ?_, ?_⟩ <;>
    simp only [step, List.mem_filter, bne_iff_ne, ne_eq] <;> exact fun _ h => h.2

/-! ## Deletion and revocation are complete -/

theorem delete_complete (s : State) (a : User) (t : UserId) :
    (∀ v ∈ (step s a (.deleteUser t)).users, v.id ≠ t) ∧
    (∀ x ∈ (step s a (.deleteUser t)).appRoles, x.1 ≠ t) ∧
    (∀ k ∈ (step s a (.deleteUser t)).tokens, k.user ≠ t) := by
  simp only [step, List.mem_filter, bne_iff_ne, ne_eq]
  exact ⟨fun _ h => h.2, fun _ h => h.2, fun _ h => h.2⟩

theorem revoke_complete (s : State) (a : User) (t : UserId) :
    ∀ k ∈ (step s a (.revokeTokens t)).tokens, k.user ≠ t := by
  simp only [step, List.mem_filter, bne_iff_ne, ne_eq]
  exact fun _ h => h.2

/-! ## Tokens -/

theorem claims_sound {s : State} {u : User} {c : ClientId} {r : Nat}
    (h : r ∈ claims s u c) : (u.id, c, r) ∈ s.appRoles := by
  unfold claims at h
  split at h
  · simp only [List.mem_map, List.mem_filter, decide_eq_true_eq] at h
    obtain ⟨⟨x1, x2, x3⟩, ⟨hm, e1, e2⟩, e3⟩ := h
    simp only at e1 e2 e3
    subst e1 e2 e3
    exact hm
  · simp at h

theorem claims_gated {s : State} {u : User} {c : ClientId}
    (h : clientOk s u c = false) : claims s u c = [] := by
  simp [claims, h]

/-- The token issued at sign-in belongs to the account that signed in, for the requested
application, and carries only ranks that account holds there. -/
theorem login_sound {P : Policy} {s : State} {a : User} {c : ClientId} {tid : Nat}
    (hA : authorize P s a (.login c tid) = true) :
    ∃ k ∈ (step s a (.login c tid)).tokens, k.id = tid ∧ k.user = a.id ∧ k.client = c ∧
      ∀ r ∈ k.ranks, (a.id, c, r) ∈ s.appRoles := by
  have _ := hA
  exact ⟨⟨tid, a.id, c, claims s a c⟩, by simp [step], rfl, rfl, rfl,
    fun r hr => claims_sound hr⟩

/-! ## Frame lemmas for one step of an organization account -/

theorem users_kept {P : Policy} {s : State} {a : User} {o : OrgId} {act : Action}
    (h : a.scope = .org o) (hA : authorize P s a act = true) :
    ∀ u ∈ s.users, u.scope ≠ .org o → u ∈ (step s a act).users := by
  intro u hu hne
  cases act with
  | invite => simp [step, hu]
  | deleteUser t =>
    have ht : u.id ≠ t := fun e => hne ((admin_confined h (Or.inl hA)) u hu e).1
    simp [step, hu, ht]
  | _ => simpa [step] using hu

theorem users_new {P : Policy} {s : State} {a : User} {o : OrgId} {act : Action}
    (h : a.scope = .org o) (hA : authorize P s a act = true) :
    ∀ u ∈ (step s a act).users, u.scope ≠ .org o → u ∈ s.users := by
  intro u hu hne
  cases act with
  | invite id sc lvl =>
    simp only [step, List.mem_cons] at hu
    rcases hu with rfl | hu
    · exact absurd (invite_confined h hA).1 hne
    · exact hu
  | deleteUser t =>
    simp only [step, List.mem_filter] at hu
    exact hu.1
  | _ => simpa [step] using hu

theorem orgApps_step {P : Policy} {s : State} {a : User} {o : OrgId} {act : Action}
    (h : a.scope = .org o) (hA : authorize P s a act = true) :
    ∀ o' c, o' ≠ o → ((o', c) ∈ (step s a act).orgApps ↔ (o', c) ∈ s.orgApps) := by
  intro o' c hne
  cases act with
  | enableApp o'' c'' =>
    have : o'' = o := app_confined h (Or.inl hA)
    subst this
    simp only [step, List.mem_cons, Prod.mk.injEq]
    constructor
    · rintro (⟨rfl, -⟩ | hm)
      · exact absurd rfl hne
      · exact hm
    · exact Or.inr
  | registerApp c => simp [authorize, isCentral_org h] at hA
  | retireApp c => simp [authorize, isCentral_org h] at hA
  | disableApp o'' c'' =>
    have : o'' = o := app_confined h (Or.inr hA)
    subst this
    simp only [step, List.mem_filter]
    constructor
    · exact fun hm => hm.1
    · intro hm
      refine ⟨hm, ?_⟩
      simp only [bne_iff_ne, ne_eq, Prod.mk.injEq, not_and]
      intro e; exact absurd e hne
  | _ => simp [step]

theorem roles_step {P : Policy} {s : State} {a : User} {o : OrgId} {act : Action}
    (h : a.scope = .org o) (hA : authorize P s a act = true) :
    ∀ u ∈ s.users, u.scope ≠ .org o →
      (step s a act).appRoles.filter (fun x => decide (x.1 = u.id))
        = s.appRoles.filter (fun x => decide (x.1 = u.id)) := by
  intro u hu hne
  cases act with
  | grantRole t c r =>
    have ht : t ≠ u.id := fun e => hne ((role_confined h (Or.inl hA)).1 u hu e.symm).1
    simp [step, ht]
  | revokeRole t c r =>
    have ht : t ≠ u.id := fun e => hne ((role_confined h (Or.inr hA)).1 u hu e.symm).1
    apply filter_keep
    intro x hx
    simp only [decide_eq_true_eq] at hx
    simp only [bne_iff_ne, ne_eq]
    intro e; rw [e] at hx; exact ht hx
  | deleteUser t =>
    have ht : t ≠ u.id := fun e => hne ((admin_confined h (Or.inl hA)) u hu e.symm).1
    apply filter_keep
    intro x hx
    simp only [decide_eq_true_eq] at hx
    simp only [bne_iff_ne, ne_eq]
    intro e; rw [e] at hx; exact ht hx
  | registerApp c => simp [authorize, isCentral_org h] at hA
  | retireApp c => simp [authorize, isCentral_org h] at hA
  | _ => simp [step]

theorem tokens_step {P : Policy} {s : State} {a : User} {o : OrgId} {act : Action}
    (h : a.scope = .org o) (hA : authorize P s a act = true) :
    ∀ u ∈ s.users, u.scope ≠ .org o →
      (step s a act).tokens.filter (fun k => decide (k.user = u.id))
        = s.tokens.filter (fun k => decide (k.user = u.id)) := by
  intro u hu hne
  cases act with
  | deleteUser t =>
    have ht : t ≠ u.id := fun e => hne ((admin_confined h (Or.inl hA)) u hu e.symm).1
    apply filter_keep
    intro k hk
    simp only [decide_eq_true_eq] at hk
    simp only [bne_iff_ne, ne_eq]
    intro e; rw [e] at hk; exact ht hk
  | revokeTokens t =>
    have ht : t ≠ u.id := fun e => hne ((admin_confined h (Or.inr hA)) u hu e.symm).1
    apply filter_keep
    intro k hk
    simp only [decide_eq_true_eq] at hk
    simp only [bne_iff_ne, ne_eq]
    intro e; rw [e] at hk; exact ht hk
  | login c tid =>
    have ha : a.id ≠ u.id := by
      intro e
      have := (login_spec hA).2.1 u hu e.symm
      exact hne (this ▸ h)
    simp [step, ha]
  | externalLogin p sub c tid =>
    have ha : a.id ≠ u.id := by
      intro e
      have := (externalLogin_spec hA).2.1 u hu e.symm
      exact hne (this ▸ h)
    simp [step, ha]
  | registerApp c => simp [authorize, isCentral_org h] at hA
  | retireApp c => simp [authorize, isCentral_org h] at hA
  | _ => simp [step]

theorem apps_step {P : Policy} {s : State} {a : User} {o : OrgId} {act : Action}
    (h : a.scope = .org o) (hA : authorize P s a act = true) :
    (step s a act).apps = s.apps := by
  cases act with
  | registerApp c => simp [authorize, isCentral_org h] at hA
  | retireApp c => simp [authorize, isCentral_org h] at hA
  | _ => rfl

/-! ## Confinement over any sequence of requests -/

theorem confinement (P : Policy) (o : OrgId) :
    ∀ (tr : List (User × Action)) (s s' : State),
      (∀ p ∈ tr, p.1.scope = .org o) → run P s tr = some s' →
      (∀ u ∈ s'.users, u.scope ≠ .org o → u ∈ s.users) ∧
      (∀ u ∈ s.users, u.scope ≠ .org o → u ∈ s'.users) ∧
      (∀ o' c, o' ≠ o → ((o', c) ∈ s'.orgApps ↔ (o', c) ∈ s.orgApps)) ∧
      (∀ u ∈ s.users, u.scope ≠ .org o →
        s'.appRoles.filter (fun x => decide (x.1 = u.id))
          = s.appRoles.filter (fun x => decide (x.1 = u.id))) ∧
      (∀ u ∈ s.users, u.scope ≠ .org o →
        s'.tokens.filter (fun k => decide (k.user = u.id))
          = s.tokens.filter (fun k => decide (k.user = u.id))) ∧
      s'.apps = s.apps := by
  intro tr
  induction tr with
  | nil =>
    intro s s' _ hr
    simp only [run, Option.some.injEq] at hr
    subst hr
    exact ⟨fun u hu _ => hu, fun u hu _ => hu, fun _ _ _ => Iff.rfl, fun _ _ _ => rfl,
      fun _ _ _ => rfl, rfl⟩
  | cons p tr ih =>
    intro s s' hsc hr
    obtain ⟨a, act⟩ := p
    have ha : a.scope = .org o := hsc (a, act) (List.mem_cons_self ..)
    simp only [run] at hr
    split at hr
    · rename_i hA
      have hrest : ∀ q ∈ tr, q.1.scope = .org o := fun q hq => hsc q (List.mem_cons_of_mem _ hq)
      obtain ⟨h1, h2, h3, h4, h5, h6⟩ := ih (step s a act) s' hrest hr
      refine ⟨?_, ?_, ?_, ?_, ?_, h6.trans (apps_step ha hA)⟩
      · intro u hu hne
        exact users_new ha hA u (h1 u hu hne) hne
      · intro u hu hne
        exact h2 u (users_kept ha hA u hu hne) hne
      · intro o' c hne
        exact (h3 o' c hne).trans (orgApps_step ha hA o' c hne)
      · intro u hu hne
        rw [h4 u (users_kept ha hA u hu hne) hne]
        exact roles_step ha hA u hu hne
      · intro u hu hne
        rw [h5 u (users_kept ha hA u hu hne) hne]
        exact tokens_step ha hA u hu hne
    · exact absurd hr (by simp)

end Authz
