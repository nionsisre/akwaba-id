import Authz.Theorems

/-!
# External identities (social sign-in)

* `link_no_takeover`, `unlink_no_takeover`: an external identity is linked to, or
  unlinked from, an account only by that account itself or by an administrator who
  manages it (covers its scope, is not less powerful).
* `link_fresh`: an external identity already linked is never linked again.
* `links_unique_run`: in every state reached from a state where each external
  identity names at most one account, it still names at most one.
* `external_login_one_account`: so signing in through an external identity opens one
  account only, the linked one; `external_login_sound`: the token belongs to it.
* `providers_central`, `retire_provider_complete`, `delete_unlinks`: only the operator
  registers or retires providers; a retired provider, or a deleted account, leaves no
  link behind.
* `links_confined`, `confinement_links`: requests by accounts of organization `o`
  never create, remove or move a link of an account outside `o`, and never change
  the provider registry, over any sequence of requests.
-/
namespace Authz

theorem present_spec {s : State} {a : User} (h : present s a = true) :
    a ∈ s.users ∧ ∀ v ∈ s.users, v.id = a.id → v = a := by
  simp only [present, Bool.and_eq_true] at h
  refine ⟨of_decide_eq_true h.1, ?_⟩
  intro v hv hvid
  have hx := (List.all_eq_true.mp h.2) v hv
  rw [Bool.or_eq_true] at hx
  rcases hx with hx | hx
  · simp [hvid] at hx
  · exact of_decide_eq_true hx

theorem mayLink_spec {P : Policy} {s : State} {a : User} {t : UserId}
    (h : mayLink P s a t = true) :
    t = a.id ∨ (P a.level .manageUsers = true ∧ managesAll s a t = true) := by
  simp only [mayLink, Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq] at h
  exact h

/-- No takeover: only the account itself, or an administrator managing it, links an
external identity to an account. -/
theorem link_no_takeover {P : Policy} {s : State} {a : User} {p : ProviderId} {sub : Subject}
    {t : UserId} (hA : authorize P s a (.linkIdentity p sub t) = true) :
    t = a.id ∨ (P a.level .manageUsers = true ∧
      ∀ v ∈ s.users, v.id = t → covers a v.scope = true ∧ a.level ≤ v.level) := by
  simp only [authorize, Bool.and_eq_true] at hA
  rcases mayLink_spec hA.2 with h | ⟨hp, hm⟩
  · exact Or.inl h
  · refine Or.inr ⟨hp, fun v hv hvt => ?_⟩
    simp only [managesAll, List.all_eq_true] at hm
    have hx := hm v hv
    rw [Bool.or_eq_true] at hx
    rcases hx with hx | hx
    · simp [hvt] at hx
    · rw [Bool.and_eq_true] at hx
      exact ⟨hx.1, of_decide_eq_true hx.2⟩

theorem unlink_no_takeover {P : Policy} {s : State} {a : User} {p : ProviderId}
    {sub : Subject} {t : UserId} (hA : authorize P s a (.unlinkIdentity p sub t) = true) :
    t = a.id ∨ (P a.level .manageUsers = true ∧ managesAll s a t = true) := by
  simp only [authorize, Bool.and_eq_true] at hA
  exact mayLink_spec hA.2

/-- An external identity already linked is never linked a second time. -/
theorem link_fresh {P : Policy} {s : State} {a : User} {p : ProviderId} {sub : Subject}
    {t : UserId} (hA : authorize P s a (.linkIdentity p sub t) = true) :
    ∀ l ∈ s.links, ¬ (l.provider = p ∧ l.subject = sub) := by
  simp only [authorize, Bool.and_eq_true] at hA
  have hn : (!linked s p sub) = true := hA.1.1.2
  intro l hl ⟨hp, hs⟩
  have hl' : (l.provider == p && l.subject == sub) = true := by
    have e1 : (p == p) = true := decide_eq_true (rfl : p = p)
    have e2 : (sub == sub) = true := decide_eq_true (rfl : sub = sub)
    rw [hp, hs, e1, e2]; rfl
  have hy : linked s p sub = true := List.any_eq_true.mpr ⟨l, hl, hl'⟩
  rw [hy] at hn
  exact absurd hn (by decide)

/-- Each external identity names at most one account. -/
def LinksUnique (s : State) : Prop :=
  ∀ l ∈ s.links, ∀ l' ∈ s.links, l.provider = l'.provider → l.subject = l'.subject →
    l.user = l'.user

theorem unique_sub {s s' : State} (h : LinksUnique s) (hs : ∀ l ∈ s'.links, l ∈ s.links) :
    LinksUnique s' :=
  fun l hl l' hl' hp hsub => h l (hs l hl) l' (hs l' hl') hp hsub

theorem links_unique_step {P : Policy} {s : State} {a : User} {act : Action}
    (h : LinksUnique s) (hA : authorize P s a act = true) : LinksUnique (step s a act) := by
  cases act with
  | deleteUser t =>
    exact unique_sub h (fun l hl => by simp only [step, List.mem_filter] at hl; exact hl.1)
  | retireProvider p =>
    exact unique_sub h (fun l hl => by simp only [step, List.mem_filter] at hl; exact hl.1)
  | unlinkIdentity p sub t =>
    exact unique_sub h (fun l hl => by simp only [step, List.mem_filter] at hl; exact hl.1)
  | linkIdentity p sub t =>
    have hf := link_fresh hA
    intro l hl l' hl' hp hsub
    simp only [step, List.mem_cons] at hl hl'
    rcases hl with rfl | hl <;> rcases hl' with rfl | hl'
    · rfl
    · exact absurd ⟨hp.symm, hsub.symm⟩ (hf l' hl')
    · exact absurd ⟨hp, hsub⟩ (hf l hl)
    · exact h l hl l' hl' hp hsub
  | _ => exact h

/-- Uniqueness is kept over any sequence of authorized requests. -/
theorem links_unique_run (P : Policy) :
    ∀ (tr : List (User × Action)) (s s' : State), LinksUnique s → run P s tr = some s' →
      LinksUnique s' := by
  intro tr
  induction tr with
  | nil =>
    intro s s' h hr
    simp only [run, Option.some.injEq] at hr
    exact hr ▸ h
  | cons q tr ih =>
    intro s s' h hr
    obtain ⟨a, act⟩ := q
    simp only [run] at hr
    split at hr
    · rename_i hA
      exact ih _ s' (links_unique_step h hA) hr
    · exact absurd hr (by simp)

/-- Signing in through an external identity opens one account only. -/
theorem external_login_one_account {P : Policy} {s : State} {a b : User} {p : ProviderId}
    {sub : Subject} {c c' : ClientId} {t t' : Nat} (h : LinksUnique s)
    (ha : authorize P s a (.externalLogin p sub c t) = true)
    (hb : authorize P s b (.externalLogin p sub c' t') = true) : a = b := by
  have sa := externalLogin_spec ha
  have sb := externalLogin_spec hb
  have hid : a.id = b.id := h _ sa.2.2.2 _ sb.2.2.2 rfl rfl
  exact sb.2.1 a sa.1 hid

/-- The token issued through an external identity belongs to the linked account and
carries only ranks it holds. -/
theorem external_login_sound {P : Policy} {s : State} {a : User} {p : ProviderId}
    {sub : Subject} {c : ClientId} {tid : Nat}
    (hA : authorize P s a (.externalLogin p sub c tid) = true) :
    (⟨p, sub, a.id⟩ : Link) ∈ s.links ∧
    ∃ k ∈ (step s a (.externalLogin p sub c tid)).tokens, k.id = tid ∧ k.user = a.id ∧
      k.client = c ∧ ∀ r ∈ k.ranks, (a.id, c, r) ∈ s.appRoles :=
  ⟨(externalLogin_spec hA).2.2.2, ⟨tid, a.id, c, claims s a c⟩, by simp [step], rfl, rfl, rfl,
    fun _ hr => claims_sound hr⟩

/-- Only operator accounts register or retire providers. -/
theorem providers_central {P : Policy} {s : State} {a : User} {o : OrgId} {p : ProviderId}
    (h : a.scope = .org o) :
    authorize P s a (.registerProvider p) = false ∧
    authorize P s a (.retireProvider p) = false := by
  simp [authorize, isCentral_org h]

/-- A retired provider leaves no registration and no link behind. -/
theorem retire_provider_complete (s : State) (a : User) (p : ProviderId) :
    p ∉ (step s a (.retireProvider p)).providers ∧
    ∀ l ∈ (step s a (.retireProvider p)).links, l.provider ≠ p := by
  refine ⟨by simp [step], ?_⟩
  simp only [step, List.mem_filter, bne_iff_ne, ne_eq]
  exact fun _ h => h.2

/-- A deleted account leaves no link behind. -/
theorem delete_unlinks (s : State) (a : User) (t : UserId) :
    ∀ l ∈ (step s a (.deleteUser t)).links, l.user ≠ t := by
  simp only [step, List.mem_filter, bne_iff_ne, ne_eq]
  exact fun _ h => h.2

/-! ## Confinement of links -/

/-- An organization account never links to, or unlinks from, an account outside its
organization. -/
theorem mayLink_confined {P : Policy} {s : State} {a : User} {o : OrgId} {t : UserId}
    (h : a.scope = .org o) (hp : present s a = true) (hm : mayLink P s a t = true) :
    ∀ v ∈ s.users, v.id = t → v.scope = .org o := by
  intro v hv hvt
  rcases mayLink_spec hm with e | ⟨_, hma⟩
  · have := (present_spec hp).2 v hv (hvt.trans e)
    rw [this]; exact h
  · exact (managesAll_spec h hma v hv hvt).1

theorem links_step {P : Policy} {s : State} {a : User} {o : OrgId} {act : Action}
    (h : a.scope = .org o) (hA : authorize P s a act = true) :
    ∀ u ∈ s.users, u.scope ≠ .org o →
      (step s a act).links.filter (fun l => decide (l.user = u.id))
        = s.links.filter (fun l => decide (l.user = u.id)) := by
  intro u hu hne
  cases act with
  | deleteUser t =>
    have ht : t ≠ u.id := fun e => hne ((admin_confined h (Or.inl hA)) u hu e.symm).1
    apply filter_keep
    intro l hl
    simp only [decide_eq_true_eq] at hl
    simp only [bne_iff_ne, ne_eq]
    intro e; rw [e] at hl; exact ht hl
  | linkIdentity p sub t =>
    have hA' := hA
    simp only [authorize, Bool.and_eq_true] at hA'
    have ht : t ≠ u.id := fun e => hne (mayLink_confined h hA'.1.1.1.1 hA'.2 u hu e.symm)
    simp [step, ht]
  | unlinkIdentity p sub t =>
    have hA' := hA
    simp only [authorize, Bool.and_eq_true] at hA'
    have ht : t ≠ u.id := fun e => hne (mayLink_confined h hA'.1.1 hA'.2 u hu e.symm)
    apply filter_keep
    intro l hl
    simp only [decide_eq_true_eq] at hl
    simp only [bne_iff_ne, ne_eq]
    intro e; rw [e] at hl; exact ht hl
  | retireProvider p => simp [authorize, isCentral_org h] at hA
  | _ => simp [step]

theorem providers_step {P : Policy} {s : State} {a : User} {o : OrgId} {act : Action}
    (h : a.scope = .org o) (hA : authorize P s a act = true) :
    (step s a act).providers = s.providers := by
  cases act with
  | registerProvider p => simp [authorize, isCentral_org h] at hA
  | retireProvider p => simp [authorize, isCentral_org h] at hA
  | _ => rfl

/-- Over any sequence of requests by accounts of `o`, the links of accounts outside `o`
and the provider registry stay as they were. -/
theorem confinement_links (P : Policy) (o : OrgId) :
    ∀ (tr : List (User × Action)) (s s' : State),
      (∀ q ∈ tr, q.1.scope = .org o) → run P s tr = some s' →
      (∀ u ∈ s.users, u.scope ≠ .org o →
        s'.links.filter (fun l => decide (l.user = u.id))
          = s.links.filter (fun l => decide (l.user = u.id))) ∧
      s'.providers = s.providers := by
  intro tr
  induction tr with
  | nil =>
    intro s s' _ hr
    simp only [run, Option.some.injEq] at hr
    subst hr
    exact ⟨fun _ _ _ => rfl, rfl⟩
  | cons q tr ih =>
    intro s s' hsc hr
    obtain ⟨a, act⟩ := q
    have ha : a.scope = .org o := hsc (a, act) (List.mem_cons_self ..)
    simp only [run] at hr
    split at hr
    · rename_i hA
      have hrest : ∀ q ∈ tr, q.1.scope = .org o := fun q hq => hsc q (List.mem_cons_of_mem _ hq)
      obtain ⟨h1, h2⟩ := ih (step s a act) s' hrest hr
      refine ⟨fun u hu hne => ?_, h2.trans (providers_step ha hA)⟩
      rw [h1 u (users_kept ha hA u hu hne) hne]
      exact links_step ha hA u hu hne
    · exact absurd hr (by simp)

end Authz
