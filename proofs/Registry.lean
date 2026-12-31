/-!
# The registry: what it guarantees, and why

A model of `crates/band-core/src/registry.rs` and of a band of hosts that
gossip. `Registry.merge`, `digest` and `missingFrom` follow the Rust, except
that every host here is a member. The first part holds for announcements and
sessions alike: read `Host` as a host together with a kind of record. The band
of hosts after it makes announcements, and the last part is about signs of life.

The model assumes what the code gets from elsewhere:

* Nobody can forge a signature. A host can therefore receive only records that
  some host announced, though it may receive them late, twice, out of order, or
  not at all.
* Nobody can invert a hash. A host can therefore receive only heartbeats that
  the host they speak of has sent, if links do not collide either:
  `accepted_link_is_genuine`.
* Admitted hosts follow the protocol, and their disks survive a crash.

The hash of a payload may collide. The theorems speak of versions, and the last
one adds that hosts agree on payloads as well if hashes do not collide.
-/

set_option autoImplicit false

namespace Band

/-! ## Versions -/

structure Version where
  time : Nat
  contentHash : Nat
deriving DecidableEq

/-- Compares by timestamp, then by hash. `none` stands for a member that
has not been heard from, and is less than every version, as in Rust. -/
def Less : Option Version → Option Version → Prop
  | _, none => False
  | none, some _ => True
  | some a, some b => a.time < b.time ∨ (a.time = b.time ∧ a.contentHash < b.contentHash)

/-- `a` is no greater than `b`. -/
def AtMost (a b : Option Version) : Prop := ¬ Less b a

instance : (a b : Option Version) → Decidable (Less a b)
  | _, none => .isFalse id
  | none, some _ => .isTrue trivial
  | some a, some b =>
    inferInstanceAs (Decidable (a.time < b.time ∨ (a.time = b.time ∧ a.contentHash < b.contentHash)))

theorem AtMost.refl (a : Option Version) : AtMost a a := by
  cases a <;> simp [AtMost, Less]

theorem AtMost.trans {a b c : Option Version} (ab : AtMost a b) (bc : AtMost b c) :
    AtMost a c := by
  cases a <;> cases b <;> cases c <;> simp_all [AtMost, Less] <;> omega

theorem AtMost.antisymm {a b : Option Version} (ab : AtMost a b) (ba : AtMost b a) : a = b := by
  cases a <;> cases b <;> simp_all [AtMost, Less]
  rename_i a b
  cases a; cases b
  simp_all; omega

theorem Less.atMost {a b : Option Version} (h : Less a b) : AtMost a b := by
  cases a <;> cases b <;> simp_all [AtMost, Less] <;> omega

/-! ## One host -/

variable {Host Payload : Type} [DecidableEq Host] (hash : Payload → Nat)

structure Record (Host Payload : Type) where
  author : Host
  time : Nat
  payload : Payload

def Record.version (r : Record Host Payload) : Version := ⟨r.time, hash r.payload⟩

/-- For each host, the greatest record seen so far, or none. -/
abbrev Registry (Host Payload : Type) := Host → Option (Record Host Payload)

def Registry.empty : Registry Host Payload := fun _ => none

/-- What a registry's digest says about one author. -/
def Registry.digest (g : Registry Host Payload) (a : Host) : Option Version :=
  (g a).map (Record.version hash)

/-- Keeps `r` if it is greater than the record held for its author. -/
def Registry.merge (g : Registry Host Payload) (r : Record Host Payload) : Registry Host Payload :=
  fun a => if a = r.author ∧ Less (g.digest hash a) (some (r.version hash)) then some r else g a

def Registry.mergeAll (g : Registry Host Payload) (rs : List (Record Host Payload)) :
    Registry Host Payload :=
  rs.foldl (Registry.merge hash) g

/-- The records that would change a registry whose digest is `d`. -/
def Registry.missingFrom (g : Registry Host Payload) (members : List Host)
    (d : Host → Option Version) : List (Record Host Payload) :=
  members.filterMap fun a =>
    (g a).filter fun r => decide (Less (d r.author) (some (r.version hash)))

/-- Each record is held under its own author. -/
def Registry.Filed (g : Registry Host Payload) : Prop := ∀ a r, g a = some r → r.author = a

section OneHost

variable {g : Registry Host Payload} {r : Record Host Payload} {rs : List (Record Host Payload)}

theorem Registry.merge_filed (h : g.Filed) : (g.merge hash r).Filed := by
  intro a q hq
  unfold Registry.merge at hq
  split at hq
  · cases hq; rename_i c; exact c.1.symm
  · exact h a q hq

theorem Registry.digest_merge (a : Host) :
    (g.merge hash r).digest hash a =
      if a = r.author ∧ Less (g.digest hash a) (some (r.version hash))
      then some (r.version hash) else g.digest hash a := by
  show Option.map _ (if _ then _ else _) = _
  split <;> rfl

/-- What a host holds never goes back to a lesser version. -/
theorem Registry.merge_grows (a : Host) :
    AtMost (g.digest hash a) ((g.merge hash r).digest hash a) := by
  rw [digest_merge]
  split
  · rename_i c; exact c.2.atMost
  · exact .refl _

/-- After a merge, a host holds the record it was given or a greater one. -/
theorem Registry.merge_takes :
    AtMost (some (r.version hash)) ((g.merge hash r).digest hash r.author) := by
  rw [digest_merge]
  split
  · exact .refl _
  · rename_i c; exact fun less => c ⟨rfl, less⟩

/-- A merge invents nothing: what it leaves was held before or just given. -/
theorem Registry.merge_only {a : Host} {q : Record Host Payload}
    (h : g.merge hash r a = some q) : g a = some q ∨ (q = r ∧ a = r.author) := by
  unfold Registry.merge at h
  split at h
  · cases h; rename_i c; exact .inr ⟨rfl, c.1⟩
  · exact .inl h

/-- A merge touches nothing but what it is about. A host that opens a session
therefore replaces no announcement, whatever its disk went back to. -/
theorem Registry.merge_elsewhere {a : Host} (h : a ≠ r.author) : g.merge hash r a = g a := by
  simp [Registry.merge, h]

theorem Registry.mergeAll_elsewhere {a : Host} (h : ∀ r, r ∈ rs → a ≠ r.author) :
    g.mergeAll hash rs a = g a := by
  induction rs generalizing g with
  | nil => rfl
  | cons r _ ih =>
    exact (ih fun q hq => h q (.tail _ hq)).trans (merge_elsewhere hash (h r (.head _)))

theorem Registry.mergeAll_grows (a : Host) :
    AtMost (g.digest hash a) ((g.mergeAll hash rs).digest hash a) := by
  induction rs generalizing g with
  | nil => exact .refl _
  | cons _ _ ih => exact (merge_grows hash a).trans ih

theorem Registry.mergeAll_takes (h : r ∈ rs) :
    AtMost (some (r.version hash)) ((g.mergeAll hash rs).digest hash r.author) := by
  induction rs generalizing g with
  | nil => cases h
  | cons q qs ih =>
    cases h with
    | head => exact (merge_takes hash).trans (mergeAll_grows hash r.author)
    | tail _ h => exact ih h

theorem Registry.mergeAll_only {a : Host} {q : Record Host Payload}
    (h : g.mergeAll hash rs a = some q) : g a = some q ∨ (q ∈ rs ∧ a = q.author) := by
  induction rs generalizing g with
  | nil => exact .inl h
  | cons p ps ih =>
    rcases ih h with h | ⟨h, e⟩
    · rcases merge_only hash h with h | ⟨h, e⟩
      · exact .inl h
      · subst h; exact .inr ⟨.head _, e⟩
    · exact .inr ⟨.tail _ h, e⟩

/-- **Order and repetition do not matter.** Hosts that start level and receive
the same set of records end level, whatever order the records came in and
however many times each one came. -/
theorem Registry.mergeAll_same_set {qs : List (Record Host Payload)}
    (same : ∀ r, r ∈ rs ↔ r ∈ qs) (a : Host) :
    (g.mergeAll hash rs).digest hash a = (g.mergeAll hash qs).digest hash a := by
  have half : ∀ {rs qs : List (Record Host Payload)}, (∀ r, r ∈ rs → r ∈ qs) →
      AtMost ((g.mergeAll hash rs).digest hash a) ((g.mergeAll hash qs).digest hash a) := by
    intro rs qs sub
    cases held : g.mergeAll hash rs a with
    | none => simp [Registry.digest, held, AtMost, Less]
    | some r =>
      have e : (g.mergeAll hash rs).digest hash a = some (r.version hash) := by
        simp [Registry.digest, held]
      rw [e]
      rcases mergeAll_only hash held with h | ⟨h, rfl⟩
      · have : g.digest hash a = some (r.version hash) := by simp [Registry.digest, h]
        rw [← this]; exact mergeAll_grows hash a
      · exact mergeAll_takes hash (sub r h)
  exact (half fun r => (same r).1).antisymm (half fun r => (same r).2)

/-- `d` is a digest that `g` has sent at some time. Since then `g` may have
taken in other records. -/
def Registry.Sent (g : Registry Host Payload) (d : Host → Option Version) : Prop :=
  ∀ a, AtMost (d a) (g.digest hash a)

/-- **A complete sync loses nothing.** A host that merges what another says it
is missing ends up holding, for every member that the sync is about, at least
what the other holds. That is so even if its digest was out of date by then,
because other syncs were running.

News is a sync that is about only some of the members. -/
theorem Registry.sync_complete {f : Registry Host Payload} {members : List Host}
    {d : Host → Option Version} (sent : g.Sent hash d)
    (filed : f.Filed) (a : Host) (about : f a ≠ none → a ∈ members) :
    AtMost (f.digest hash a)
      ((g.mergeAll hash (f.missingFrom hash members d)).digest hash a) := by
  cases held : f a with
  | none => simp [Registry.digest, held, AtMost, Less]
  | some r =>
    have e : f.digest hash a = some (r.version hash) := by simp [Registry.digest, held]
    have own : r.author = a := filed a r held
    rw [e]
    by_cases c : Less (d r.author) (some (r.version hash))
    · have : r ∈ f.missingFrom hash members d := by
        refine List.mem_filterMap.2 ⟨a, about (by simp [held]), ?_⟩
        simp [held, Option.filter, c]
      have := mergeAll_takes hash (g := g) this
      rwa [own] at this
    · rw [own] at c
      exact (AtMost.trans c (sent a)).trans (mergeAll_grows hash a)

omit [DecidableEq Host] in
theorem Registry.missingFrom_held {f : Registry Host Payload} {members : List Host}
    {d : Host → Option Version} (h : r ∈ f.missingFrom hash members d) : ∃ a, f a = some r := by
  obtain ⟨a, _, h⟩ := List.mem_filterMap.1 h
  refine ⟨a, ?_⟩
  cases held : f a with
  | none => simp [held] at h
  | some q => simp [held, Option.filter] at h; rw [h.2]

end OneHost

/-! ## A band of hosts -/

structure Band (Host Payload : Type) where
  /-- What each running daemon holds in memory. -/
  registry : Host → Registry Host Payload
  /-- The one record that each host keeps on disk: its own latest. -/
  disk : Host → Option (Record Host Payload)
  announced : List (Record Host Payload)

def update {β : Type} (f : Host → β) (h : Host) (b : β) : Host → β :=
  fun x => if x = h then b else f x

def Band.start : Band Host Payload := ⟨fun _ => .empty, fun _ => none, []⟩

/-- The least timestamp that `h` may give its next record. -/
def Band.nextTime (b : Band Host Payload) (h : Host) : Nat :=
  match b.registry h h with
  | none => 0
  | some r => r.time + 1

/-- The registry a daemon starts with. -/
def Band.fromDisk (b : Band Host Payload) (h : Host) : Registry Host Payload :=
  match b.disk h with
  | none => .empty
  | some r => Registry.empty.merge hash r

/-- Everything that can happen. A sync is a run of `receive` steps. The network
chooses which announced records arrive, where, when and how often. A host's
clock chooses its next timestamp, however wrong it is, but never one too low. -/
inductive Step : Band Host Payload → Band Host Payload → Prop
  | announce (b h r) : r.author = h → b.nextTime h ≤ r.time →
      Step b { registry := update b.registry h ((b.registry h).merge hash r)
               disk := update b.disk h (some r)
               announced := r :: b.announced }
  | receive (b h r) : r ∈ b.announced →
      Step b { b with registry := update b.registry h ((b.registry h).merge hash r) }
  | crash (b h) :
      Step b { b with registry := update b.registry h (b.fromDisk hash h) }

inductive Reachable : Band Host Payload → Prop
  | start : Reachable .start
  | step {b c} : Reachable b → Step hash b c → Reachable c

/-- What holds in every band that can arise. -/
structure Sound (b : Band Host Payload) : Prop where
  filed : ∀ h, (b.registry h).Filed
  /-- No host holds a record that its author did not announce. -/
  genuine : ∀ h a r, b.registry h a = some r → r ∈ b.announced
  /-- A host's disk holds a record of its own, which it did announce. -/
  own : ∀ h r, b.disk h = some r → r.author = h ∧ r ∈ b.announced
  /-- No record a host ever announced is greater than the one on its disk. -/
  latest : ∀ r, r ∈ b.announced →
    AtMost (some (r.version hash)) ((b.disk r.author).map (Record.version hash))
  /-- A running host always holds its own latest record. -/
  remembers : ∀ h, (b.disk h).map (Record.version hash) = (b.registry h).digest hash h
  /-- No host has given two records the same timestamp. -/
  unique : ∀ r q, r ∈ b.announced → q ∈ b.announced →
    r.author = q.author → r.time = q.time → r = q

omit [DecidableEq Host] in
theorem Sound.start : Sound hash (Band.start : Band Host Payload) := by
  constructor <;> simp [Band.start, Registry.Filed, Registry.empty, Registry.digest]

variable {hash}

omit [DecidableEq Host] in
/-- A record that an author has announced is no greater than what the author
itself holds. -/
theorem Sound.author_ahead {b : Band Host Payload} (s : Sound hash b) {r : Record Host Payload}
    (h : r ∈ b.announced) :
    AtMost (some (r.version hash)) ((b.registry r.author).digest hash r.author) := by
  rw [← s.remembers]; exact s.latest r h

omit [DecidableEq Host] in
/-- The next timestamp is greater than every one the host has used. -/
theorem Sound.next_is_new {b : Band Host Payload} (s : Sound hash b) {r : Record Host Payload}
    (h : r ∈ b.announced) : r.time < b.nextTime r.author := by
  have ahead := s.author_ahead h
  unfold Band.nextTime
  cases held : b.registry r.author r.author with
  | none => simp [Registry.digest, held, AtMost, Less] at ahead
  | some q =>
    simp [Registry.digest, held, AtMost, Less, Record.version] at ahead ⊢
    omega

theorem Sound.receive {b : Band Host Payload} (s : Sound hash b) (h : Host)
    {r : Record Host Payload} (known : r ∈ b.announced) :
    Sound hash { b with registry := update b.registry h ((b.registry h).merge hash r) } where
  filed x := by
    simp only [update]; split
    · exact Registry.merge_filed hash (s.filed h)
    · exact s.filed x
  genuine x a q held := by
    simp only [update] at held; split at held
    · rcases Registry.merge_only hash held with held | ⟨rfl, _⟩
      · exact s.genuine h a q held
      · exact known
    · exact s.genuine x a q held
  own := s.own
  latest := s.latest
  remembers x := by
    simp only [update]; split
    · subst x
      rw [Registry.digest_merge, s.remembers]
      split
      · rename_i c
        have ahead := s.author_ahead known
        rw [← c.1] at ahead
        exact absurd c.2 ahead
      · rfl
    · exact s.remembers x
  unique := s.unique

theorem Sound.announce {b : Band Host Payload} (s : Sound hash b) {h : Host}
    {r : Record Host Payload} (own : r.author = h) (next : b.nextTime h ≤ r.time) :
    Sound hash { registry := update b.registry h ((b.registry h).merge hash r)
                 disk := update b.disk h (some r)
                 announced := r :: b.announced } := by
  subst own
  have newer : Less ((b.registry r.author).digest hash r.author) (some (r.version hash)) := by
    unfold Band.nextTime at next
    unfold Registry.digest
    split at next <;> simp_all [Less, Record.version]
    omega
  constructor
  · intro x
    simp only [update]; split
    · exact Registry.merge_filed hash (s.filed _)
    · exact s.filed x
  · intro x a q held
    simp only [update] at held; split at held
    · rcases Registry.merge_only hash held with held | ⟨rfl, _⟩
      · exact .tail _ (s.genuine _ a q held)
      · exact .head _
    · exact .tail _ (s.genuine x a q held)
  · intro x q held
    simp only [update] at held; split at held
    · cases held; rename_i e; exact ⟨e.symm, .head _⟩
    · exact ⟨(s.own x q held).1, .tail _ (s.own x q held).2⟩
  · intro q known
    simp only [update]; split
    · rename_i e
      cases known with
      | head => exact .refl _
      | tail _ known =>
        have := s.author_ahead known
        rw [e] at this
        exact this.trans newer.atMost
    · rename_i e
      cases known with
      | head => exact absurd rfl e
      | tail _ known => exact s.latest q known
  · intro x
    simp only [update]; split
    · subst x
      rw [Registry.digest_merge, ite_eq_left ⟨rfl, newer⟩]; rfl
    · exact s.remembers x
  · intro p q hp hq author time
    cases hp with
    | head =>
      cases hq with
      | head => rfl
      | tail _ hq =>
        have := s.next_is_new hq
        rw [← author] at this
        omega
    | tail _ hp =>
      cases hq with
      | head =>
        have := s.next_is_new hp
        rw [author] at this
        omega
      | tail _ hq => exact s.unique p q hp hq author time

theorem Sound.crash {b : Band Host Payload} (s : Sound hash b) (h : Host) :
    Sound hash { b with registry := update b.registry h (b.fromDisk hash h) } := by
  have holds : ∀ a q, b.fromDisk hash h a = some q → b.disk h = some q ∧ a = h := by
    intro a q held
    cases disk : b.disk h with
    | none => simp [Band.fromDisk, disk, Registry.empty] at held
    | some r =>
      simp only [Band.fromDisk, disk] at held
      rcases Registry.merge_only hash held with held | ⟨rfl, e⟩
      · cases held
      · exact ⟨rfl, e.trans (s.own h _ disk).1⟩
  constructor
  · intro x a q held
    simp only [update] at held; split at held
    · obtain ⟨disk, rfl⟩ := holds a q held
      exact (s.own _ q disk).1
    · exact s.filed x a q held
  · intro x a q held
    simp only [update] at held; split at held
    · exact (s.own h q (holds a q held).1).2
    · exact s.genuine x a q held
  · exact s.own
  · exact s.latest
  · intro x
    simp only [update]; split
    · subst x
      unfold Band.fromDisk
      split
      · rename_i disk; simp [disk, Registry.digest, Registry.empty]
      · rename_i r disk
        rw [Registry.digest_merge, ite_eq_left ⟨(s.own _ r disk).1.symm, trivial⟩, disk]; rfl
    · exact s.remembers x
  · exact s.unique

theorem Sound.step {b c : Band Host Payload} (s : Sound hash b) (t : Step hash b c) :
    Sound hash c := by
  cases t with
  | announce h r own next => exact s.announce own next
  | receive h r known => exact s.receive h known
  | crash h => exact s.crash h

/-- **Safety.** Whatever the network does and whoever crashes, every host holds
only genuine records, no timestamp is used twice, and no author falls behind
itself. -/
theorem Reachable.sound {b : Band Host Payload} (h : Reachable hash b) : Sound hash b := by
  induction h with
  | start => exact .start hash
  | step _ t ih => exact ih.step t

/-! ## Agreement -/

/-- What `y` holds after it merges everything that `x` holds and digest `d`
lacks. -/
def Registry.learn (hash : Payload → Nat) (members : List Host) (y x : Registry Host Payload)
    (d : Host → Option Version) : Registry Host Payload :=
  y.mergeAll hash (x.missingFrom hash members d)

/-- **A complete sync levels both hosts** on every member that it is about,
whatever has happened to them before. In particular it does so after one of
them was restored from an old backup and gave a timestamp to a second record. -/
theorem Registry.sync_levels {members : List Host} {a : Host} (about : a ∈ members)
    {x y : Registry Host Payload} (fx : x.Filed) (fy : y.Filed)
    {dx dy : Host → Option Version} (sx : x.Sent hash dx) (sy : y.Sent hash dy) :
    (x.learn hash members y dx).digest hash a = (y.learn hash members x dy).digest hash a := by
  have half : ∀ {x y : Registry Host Payload} {dx dy : Host → Option Version},
      x.Filed → y.Filed → y.Sent hash dy →
      AtMost ((x.learn hash members y dx).digest hash a)
        ((y.learn hash members x dy).digest hash a) := by
    intro x y dx dy fx fy sy
    have gives := sync_complete hash sy fx a fun _ => about
    cases held : x.learn hash members y dx a with
    | none => simp [Registry.digest, held, AtMost, Less]
    | some r =>
      have e : (x.learn hash members y dx).digest hash a = some (r.version hash) := by
        simp [Registry.digest, held]
      rw [e]
      rcases mergeAll_only hash held with h | ⟨h, rfl⟩
      · have : x.digest hash a = some (r.version hash) := by simp [Registry.digest, h]
        rwa [this] at gives
      · obtain ⟨c, h⟩ := missingFrom_held hash h
        have grows := mergeAll_grows hash (g := y)
          (rs := x.missingFrom hash members dy) r.author
        rw [← fy c r h] at h
        have : y.digest hash r.author = some (r.version hash) := by simp [Registry.digest, h]
        rwa [this] at grows
  exact (half fx fy sy).antisymm (half fy fx sx)

/-- **News touches nothing but what it is about.** -/
theorem Registry.learn_elsewhere {members : List Host} {a : Host} (other : a ∉ members)
    {x y : Registry Host Payload} (fx : x.Filed) {d : Host → Option Version} :
    y.learn hash members x d a = y a := by
  refine mergeAll_elsewhere hash fun r hr e => other ?_
  obtain ⟨c, hc, h⟩ := List.mem_filterMap.1 hr
  cases held : x c with
  | none => simp [held] at h
  | some q =>
    simp [held, Option.filter] at h
    rw [e, ← h.2, fx c q held]
    exact hc

/-- A band where nobody announces anything or crashes. `knows h a` says that
news of `a` has had a way to reach `h`: a chain of complete syncs that starts
at `a`. Everything else the network does along the way is allowed.

Syncs may overlap. `y` may have sent its digest `d` long ago, and `x` may have
answered it as `x` was in `e`, at any earlier time. -/
inductive Quiet (hash : Payload → Nat) (members : List Host) (b : Band Host Payload) :
    Band Host Payload → (Host → Host → Prop) → Prop
  | start : Quiet hash members b b (fun h a => h = a)
  | receive {c knows} (h r) : Quiet hash members b c knows → r ∈ c.announced →
      Quiet hash members b
        { c with registry := update c.registry h ((c.registry h).merge hash r) } knows
  | sync {e c knew knows} (x y d) :
      Quiet hash members b e knew → Quiet hash members b c knows →
      (c.registry y).Sent hash d →
      Quiet hash members b
        { c with registry := update c.registry y ((c.registry y).learn hash members (e.registry x) d) }
        (fun h a => knows h a ∨ (h = y ∧ knew x a))

theorem Sound.mergeAll {b : Band Host Payload} (s : Sound hash b) (h : Host)
    {rs : List (Record Host Payload)} (known : ∀ r, r ∈ rs → r ∈ b.announced) :
    Sound hash { b with registry := update b.registry h ((b.registry h).mergeAll hash rs) } := by
  induction rs generalizing b with
  | nil =>
    have : update b.registry h (b.registry h) = b.registry := by
      funext x; unfold update; split <;> simp_all
    simpa [Registry.mergeAll, this] using s
  | cons r rs ih =>
    have := ih (s.receive h (known r (.head _))) fun q hq => known q (.tail _ hq)
    have twice : ∀ g g' : Registry Host Payload,
        update (update b.registry h g) h g' = update b.registry h g' := by
      intro g g'; funext x; unfold update; split <;> rfl
    simpa [twice, update, Registry.mergeAll] using this

/-- **Agreement.** Once announcing stops, every host that news of `a` has had a
way to reach holds the latest record that `a` announced. -/
theorem Quiet.agreement {members : List Host} (all : ∀ a, a ∈ members)
    {b c : Band Host Payload} {knows : Host → Host → Prop}
    (s : Sound hash b) (q : Quiet hash members b c knows) (h a : Host) (k : knows h a) :
    (c.registry h).digest hash a = (b.disk a).map (Record.version hash) := by
  have main : Sound hash c ∧ c.disk = b.disk ∧ c.announced = b.announced ∧ ∀ h a, knows h a →
      AtMost ((b.disk a).map (Record.version hash)) ((c.registry h).digest hash a) := by
    clear k h a
    induction q with
    | start =>
      refine ⟨s, rfl, rfl, fun h a e => ?_⟩
      subst e; rw [s.remembers]; exact .refl _
    | receive x r _ known ih =>
      obtain ⟨sc, disk, announced, ih⟩ := ih
      refine ⟨sc.receive x known, disk, announced, fun h a k => (ih h a k).trans ?_⟩
      simp only [update]; split
      · subst h; exact Registry.merge_grows hash a
      · exact .refl _
    | @sync e c _ _ x y d _ _ sent before now =>
      obtain ⟨se, _, earlier, before⟩ := before
      obtain ⟨sc, disk, announced, now⟩ := now
      have known : ∀ r, r ∈ (e.registry x).missingFrom hash members d → r ∈ c.announced :=
        fun r hr => by
          obtain ⟨a, held⟩ := Registry.missingFrom_held hash hr
          rw [announced, ← earlier]
          exact se.genuine x a r held
      refine ⟨sc.mergeAll y known, disk, announced, fun h a k => ?_⟩
      simp only [update]
      rcases k with k | ⟨rfl, k⟩
      · refine (now h a k).trans ?_
        split
        · subst h; exact Registry.mergeAll_grows hash a
        · exact .refl _
      · rw [ite_eq_left rfl]
        exact (before x a k).trans
          (Registry.sync_complete hash sent (se.filed x) a fun _ => all a)
  obtain ⟨sc, disk, _, main⟩ := main
  refine AtMost.antisymm ?_ (main h a k)
  cases held : c.registry h a with
  | none => simp [Registry.digest, held, AtMost, Less]
  | some r =>
    have latest := sc.latest r (sc.genuine h a r held)
    rw [sc.filed h a r held, disk] at latest
    simpa [Registry.digest, held] using latest

omit [DecidableEq Host] in
/-- **Agreement on payloads.** If hashes do not collide, hosts with the same
version hold the same record. -/
theorem Registry.same_record {f g : Registry Host Payload} (ff : f.Filed) (fg : g.Filed)
    (injective : ∀ v w, hash v = hash w → v = w) {a : Host}
    (same : f.digest hash a = g.digest hash a) : f a = g a := by
  unfold Registry.digest at same
  cases hf : f a with
  | none => cases hg : g a <;> simp_all
  | some r =>
    cases hg : g a with
    | none => simp_all
    | some q =>
      have author := (ff a r hf).trans (fg a q hg).symm
      simp only [hf, hg, Option.map_some, Option.some.injEq, Record.version,
        Version.mk.injEq] at same
      cases r; cases q
      simp_all
      exact injective _ _ same.2

/-! ## Signs of life

What one host holds of another's session. `none` means no session yet. -/

/-- A session, and how many of its links have been revealed. The count stands
for the link, as `accepted_link_is_genuine` allows. The last count is the
farewell. -/
structure Heartbeat where
  session : Version
  count : Nat
deriving DecidableEq

/-- `q` is later than what is held: from a greater session, or further on in the
same one. -/
def Later (held : Option Heartbeat) (q : Heartbeat) : Prop :=
  match held with
  | none => True
  | some p => Less (some p.session) (some q.session) ∨ (p.session = q.session ∧ p.count < q.count)

/-- Takes in a session record, as `Registry::merge` does. -/
def takeSession (held : Option Heartbeat) (v : Version) : Option Heartbeat :=
  if Less (held.map Heartbeat.session) (some v) then some ⟨v, 0⟩ else held

/-- Takes in a heartbeat, as `Registry::hear` does. -/
def hear (held : Option Heartbeat) (q : Heartbeat) : Option Heartbeat :=
  match held with
  | none => none
  | some p => if p.session = q.session ∧ p.count < q.count then some q else some p

section Chain
variable {Link : Type} (previous : Link → Link)

/-- The link revealed `n` beats before `l`, which takes `n` hashes to find. -/
def back : Nat → Link → Link
  | 0, l => l
  | n + 1, l => previous (back n l)

theorem back_add (m n : Nat) (l : Link) :
    back previous (m + n) l = back previous m (back previous n l) := by
  induction m with
  | zero => simp [back]
  | succ m ih => rw [Nat.succ_add]; simp only [back, ih]

theorem back_injective (injective : ∀ a b, previous a = previous b → a = b) (n : Nat) {a b : Link}
    (same : back previous n a = back previous n b) : a = b := by
  induction n with
  | zero => exact same
  | succ n ih => exact ih (injective _ _ same)

/-- **An accepted link is the real one.** The link with count `n` is
`back (len - n) secret`. If a host holds the real link with count `held`, and
hashing `link` leads back to that, as `Heartbeat::follows` checks, then `link`
is the one that the session has at `count`, unless hashes collide. -/
theorem accepted_link_is_genuine (injective : ∀ a b, previous a = previous b → a = b)
    {secret link : Link} {len held count : Nat} (later : held ≤ count) (fits : count ≤ len)
    (accepted : back previous (count - held) link = back previous (len - held) secret) :
    link = back previous (len - count) secret := by
  have split : len - held = (count - held) + (len - count) := by omega
  rw [split, back_add] at accepted
  exact back_injective previous injective _ accepted

end Chain

theorem Later.trans {held : Option Heartbeat} {q r : Heartbeat} (hq : Later held q)
    (qr : Later (some q) r) : Later held r := by
  cases held with
  | none => trivial
  | some p =>
    rcases p with ⟨⟨_, _⟩, _⟩; rcases q with ⟨⟨_, _⟩, _⟩; rcases r with ⟨⟨_, _⟩, _⟩
    simp [Later, Less] at *
    omega

theorem Later.irrefl (q : Heartbeat) : ¬ Later (some q) q := by simp [Later, Less]

/-- What is held changes only to something later, so it never goes back. -/
theorem takeSession_later {held : Option Heartbeat} {v : Version}
    (changed : takeSession held v ≠ held) :
    takeSession held v = some ⟨v, 0⟩ ∧ Later held ⟨v, 0⟩ := by
  unfold takeSession at *
  split at changed
  · rename_i less
    refine ⟨by simp [less], ?_⟩
    cases held with
    | none => trivial
    | some p => exact .inl less
  · exact absurd rfl changed

theorem hear_later {held : Option Heartbeat} {q : Heartbeat} (changed : hear held q ≠ held) :
    hear held q = some q ∧ Later held q := by
  cases held with
  | none => exact absurd rfl changed
  | some p =>
    by_cases c : p.session = q.session ∧ p.count < q.count
    · exact ⟨by simp only [hear, ite_eq_left c], .inr c⟩
    · exact absurd (by simp only [hear, ite_eq_right c]) changed

/-- **A complete sync loses no heartbeat.** By `sync_complete`, a host ends up
with at least the other's session. Once it has then heard the other's
heartbeat, that is not later than what it holds. -/
theorem hear_takes {held : Option Heartbeat} {q : Heartbeat}
    (session : AtMost (some q.session) (held.map Heartbeat.session)) :
    ∃ p, hear held q = some p ∧ ¬ Later (some p) q := by
  cases held with
  | none => simp [AtMost, Less] at session
  | some p =>
    by_cases c : p.session = q.session ∧ p.count < q.count
    · exact ⟨q, by simp only [hear, ite_eq_left c], Later.irrefl q⟩
    · refine ⟨p, by simp only [hear, ite_eq_right c], ?_⟩
      rintro (less | same)
      · exact session less
      · exact c same

/-- **A summary is enough.** Two hosts that hold the same sessions tell each
other only of heartbeats with a higher count. The rest would change nothing. -/
theorem hear_skips {p q : Heartbeat} (known : q.count ≤ p.count) : hear (some p) q = some p := by
  have : ¬ (p.session = q.session ∧ p.count < q.count) := fun h => by omega
  simp only [hear, ite_eq_right this]

/-- A host that held `before` has since taken in `n` signs of life, each later
than the one before it, out of all those `sent`. -/
inductive Took (sent : List Heartbeat) (before : Option Heartbeat) : Nat → Option Heartbeat → Prop
  | none : Took sent before 0 before
  | one {n held q} : Took sent before n held → q ∈ sent → Later held q →
      Took sent before (n + 1) (some q)

theorem length_le_of_distinct {xs ys : List Heartbeat} (distinct : xs.Nodup)
    (sub : ∀ x, x ∈ xs → x ∈ ys) : xs.length ≤ ys.length := by
  induction xs generalizing ys with
  | nil => simp
  | cons x xs ih =>
    have ⟨fresh, distinct⟩ := List.nodup_cons.1 distinct
    have mem := sub x (.head _)
    have := ih (ys := ys.erase x) distinct fun y hy =>
      (List.mem_erase_of_ne fun e : y = x => fresh (e ▸ hy)).2 (sub y (.tail _ hy))
    have := List.length_erase_of_mem mem
    have := List.length_pos_of_mem mem
    simp only [List.length_cons]
    omega

/-- **A dead host falls quiet.** It has sent only so many signs of life, and
however they are delayed, repeated or reordered, no host takes in more than
that many. After the last one, only an answer to a dial can make it look
alive. -/
theorem Took.bounded {sent : List Heartbeat} {before held : Option Heartbeat} {n : Nat}
    (took : Took sent before n held) : n ≤ sent.length := by
  suffices h : ∃ xs : List Heartbeat, xs.length = n ∧ xs.Nodup ∧
      ∀ x, x ∈ xs → x ∈ sent ∧ ¬ Later held x by
    obtain ⟨xs, rfl, distinct, all⟩ := h
    exact length_le_of_distinct distinct fun x hx => (all x hx).1
  induction took with
  | none => exact ⟨[], rfl, .nil, by simp⟩
  | @one n held q _ known later ih =>
    obtain ⟨xs, rfl, distinct, all⟩ := ih
    refine ⟨q :: xs, rfl, List.nodup_cons.2 ⟨fun h => (all q h).2 later, distinct⟩, ?_⟩
    intro x hx
    cases hx with
    | head => exact ⟨known, Later.irrefl q⟩
    | tail _ hx => exact ⟨(all x hx).1, fun l => (all x hx).2 (later.trans l)⟩

end Band
