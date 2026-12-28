# akwaba-id-authz

Authorization model of [Akwaba ID](https://github.com/nionsisre/akwaba-id), a self-hosted multi-tenant OpenID Connect provider.

The crate is a line by line port of the Lean 4 model in [`proofs/Authz/Model.lean`](https://github.com/nionsisre/akwaba-id/tree/main/proofs). The Lean model carries the proofs: confinement to one organization, no privilege escalation, complete deletion, sound tokens. This crate is what runs, and its tests replay the Lean examples so that both take the same decision on the same state and request.

It covers accounts, organizations, roles, applications, linked external identities and the permissions checked before every administrative action.

Used by [`akwaba-id-server`](https://crates.io/crates/akwaba-id-server). License: Apache-2.0.
