// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! What a verifier has accepted, one log per identity.

use super::{
    committed_role, replay, Binding, BindingCheck, Entry, LogError, Newcomer, Op, Role, State,
    Vouch, DOMAIN, MAX_ENTRIES,
};
use crate::{from_cbor, Digest, KeyResolver, PrincipalId, PublicKey, Signed, Timestamp};
use std::collections::BTreeMap;

/// The logs a verifier has accepted, one per identity.
#[derive(Clone, Debug, Default)]
pub struct Directory {
    known: BTreeMap<PrincipalId, Known>,
    version: u64,
}

/// An accepted log: its entries' IDs, the digests of the whole envelopes
/// (signatures included), what it took on an outside account's signature,
/// and the state it verified to.
#[derive(Clone, Debug)]
struct Known {
    ids: Vec<Digest>,
    seals: Vec<Digest>,
    outside: Vec<Outside>,
    state: State,
}

/// What entry `seq` took on an outside account's signature: the binding it
/// makes, or, with `adds`, the entry itself, vouched for by the account of
/// a binding made before.
#[derive(Clone, Debug)]
struct Outside {
    seq: u64,
    binding: Binding,
    adds: Option<(Op, Digest, Vouch)>,
}

/// The digest of a whole envelope: its payload's ID, its key's fingerprint
/// and its signature. An entry already verified is known again only when all
/// three are the same. Nothing is encoded, so this cannot fail and the first
/// error of a log is always the one [`replay`] finds.
fn seal_of(signed: &Signed) -> Digest {
    let mut data = Vec::with_capacity(64 + signed.signature().len());
    data.extend_from_slice(signed.id(DOMAIN).as_bytes());
    data.extend_from_slice(signed.signer().fingerprint().as_bytes());
    data.extend_from_slice(signed.signature());
    Digest::of("log-seal", &data)
}

/// What the verified entries `log` took on outside accounts' signatures.
/// `bound` is what was bound before the first of them, by scheme.
fn outside_of(log: &[Signed], mut bound: BTreeMap<String, Binding>) -> Vec<Outside> {
    let mut out = Vec::new();
    for signed in log {
        let Ok(entry) = from_cbor::<Entry>(signed.payload()) else {
            continue;
        };
        let seq = entry.seq;
        let add = entry.ops.first().cloned();
        if let (Some(vouch), Some(add), Some(new)) = (entry.vouch, add, entry.next.last()) {
            out.extend(bound.get(&vouch.scheme).cloned().map(|binding| Outside {
                seq,
                binding,
                adds: Some((add, new.key, vouch)),
            }));
        }
        for op in entry.ops {
            match op {
                Op::Bind(binding) => {
                    bound.insert(binding.scheme.clone(), binding.clone());
                    out.push(Outside {
                        seq,
                        binding,
                        adds: None,
                    });
                }
                Op::Unbind(scheme) => {
                    bound.remove(&scheme);
                }
                _ => {}
            }
        }
    }
    out
}

/// Checks what outside accounts signed in entries already accepted again
/// with `checks`, as [`replay`] would, so a known log is answered the same
/// whatever was passed before.
fn recheck<'a>(
    id: &PrincipalId,
    outside: impl IntoIterator<Item = &'a Outside>,
    checks: &[&dyn BindingCheck],
) -> Result<(), LogError> {
    for o in outside {
        let check = checks.iter().find(|c| c.scheme() == o.binding.scheme);
        let holds = |c: &&dyn BindingCheck| match &o.adds {
            None => c.verify(id, &o.binding),
            Some((Op::AddKey { key, enc }, rotation, vouch)) => {
                let seq = o.seq;
                let new = Newcomer {
                    key,
                    rotation,
                    enc: enc.as_ref().map(|e| e.as_slice()),
                    seq,
                    vouch,
                };
                c.vouches(id, &o.binding, &new)
            }
            Some(_) => false,
        };
        if !check.is_some_and(holds) {
            return Err(match o.adds {
                None => LogError::Binding(o.seq),
                Some(_) => LogError::NotVouched(o.seq),
            });
        }
    }
    Ok(())
}

impl Directory {
    /// Verifies a log and remembers it. A longer continuation of a known log
    /// replaces it; an older copy changes nothing; a log that parts ways
    /// with the known one is refused as a [`LogError::Fork`].
    ///
    /// The answer is always the one [`replay`] gives, but entries identical,
    /// signature included, to ones this directory already accepted have
    /// only what outside accounts signed in them checked again: a
    /// continuation costs its new entries.
    pub fn accept(
        &mut self,
        log: &[Signed],
        checks: &[&dyn BindingCheck],
    ) -> Result<&State, LogError> {
        let first = log.first().ok_or(LogError::Empty)?;
        if log.len() > MAX_ENTRIES {
            return Err(LogError::TooLong);
        }
        let seals: Vec<Digest> = log.iter().map(seal_of).collect();
        let id = PrincipalId::from_genesis(&first.id(DOMAIN));
        // A copy no longer than what is known, and identical to it.
        if let Some(k) = self.known.get(&id).filter(|k| k.seals.starts_with(&seals)) {
            let shown = k.outside.iter().filter(|o| o.seq < log.len() as u64);
            recheck(&id, shown, checks)?;
            return Ok(&self.known[&id].state);
        }
        let (state, outside) = match self.known.get(&id) {
            Some(k) if seals.starts_with(&k.seals) => {
                recheck(&id, &k.outside, checks)?;
                let mut state = k.state.clone();
                let new = &log[k.seals.len()..];
                for signed in new {
                    state.step(signed, checks)?;
                }
                let mut outside = k.outside.clone();
                outside.extend(outside_of(new, k.state.bindings.clone()));
                (state, outside)
            }
            _ => (replay(log, checks)?, outside_of(log, BTreeMap::new())),
        };
        let shown: Vec<Digest> = log.iter().map(|e| e.id(DOMAIN)).collect();
        let newer = match self.known.get(&id) {
            None => true,
            Some(Known { ids: seen, .. }) => {
                let same = seen.iter().zip(&shown).take_while(|(a, b)| a == b).count();
                if same < seen.len() && same < shown.len() {
                    let by_recovery = signer_role(log, same) == Some(Role::Recovery);
                    return Err(LogError::Fork {
                        at: same as u64,
                        by_recovery,
                    });
                }
                shown.len() > seen.len()
            }
        };
        if newer {
            let ids = shown;
            let known = Known {
                ids,
                seals,
                outside,
                state,
            };
            self.known.insert(id.clone(), known);
            self.version += 1;
        }
        Ok(&self.known[&id].state)
    }

    /// Goes up by one every time an accepted log changes what the directory
    /// knows. Caches of verified grants compare it to notice key changes.
    pub fn version(&self) -> u64 {
        self.version
    }

    /// The last accepted state of an identity.
    pub fn state(&self, id: &PrincipalId) -> Option<&State> {
        self.known.get(id).map(|k| &k.state)
    }
}

impl KeyResolver for Directory {
    fn is_current_key(&self, principal: &PrincipalId, key: &PublicKey, _at: Timestamp) -> bool {
        self.state(principal)
            .is_some_and(|state| state.keys.contains_key(key))
    }
}

/// The role under which entry `i` of a verified log was signed.
fn signer_role(log: &[Signed], i: usize) -> Option<Role> {
    let before: Entry = from_cbor(log.get(i.checked_sub(1)?)?.payload()).ok()?;
    let signer = log.get(i)?.signer().fingerprint();
    committed_role(&before.next, &signer)
}
