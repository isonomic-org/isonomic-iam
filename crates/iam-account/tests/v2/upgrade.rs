// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;

#[test]
fn signed_upgrades_cannot_enter_or_restore_a_key_log() {
    use id_eth::change::{DOMAIN_NAME, DOMAIN_VERSION};
    use id_eth::keys::ChangeError;
    use id_eth::log::{Body, EntryError, Signature as Rotation};

    let contract = Contract {
        chain_id: 4242,
        address: [6; 20],
    };
    let recovery = Seeded::new(90);
    let original = opened(Commit::Recovery(recovery.id()), contract, false);

    for (slot, signer, replacement) in [
        (
            0,
            Seeded::new(101),
            device(&Seeded::new(1), &Seeded::new(102)),
        ),
        (1, recovery, Commit::Recovery(Seeded::new(91).id())),
    ] {
        let mut log = original.clone();
        let record = &original.genesis().record;
        let mut next = record.next.clone();
        next[slot] = replacement;
        let signed = |new_implementation| {
            let body = Body {
                position: 1,
                prev: original.id(),
                at: 1000,
                signers: vec![record.signer.clone()],
                next: next.clone(),
                encryption: Vec::new(),
                new_implementation,
            };
            let change = body.change(&contract);
            let signature = signer
                .sign_typed(
                    &contract.separator(DOMAIN_NAME, DOMAIN_VERSION),
                    &change.struct_hash(),
                )
                .expect("signed");
            Entry {
                body,
                proof: Proof::Rotation(Rotation {
                    key: signer.public_key(),
                    signature,
                }),
            }
        };

        let error = if slot == 1 {
            ChangeError::NotUpgradeable
        } else {
            ChangeError::DeviceLimit
        };
        let refusal = LogError::Entry(0, EntryError::Change(error));
        let upgrade = signed(Some([17; 20]));
        assert_eq!(
            log.push(upgrade.clone()).expect_err("upgrade refused"),
            refusal
        );
        assert_eq!(log, original);

        // A matching account, genesis and saved version do not prove past authority.
        let bytes = resaved(&log, |saved| saved.entries.push(upgrade.clone()));
        let mine = (log.account(), &log.id());
        let refused = KeyLog::load(&bytes, mine).expect_err("no upgrade fallback");
        assert_eq!(refused, LoadError::Log(refusal));
        assert_eq!(refused.unverifiable_history(), slot == 1);
        assert_eq!(
            KeyLog::load(&bytes, (log.account(), &[9; 32])),
            Err(LoadError::OtherAccount)
        );

        let mut corrupt = upgrade;
        if let Proof::Rotation(by) = &mut corrupt.proof {
            by.signature[0] ^= 1;
        }
        let bad = resaved(&log, |saved| saved.entries.push(corrupt));
        let invalid = KeyLog::load(&bad, mine).expect_err("invalid signature");
        assert_eq!(
            invalid,
            LoadError::Log(LogError::Entry(
                0,
                EntryError::Change(ChangeError::NotSigned)
            ))
        );
        assert!(!invalid.unverifiable_history());
        let malformed = KeyLog::load(&bytes[..bytes.len() - 1], mine).expect_err("truncated");
        assert_eq!(malformed, LoadError::Malformed);
        assert!(!malformed.unverifiable_history());
        let prior = resaved(&log, |saved| {
            saved.v = SAVED_VERSION - 1;
            saved.entries.push(signed(Some([17; 20])));
        });
        let unsupported = KeyLog::load(&prior, mine).expect_err("unsupported version");
        assert_eq!(unsupported, LoadError::Version(SAVED_VERSION - 1));
        assert!(unsupported.unverifiable_history());
        assert!(unsupported.to_string().contains("read-only"));

        // The refusal consumed neither the rotation key nor the log position.
        let ordinary = signed(None);
        let mut zero = ordinary.clone();
        zero.body.new_implementation = Some([0; 20]);
        assert_eq!(ordinary.body.head(&contract), zero.body.head(&contract));
        assert_eq!(
            ordinary.body.change(&contract).digest(&contract),
            zero.body.change(&contract).digest(&contract)
        );
        let mut explicit = log.clone();
        explicit
            .push(zero)
            .expect("same signature and zero address");
        log.push(ordinary).expect("ordinary rotation");
        assert_eq!(
            log.read(&()).expect("ordinary").replayed,
            explicit.read(&()).expect("zero").replayed
        );
        let saved = explicit.save().expect("saved");
        assert_ne!(saved, log.save().expect("saved"));
        let loaded =
            KeyLog::load(&saved, (original.account(), &original.id())).expect("explicit zero");
        assert_eq!(loaded, explicit);
        assert_eq!(loaded.save().expect("round trip"), saved);
        assert_eq!(log.entries().len(), 1);
        assert_eq!(log.id(), original.id());
    }
}
