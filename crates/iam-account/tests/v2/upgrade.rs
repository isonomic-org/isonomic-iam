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
    let refusal = LogError::Entry(0, EntryError::Change(ChangeError::NotUpgradeable));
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

        let upgrade = signed(Some([17; 20]));
        assert_eq!(
            log.push(upgrade.clone()).expect_err("upgrade refused"),
            refusal
        );
        assert_eq!(log, original);

        // A matching account, genesis and saved version do not prove past authority.
        let bytes = resaved(&log, |saved| saved.entries.push(upgrade));
        let mine = (log.account(), &log.id());
        assert_eq!(KeyLog::load(&bytes, mine), Err(LoadError::Log(refusal)));
        let prior = resaved(&log, |saved| {
            saved.v = SAVED_VERSION - 1;
            saved.entries.push(signed(Some([17; 20])));
        });
        assert_eq!(
            KeyLog::load(&prior, mine),
            Err(LoadError::Version(SAVED_VERSION - 1))
        );

        // The refusal consumed neither the rotation key nor the log position.
        log.push(signed(None)).expect("ordinary rotation");
        assert_eq!(log.entries().len(), 1);
        assert_eq!(log.id(), original.id());
    }
}
