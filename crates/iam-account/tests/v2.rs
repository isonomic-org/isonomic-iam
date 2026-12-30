// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! An account in version 2 of the format, as a computer holds it.
#![cfg(feature = "format-v2")]

use iam_account::v2::{
    KeyLog, LoadError, Newcomer, SignIn, Signs, StepError, Waiting, SAVED_VERSION,
};
use id_core::{from_cbor, to_cbor, KeyAlg, PublicKey};
use id_eth::admission::{Admission, Commit, Contract, GenesisRecord, Key, Kind};
use id_eth::change::is_signed_by_key;
use id_eth::log::{Account, ChainView, Entry, Genesis, LogError, Proof, Seen};
use id_eth::{keccak256, EthKey};
use p256::ecdsa::signature::hazmat::PrehashSigner;
use p256::ecdsa::{Signature, SigningKey};
use serde::{Deserialize, Serialize};

const ADMISSIONS: Contract = Contract {
    chain_id: 4242,
    address: [9; 20],
};

/// A key made from a seed, which signs typed data.
struct Seeded(SigningKey);

impl Seeded {
    fn new(seed: u8) -> Self {
        Seeded(SigningKey::from_slice(&[seed; 32]).expect("a key"))
    }

    fn id(&self) -> [u8; 32] {
        Key::Public(self.public_key()).id()
    }

    /// Its encryption key: 0x02, then a P-256 point.
    fn encryption(&self) -> Vec<u8> {
        let point = Seeded::new(self.0.to_bytes()[0] ^ 0x80).public_key().bytes;
        [&[0x02][..], &point].concat()
    }
}

impl Signs for Seeded {
    fn public_key(&self) -> PublicKey {
        let point = self.0.verifying_key().to_encoded_point(false);
        PublicKey::new(KeyAlg::P256, point.as_bytes().to_vec()).expect("a P-256 key")
    }

    fn sign_typed(&self, separator: &[u8; 32], hash: &[u8; 32]) -> Result<Vec<u8>, id_core::Error> {
        let digest = keccak256(&[b"\x19\x01", separator, hash]);
        let signature: Signature = self.0.sign_prehash(&digest).expect("a signature");
        Ok(signature
            .normalize_s()
            .unwrap_or(signature)
            .to_bytes()
            .to_vec())
    }
}

fn device(computer: &Seeded, rotation: &Seeded) -> Commit {
    Commit::Device {
        fingerprint: rotation.id(),
        device: computer.id(),
    }
}

/// An account that the computer `1` opened, with its rotation key `101`
/// and the login `login`.
fn opened(login: Commit, contract: Contract, at_wallet: bool) -> KeyLog {
    let first = Seeded::new(1);
    let record = GenesisRecord {
        kind: Kind::Person,
        signer: Key::Public(first.public_key()),
        next: vec![device(&first, &Seeded::new(101)), login],
        nonce: [3; 16],
    };
    let account = Account {
        contract,
        at_wallet,
        admissions: ADMISSIONS,
    };
    KeyLog::open(record, account, (&first, first.encryption())).expect("opened")
}

fn wallets(wallet: &EthKey) -> KeyLog {
    let contract = Contract {
        chain_id: 4242,
        address: wallet.address(),
    };
    opened(
        Commit::Login(Key::Wallet(wallet.address()).id()),
        contract,
        true,
    )
}

fn admission(
    log: &KeyLog,
    wallet: &EthKey,
    computer: &Seeded,
    key: Vec<u8>,
) -> (Admission, Vec<u8>) {
    let admission = Admission {
        account: wallet.address(),
        wallet: wallet.address(),
        genesis: log.read(&()).expect("read").replayed.state.keys.genesis(),
        device_key: computer.public_key(),
        encryption_key: key,
        sequence: 0,
        deadline: 1 << 40,
    };
    let signature = wallet.sign_admission(&admission, &ADMISSIONS);
    (admission, signature)
}

fn newcomer(computer: &Seeded, rotation: u8) -> Newcomer {
    Newcomer {
        device_key: computer.public_key(),
        encryption_key: computer.encryption(),
        rotation: Seeded::new(rotation).id(),
        at: 1_000,
    }
}

/// The trust of each computer, by ID.
fn trust(log: &KeyLog, chain: &ChainView) -> Vec<([u8; 32], bool)> {
    let view = log.read(chain).expect("read");
    view.computers.iter().map(|c| (c.id, c.trusted)).collect()
}

/// The chain as it holds every entry of `log`.
fn took_all(log: &KeyLog) -> ChainView {
    let contract = &log.account().contract;
    let genesis = log.read(&()).expect("read").replayed.state.keys.genesis();
    let mut chain = ChainView {
        head: (0, genesis),
        ..ChainView::default()
    };
    for entry in log.entries() {
        chain.head = (entry.body.position, entry.body.head(contract));
        let seen = Seen {
            carried_out: true,
            ..Seen::default()
        };
        chain.seen.insert(chain.head.1, seen);
    }
    chain
}

#[test]
fn a_computer_the_wallet_admits_joins_and_is_trusted_once_the_chain_says() {
    let wallet = EthKey::from_seed(&[7; 32]);
    let mut log = wallets(&wallet);
    let view = log.read(&()).expect("read");
    assert_eq!(view.sign_in, Some(SignIn::Wallet(wallet.address())));
    assert_eq!(view.sign_in_after, None);
    let (one, two) = (Seeded::new(1), Seeded::new(2));
    assert_eq!(trust(&log, &took_all(&log)), [(one.id(), true)]);

    let admitted = admission(&log, &wallet, &two, two.encryption());
    let entry = log
        .join(admitted.clone(), &newcomer(&two, 102), &two)
        .expect("an entry");
    // A computer in the account approves, but it is the chain's word that
    // counts.
    // Not by itself, nor by a key that is no computer's.
    for by in [&two, &Seeded::new(9)] {
        let refused = log.approve(entry.clone(), by);
        assert!(matches!(refused, Err(StepError::Log(_))), "{refused:?}");
    }
    let entry = log.approve(entry, &one).expect("approved");
    log.push(entry).expect("taken");
    let mut expected = vec![(one.id(), true), (two.id(), false)];
    expected.sort_unstable();
    let offline = log.read(&()).expect("read");
    let offline: Vec<_> = offline
        .computers
        .iter()
        .map(|c| (c.id, c.trusted))
        .collect();
    assert_eq!(offline, expected);
    let on_chain = trust(&log, &took_all(&log));
    assert!(on_chain.iter().all(|(_, trusted)| *trusted));

    // Not for another encryption key, nor for a computer already in.
    let other = admission(&log, &wallet, &two, one.encryption());
    let refused = log.join(other, &newcomer(&two, 102), &two);
    assert_eq!(refused, Err(StepError::NotThisJoin));
    let again = log.join(admitted, &newcomer(&two, 103), &two);
    assert_eq!(again, Err(StepError::NotInAccount));
}

#[test]
fn a_computer_signs_out_by_its_rotation_key() {
    let wallet = EthKey::from_seed(&[7; 32]);
    let mut log = wallets(&wallet);
    let two = Seeded::new(2);
    let admitted = admission(&log, &wallet, &two, two.encryption());
    let entry = log
        .join(admitted, &newcomer(&two, 102), &two)
        .expect("an entry");
    log.push(entry).expect("taken");
    let wrong = log.sign_out(&two.id(), &Seeded::new(103), 2_000);
    assert!(matches!(wrong, Err(StepError::Log(LogError::Entry(1, _)))));
    let entry = log
        .sign_out(&two.id(), &Seeded::new(102), 2_000)
        .expect("an entry");
    log.push(entry).expect("taken");
    let left = trust(&log, &took_all(&log));
    assert_eq!(left, [(Seeded::new(1).id(), true)]);
    let gone = log.sign_out(&two.id(), &Seeded::new(102), 3_000);
    assert_eq!(gone, Err(StepError::NotInAccount));
}

#[test]
fn dropping_a_closed_entry_drops_what_rests_on_it() {
    let wallet = EthKey::from_seed(&[7; 32]);
    let mut log = wallets(&wallet);
    let two = Seeded::new(2);
    let admitted = admission(&log, &wallet, &two, two.encryption());
    let entry = log.join(admitted, &newcomer(&two, 102), &two);
    log.push(entry.expect("an entry")).expect("taken");
    let entry = log.sign_out(&two.id(), &Seeded::new(102), 2_000);
    log.push(entry.expect("an entry")).expect("taken");
    let contract = log.account().contract;
    let heads: Vec<_> = log
        .entries()
        .iter()
        .map(|e| e.body.head(&contract))
        .collect();
    let genesis = log.read(&()).expect("read").replayed.state.keys.genesis();
    let mut chain = ChainView {
        head: (0, genesis),
        ..ChainView::default()
    };
    let closing = Seen {
        closed: true,
        ..Seen::default()
    };
    chain.seen.insert(heads[0], closing);
    // Where the chain took what rests on it, nothing is dropped.
    let mut took = chain.clone();
    took.seen.insert(heads[1], Seen::default());
    assert_eq!(log.clone().drop_closed(&took), Ok(0));
    // Where it closed that too, or never saw it, both go.
    let mut both = chain.clone();
    both.seen.insert(heads[1], closing);
    assert_eq!(log.clone().drop_closed(&both), Ok(2));
    assert_eq!(log.drop_closed(&chain), Ok(2));
    assert_eq!(log.entries(), []);
}

const LOGIN: u8 = 50;
const NEXT_LOGIN: u8 = 51;

/// A person's account with the email login `50`.
fn emails() -> KeyLog {
    let contract = Contract {
        chain_id: 4242,
        address: [6; 20],
    };
    opened(Commit::Login(Seeded::new(LOGIN).id()), contract, false)
}

/// What the email login asks for to add the computer `2`, with the
/// approval of `approver`, and what that computer makes of it.
fn asked_for_two(log: &KeyLog, approver: Option<u8>) -> (Newcomer, Entry) {
    let joins = newcomer(&Seeded::new(2), 102);
    let next = Seeded::new(NEXT_LOGIN).id();
    let approval = approver.map(|seed| {
        let by = Seeded::new(seed);
        log.approve_join(&joins, next, (0, 1 << 40), &by)
            .expect("approved")
    });
    let login: &dyn Signs = &Seeded::new(LOGIN);
    let granted = log.grant(&joins, (login, next), (0, 1 << 40), approval);
    let entry = log.asked(&joins, next, granted.expect("granted"));
    (joins, entry.expect("an entry"))
}

#[test]
fn the_email_login_asks_to_add_a_computer_which_waits() {
    let mut log = emails();
    let view = log.read(&()).expect("read");
    let login = Seeded::new(LOGIN).id();
    assert_eq!(view.sign_in, Some(SignIn::Login(login)));
    let (two, entry) = asked_for_two(&log, None);
    log.push(entry).expect("taken");
    // Until the chain carried it out, the person signs in as before and
    // the new computer reads nothing.
    let view = log.read(&()).expect("read");
    assert_eq!(view.sign_in, Some(SignIn::Login(login)));
    let next = Seeded::new(NEXT_LOGIN).id();
    assert_eq!(view.sign_in_after, Some(Some(SignIn::Login(next))));
    let waiting = view.computers.iter().find(|c| c.id == two.id());
    assert_eq!(waiting.map(|c| c.trusted), Some(false));
    // It shows as waiting, for the other computers to object to.
    let joins: Vec<_> = view.waiting.iter().map(|w| (w.index, w.joins)).collect();
    assert_eq!(joins, [(0, Some(two.id()))]);
    assert!(trust(&log, &took_all(&log)).iter().all(|(_, t)| *t));
    let done = log.read(&took_all(&log)).expect("read");
    assert_eq!(done.waiting, []);
}

#[test]
fn only_the_login_asks_and_only_for_the_computer_that_joins() {
    let log = emails();
    let joins = newcomer(&Seeded::new(2), 102);
    let next = Seeded::new(NEXT_LOGIN).id();
    let other: &dyn Signs = &Seeded::new(52);
    let refused = log.grant(&joins, (other, next), (0, 1 << 40), None);
    assert_eq!(refused, Err(StepError::NotThisJoin));
    let login: &dyn Signs = &Seeded::new(LOGIN);
    // Nor at once on a stranger's approval.
    let stranger = Seeded::new(9);
    let approval = log.approve_join(&joins, next, (0, 1 << 40), &stranger);
    let forged = log.grant(&joins, (login, next), (0, 1 << 40), approval.ok());
    assert!(matches!(forged, Err(StepError::Log(_))), "{forged:?}");
    let request = log.grant(&joins, (login, next), (0, 1 << 40), None);
    let request = request.expect("granted");
    let three = newcomer(&Seeded::new(3), 103);
    let not_three = log.asked(&three, next, request.clone());
    assert_eq!(not_three, Err(StepError::NotThisJoin));
    // Read as handing the login on to another key, it is not what the
    // login signed.
    let elsewhere = log.asked(&joins, Seeded::new(53).id(), request);
    assert!(matches!(elsewhere, Err(StepError::Log(_))), "{elsewhere:?}");
}

#[test]
fn a_computer_approves_what_the_login_asks_for_at_once() {
    let mut log = emails();
    let (_, entry) = asked_for_two(&log, Some(1));
    log.push(entry).expect("taken");
    let view = log.read(&()).expect("read");
    assert_eq!(view.replayed.state.keys.head().0, 1);
    // Approved, it does not wait.
    assert_eq!(view.waiting, []);
}

/// The chain where it was before `log`'s first entry, which it holds
/// open as the request `counter`.
fn holds_open(log: &KeyLog, counter: u64) -> ChainView {
    let contract = &log.account().contract;
    let genesis = log.read(&()).expect("read").replayed.state.keys.genesis();
    let change = log.entries()[0].body.change(contract);
    ChainView {
        head: (0, genesis),
        open: Some((counter, change.digest(contract))),
        ..ChainView::default()
    }
}

#[test]
fn a_computer_objects_to_what_the_login_asks_for() {
    let mut log = emails();
    let (_, entry) = asked_for_two(&log, None);
    // It waits, so there is nothing to approve, but a computer may object.
    let one = Seeded::new(1);
    let nothing = log.approve(entry.clone(), &one);
    assert_eq!(nothing, Err(StepError::NothingToApprove));
    log.push(entry).expect("taken");
    let chain = holds_open(&log, 0);
    let view = log.read(&chain).expect("read");
    let waits = &view.waiting[0];
    let (objection, signature) = log.object(waits, &chain, &one).expect("objected");
    assert_eq!(objection.counter, 0);
    let digest = objection.digest(&log.account().contract);
    assert!(is_signed_by_key(&digest, &one.public_key(), &signature));
    // Read offline it is not known to be open, and once the chain closed
    // it, it is not: there is nothing to object to.
    let offline = log.read(&()).expect("read").waiting;
    assert_eq!(offline[0].open, None);
    let refused = log.object(&offline[0], &chain, &one);
    assert_eq!(refused, Err(StepError::NothingToApprove));
    // A request is open only under its own number.
    let other = log.read(&holds_open(&log, 5)).expect("read").waiting;
    assert_eq!(other[0].open, None);
    // Once the chain says it closed it, it waits no more; until then it
    // stays listed, also where the reader did not give the open request.
    let mut closed = ChainView {
        open: None,
        ..chain
    };
    let head = log.entries()[0].body.head(&log.account().contract);
    closed.seen.insert(head, Seen::default());
    assert_eq!(log.read(&closed).expect("read").waiting.len(), 1);
    let closing = Seen {
        closed: true,
        ..Seen::default()
    };
    closed.seen.insert(head, closing);
    assert_eq!(log.read(&closed).expect("read").waiting, []);
    let refused = log.object(waits, &closed, &one);
    assert_eq!(refused, Err(StepError::NothingToApprove));
    // Its keys stay at the log's end until the log drops it.
    let before = log.read(&closed).expect("read").computers.len();
    assert_eq!(log.drop_closed(&()), Ok(0));
    assert_eq!(log.drop_closed(&closed), Ok(1));
    assert_eq!(log.entries(), []);
    let after = log.read(&closed).expect("read");
    assert!(after.computers.len() < before, "{before} {after:?}");
    assert_eq!(after.sign_in_after, None);
    assert_eq!(log.drop_closed(&closed), Ok(0));
}

#[test]
fn an_admission_no_computer_approved_waits_and_takes_a_request_number() {
    let wallet = EthKey::from_seed(&[7; 32]);
    let mut log = wallets(&wallet);
    let two = Seeded::new(2);
    let admitted = admission(&log, &wallet, &two, two.encryption());
    let entry = log.join(admitted, &newcomer(&two, 102), &two);
    log.push(entry.expect("an entry")).expect("taken");
    assert_eq!(
        log.read(&())
            .expect("read")
            .replayed
            .state
            .keys
            .next_request(),
        1
    );
    // The chain holds it open under the number it gave it.
    let chain = holds_open(&log, 3);
    let view = log.read(&chain).expect("read");
    let waiting: Vec<_> = view.waiting.iter().map(|w| (w.open, w.joins)).collect();
    assert_eq!(waiting, [(Some(3), Some(two.id()))]);
    let one = Seeded::new(1);
    let waits = &view.waiting[0];
    let (objection, _) = log.object(waits, &chain, &one).expect("objected");
    assert_eq!(objection.counter, 3);
    // Not under another number.
    let wrong = Waiting {
        open: Some(4),
        ..waits.clone()
    };
    let refused = log.object(&wrong, &chain, &one);
    assert_eq!(refused, Err(StepError::NothingToApprove));
}

/// The shape of saved bytes, to make bytes the log would never save.
#[derive(Serialize, Deserialize)]
struct Saved {
    v: u64,
    genesis: Genesis,
    account: Account,
    entries: Vec<Entry>,
}

fn resaved(log: &KeyLog, change: impl FnOnce(&mut Saved)) -> Vec<u8> {
    let mut saved = Saved {
        v: SAVED_VERSION,
        genesis: log.genesis().clone(),
        account: *log.account(),
        entries: log.entries().to_vec(),
    };
    change(&mut saved);
    to_cbor(&saved).expect("encoded")
}

/// A log with a request in it, and what names its account.
fn requested() -> KeyLog {
    let mut log = emails();
    let (_, entry) = asked_for_two(&log, None);
    log.push(entry).expect("taken");
    log
}

#[test]
fn a_saved_log_reads_back_the_same() {
    let log = requested();
    let bytes = log.save().expect("saved");
    let mine = (log.account(), &log.id());
    assert_eq!(KeyLog::load(&bytes, mine).expect("loaded"), log);
    assert!(from_cbor::<Saved>(&bytes).is_ok());
    assert_eq!(resaved(&log, |_| ()), bytes);
}

#[test]
fn saved_bytes_are_checked_as_a_log() {
    let log = requested();
    let mine = (log.account(), &log.id());
    let later = resaved(&log, |s| s.v = SAVED_VERSION + 1);
    let later = KeyLog::load(&later, mine);
    assert_eq!(later, Err(LoadError::Version(SAVED_VERSION + 1)));
    let forged = resaved(&log, |s| {
        if let Proof::Request(request) = &mut s.entries[0].proof {
            request.signature[0] ^= 1;
        }
    });
    assert!(matches!(
        KeyLog::load(&forged, mine),
        Err(LoadError::Log(_))
    ));
    assert_eq!(KeyLog::load(b"not a log", mine), Err(LoadError::Malformed));
}

#[test]
fn a_saved_log_of_another_account_is_refused() {
    let log = requested();
    let bytes = log.save().expect("saved");
    let mine = (log.account(), &log.id());
    // Another account's log, valid on its own, in place of this one's.
    let theirs = wallets(&EthKey::from_seed(&[7; 32]));
    let swapped = theirs.save().expect("saved");
    assert_eq!(KeyLog::load(&swapped, mine), Err(LoadError::OtherAccount));
    // The same contract, but another genesis.
    let other = (log.account(), &theirs.id());
    assert_eq!(KeyLog::load(&bytes, other), Err(LoadError::OtherAccount));
}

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
