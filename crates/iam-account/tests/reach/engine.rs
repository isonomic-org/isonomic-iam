// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The engine's own steps: each asks the gate first, then calls the
//! account method and touches the fake chain or email login.

use super::*;

impl Engine {
    pub(super) fn new(start: Start, reach: Reach) -> Self {
        let store: Arc<dyn KeyStore> = Arc::new(MemoryKeyStore::new());
        let mut labels = 0;
        let (log, device, rotation) = identity(&store, &mut labels);
        let mut e = Engine {
            reach: OFF,
            account: Account::local(log.id().clone()),
            log,
            network: Network::Live,
            last: None,
            chain: Chain::default(),
            login: EmailLogin::default(),
            store,
            labels,
            device,
            rotation,
            managed: None,
            wallet: EthKey::generate(),
            admissions: Vec::new(),
            signed_out_of: None,
            closed: false,
            seen: Shown::new(),
        };
        match start {
            Start::Local => {}
            Start::EmailAccount => e.run(Path::SignInWithEmail).expect("email account"),
            Start::WalletAccount => e.run(Path::ConnectWallet).expect("wallet account"),
        }
        // The account was made before the test begins.
        e.chain = Chain::default();
        e.login = EmailLogin::default();
        e.seen = Shown::caught_up(&e.log);
        e.reach = reach;
        e
    }

    pub(super) fn key(&mut self, name: &str) -> StoredKey {
        self.labels += 1;
        key(&self.store, &format!("{name}-{}", self.labels))
    }

    pub(super) fn at(&self) -> u64 {
        self.log.state().at + 10
    }

    pub(super) fn snapshot(&self) -> Snapshot {
        Snapshot {
            account: self.account.clone(),
            state: self.log.state().clone(),
            last: self.last,
            admissions: self.admissions.clone(),
            signed_out: self.signed_out_of.is_some(),
            closed: self.closed,
        }
    }

    pub(super) fn status(&self) -> Option<ChainStatus> {
        self.account
            .chain_status_with(self.network, self.last, self.reach)
    }

    /// The anchor of the head this computer holds.
    pub(super) fn head_anchor(&self) -> Option<Anchor> {
        let state = self.log.state();
        Some(Anchor {
            position: state.seq,
            head: state.head,
        })
    }

    /// The current commitments without this computer's rotation key, plus
    /// `extra`.
    pub(super) fn next_with(&self, extra: &[Commitment]) -> Vec<Commitment> {
        let signer = fp(&self.rotation);
        let kept = self.log.state().next.iter().filter(|c| c.key != signer);
        kept.chain(extra).copied().collect()
    }

    /// An entry signed by this computer's rotation key, which is replaced.
    /// Nothing is kept until [`Engine::keep`].
    pub(super) fn draft(&mut self, ops: Vec<Op>) -> Result<Draft, AccountError> {
        let fresh = self.key("rotation");
        let next = self.next_with(&[Commitment::device(&fresh.public_key())]);
        let mut log = self.log.clone();
        let at = self.at();
        log.append(ops, next, at, &self.rotation, CHECKS)
            .map_err(AccountError::Log)?;
        Ok(Draft {
            log,
            rotation: Some(fresh),
        })
    }

    pub(super) fn unchanged(&self) -> Draft {
        Draft {
            log: self.log.clone(),
            rotation: None,
        }
    }

    pub(super) fn keep(&mut self, draft: Draft) {
        self.log = draft.log;
        if let Some(rotation) = draft.rotation {
            self.rotation = rotation;
        }
    }

    pub(super) fn with_binding(&mut self) -> Result<Draft, AccountError> {
        if id_eth::bound_address(self.log.state()).is_some() {
            return Ok(self.unchanged());
        }
        let binding = self.wallet.bind(self.log.id());
        self.draft(vec![Op::Bind(binding)])
    }

    pub(super) fn without_binding(&mut self) -> Result<Draft, AccountError> {
        if id_eth::bound_address(self.log.state()).is_none() {
            return Ok(self.unchanged());
        }
        self.draft(vec![Op::Unbind(id_eth::SCHEME.to_string())])
    }

    /// A change made on this computer alone, such as replacing its next
    /// rotation key. It needs no network, so no step gates it.
    pub(super) fn write_here(&mut self) {
        let draft = self.draft(Vec::new()).expect("entry");
        self.keep(draft);
    }

    /// The computers to show [`NEW_COMPUTER_NOTICE`] for, once each.
    pub(super) fn notices(&mut self) -> Vec<(&'static str, Join)> {
        self.seen
            .news(&self.log, &self.device.public_key())
            .into_iter()
            .map(|d| (NEW_COMPUTER_NOTICE, d))
            .collect()
    }

    /// One engine path. The gate comes first: a paused check is skipped
    /// quietly, and a person's step is refused before anything is sent.
    pub(super) fn run(&mut self, path: Path) -> Result<(), AccountError> {
        match self.reach.gate(path.step()) {
            Gate::Go => {}
            Gate::Paused => return Ok(()),
            Gate::TurnOffFirst => return Err(AccountError::OnlyThisDevice),
        }
        match path {
            Path::ChainCheck => self.check(),
            Path::SignInWithEmail => {
                let next = self.account.sign_in_with_email(email(EMAIL))?;
                let (m, own) = (self.key("managed"), self.key("rotation"));
                let commitments =
                    self.next_with(&[Commitment::device(&own.public_key()), managed(fp(&m))]);
                let mut log = self.log.clone();
                let at = self.at();
                commit_managed_entry(&mut log, fp(&m), commitments, at, &self.rotation, CHECKS)?;
                self.login.calls.push("sign in with email");
                self.keep(Draft {
                    log,
                    rotation: Some(own),
                });
                self.managed = Some(m);
                self.account = next;
            }
            Path::ConnectWallet => {
                let draft = self.with_binding()?;
                let next = self.account.connect_wallet(draft.log.state())?;
                self.keep(draft);
                self.account = next;
            }
            Path::JoinWithEmailCode => {
                let admission = self.account.admit(JoinWay::EmailCode)?;
                self.login.calls.push("join with email code");
                self.admissions.push(admission);
            }
            Path::JoinWithKit => {
                let admission = self.account.admit(JoinWay::RecoveryKit)?;
                self.admissions.push(admission);
            }
            Path::Approve => {
                let admission = self.account.admit(JoinWay::Approval)?;
                self.admissions.push(admission);
            }
            Path::SignOut => {
                self.account
                    .sign_out_guard(devices(&self.log).len(), true)?;
                let mut log = self.log.clone();
                let next = self.next_with(&[]);
                let at = self.at();
                let keys = iam_account::SignOutKeys {
                    device: &self.device,
                    rotation: &self.rotation,
                    managed: self.managed.as_ref().map(fp),
                };
                sign_out_entry(&mut log, &self.account, keys, next, at, CHECKS)?;
                if self.account.methods().email.is_some() {
                    self.login.calls.push("sign out");
                }
                self.signed_out_of = Some(log);
                // Back to a local identity of its own.
                let (log, device, rotation) = identity(&self.store, &mut self.labels);
                self.account = Account::local(log.id().clone());
                self.log = log;
                self.device = device;
                self.rotation = rotation;
                self.managed = None;
            }
            Path::LinkWallet => {
                let draft = self.with_binding()?;
                let next = self.account.link_wallet(draft.log.state())?;
                self.keep(draft);
                self.account = next;
            }
            Path::UnlinkWallet => {
                let draft = self.without_binding()?;
                let next = self.account.unlink_wallet(draft.log.state())?;
                self.keep(draft);
                self.account = next;
            }
            Path::AddEmail => {
                let next = self.account.add_email(email(EMAIL))?;
                self.login.calls.push("add email");
                self.account = next;
            }
            Path::ChangeEmail => {
                let next = self.account.change_email(email(NEW_EMAIL))?;
                self.login.calls.push("change email");
                self.account = next;
            }
            Path::RemoveEmail => {
                let next = self.account.remove_email()?;
                self.login.calls.push("remove email");
                self.account = next;
            }
            Path::SetStrict => {
                let next = self
                    .account
                    .with_strict_sign_in(!self.account.strict_sign_in())?;
                self.login.calls.push("set strict");
                self.account = next;
            }
            Path::Close => {
                // The crate has no change of its own for closing; the engine
                // keeps the fact.
                if !self.account.kind().is_account() {
                    return Err(AccountError::NotSignedIn);
                }
                if self.account.methods().email.is_some() {
                    self.login.calls.push("close account");
                }
                self.closed = true;
            }
        }
        Ok(())
    }

    /// The background check: one chain read, newer entries taken in when
    /// this computer is behind, and the answer kept for the account page.
    /// A local identity and a network not yet live have nothing to check.
    pub(super) fn check(&mut self) {
        if !self.account.kind().is_account() || self.network == Network::NotLive {
            return;
        }
        let anchor = self.chain.read();
        if let Some(published) = &self.chain.published {
            let behind = matches!(
                anchor_status(&self.log, anchor),
                AnchorStatus::Behind { .. }
            );
            if behind && continues(published, &self.log) {
                self.log = Log::open(published.entries().to_vec(), CHECKS).expect("verified");
            }
        }
        self.last = Some(anchor_status(&self.log, anchor));
    }
}
