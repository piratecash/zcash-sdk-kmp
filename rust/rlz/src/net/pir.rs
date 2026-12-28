//! The private lookup setting, what it still lets the wallet ask in public, how a failed lookup
//! is reported, and the records of single Ironwood actions.

use std::collections::HashMap;
use std::mem;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use anyhow::{ensure, Context as _, Result};
use futures::{pin_mut, StreamExt as _};
use hyper::Method;
use orchard::{
    keys::{Diversifier, IncomingViewingKey, OutgoingViewingKey, PreparedIncomingViewingKey},
    note::{AssetBase, ExtractedNoteCommitment, NoteVersion, Nullifier, RandomSeed, Rho},
    note_encryption::{CompactAction, IronwoodDomain, IronwoodNoteEncryption},
    value::{NoteValue, ValueCommitment},
    Address, Note,
};
use tokio::runtime::Handle;
use tokio::sync::OnceCell;
use tokio_util::sync::CancellationToken;
use zakura_pir_client::enhance::{
    transport::{
        Client as EnhanceClient, Method as PirMethod, PendingClient, Request, ResponseBody,
        Transport, MAX_SESSION_BYTES,
    },
    AcceptedAnchor, ClientError, ClientResourceLimits, EnhanceRecord, GenerationAcceptance,
};
use zakura_pir_protocol::endpoint::Endpoint;
use zcash_note_encryption::{
    note_bytes::NoteBytesData, try_note_decryption, try_output_recovery_with_ovk, Domain as _,
    EphemeralKeyBytes, ShieldedOutput,
};
use zcash_protocol::consensus::{NetworkUpgrade, Parameters as _};

use crate::api::coin::{Coin, Network};
use crate::lwd::CompactOrchardAction;
use crate::net::http::{HttpReply, Route, RouteError};
use crate::sync::get_tree_state;
use crate::Client;

pub const DEFAULT_SERVER: &str = "https://rpc.fastz.cash";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PirMode {
    /// The wallet's own server is asked by address and transaction id.
    #[default]
    Off,
    /// Privately; publicly only what no private lookup covers.
    WhenPossible,
    /// Privately or not at all.
    Always,
}

/// Every change of any wallet's setting gets its own number, so leave given under one setting
/// never fits another.
static LAST_GENERATION: AtomicU64 = AtomicU64::new(0);

/// Copies of one wallet share `current`: a change made through one of them ends every leave given
/// and every lookup running under the others.
#[derive(Clone, Debug)]
pub struct PrivateLookup {
    mode: PirMode,
    server: String,
    generation: u64,
    /// Cancelled once the setting has changed.
    replaced: CancellationToken,
    current: Arc<Mutex<CancellationToken>>,
}

impl Default for PrivateLookup {
    fn default() -> Self {
        let replaced = CancellationToken::new();
        Self {
            mode: PirMode::default(),
            server: String::new(),
            generation: 0,
            current: Arc::new(Mutex::new(replaced.clone())),
            replaced,
        }
    }
}

/// The user's leave to look addresses up in public during one sync, for the setting it was given under.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublicLookupConsent(pub u64);

impl PrivateLookup {
    pub(crate) fn changed(&self, network: &Network, mode: PirMode, server: &str) -> Result<Self> {
        if mode != PirMode::Off {
            check_server_url(server)?;
        }
        let changed = Self {
            mode,
            server: server.to_string(),
            ..self.clone()
        };
        changed.check_network(network)?;
        let replaced = CancellationToken::new();
        let mut current = self.current.lock().unwrap_or_else(PoisonError::into_inner);
        mem::replace(&mut *current, replaced.clone()).cancel();
        Ok(Self {
            generation: LAST_GENERATION.fetch_add(1, Ordering::SeqCst) + 1,
            replaced,
            ..changed
        })
    }

    pub(crate) fn check_network(&self, network: &Network) -> Result<()> {
        ensure!(
            self.mode == PirMode::Off || matches!(network, Network::Main),
            "private lookup is available on Mainnet only"
        );
        Ok(())
    }

    pub fn mode(&self) -> PirMode {
        self.mode
    }

    pub(crate) fn server(&self) -> &str {
        &self.server
    }

    /// Ends when the setting changes through any copy.
    pub(crate) fn replaced(&self) -> &CancellationToken {
        &self.replaced
    }

    /// `None` where the user has nothing to agree to: lookups are public already, or never may be.
    pub fn consent(&self) -> Option<PublicLookupConsent> {
        (self.mode == PirMode::WhenPossible).then_some(PublicLookupConsent(self.generation))
    }

    pub(crate) fn address_query(
        &self,
        consent: Option<PublicLookupConsent>,
    ) -> Option<PublicAddressQuery> {
        let agreed = consent.is_some() && consent == self.consent();
        (self.mode == PirMode::Off || agreed).then(|| PublicAddressQuery(self.leave()))
    }

    pub(crate) fn tx_query(&self) -> Option<PublicTxQuery> {
        (self.mode == PirMode::Off).then(|| PublicTxQuery(self.leave()))
    }

    /// For the transactions no private lookup covers.
    pub(crate) fn uncovered_tx_query(&self) -> Option<PublicTxQuery> {
        (self.mode != PirMode::Always).then(|| PublicTxQuery(self.leave()))
    }

    /// For the one transaction the user agreed to show the wallet's server.
    pub(crate) fn agreed_tx_query(&self) -> PublicTxQuery {
        PublicTxQuery(self.leave())
    }

    pub(crate) fn failed(&self, kind: LookupFailure, detail: String) -> PrivateLookupFailed {
        PrivateLookupFailed {
            kind,
            can_go_public: self.mode == PirMode::WhenPossible,
            detail,
        }
    }

    fn leave(&self) -> Leave {
        Leave(self.replaced.clone())
    }
}

/// Checked before every request, because the setting may change while a pass runs on an old copy.
struct Leave(CancellationToken);

impl Leave {
    fn check(&self) -> Result<()> {
        ensure!(
            !self.0.is_cancelled(),
            "the private lookup setting has changed"
        );
        Ok(())
    }
}

/// Leave to ask the wallet's server for the history of the wallet's own addresses. A Zebra server
/// is then also asked for the transactions it has just named itself, which tells it nothing new.
pub(crate) struct PublicAddressQuery(Leave);

impl PublicAddressQuery {
    pub(crate) fn check(&self) -> Result<()> {
        self.0.check()
    }
}

/// Leave to ask the wallet's server for the wallet's own transactions, by id or by block.
pub(crate) struct PublicTxQuery(Leave);

impl PublicTxQuery {
    pub(crate) fn check(&self) -> Result<()> {
        self.0.check()
    }
}

/// The way to the search server, set up with the first request.
#[derive(Clone)]
pub(crate) struct Line {
    transport: u8,
    proxy: String,
    pub(crate) server: String,
    route: Arc<OnceCell<Route>>,
    pub(crate) handle: Handle,
    pub(crate) cancel: CancellationToken,
}

impl Line {
    pub(crate) fn new(coin: &Coin, cancel: CancellationToken) -> Self {
        let server = coin.private_lookup.server().trim_end_matches('/');
        Self {
            transport: coin.transport,
            proxy: coin.proxy.clone(),
            server: server.to_string(),
            route: Arc::default(),
            handle: Handle::current(),
            cancel,
        }
    }

    pub(crate) fn with_cancel(&self, cancel: CancellationToken) -> Self {
        Self {
            cancel,
            ..self.clone()
        }
    }

    pub(crate) async fn request(
        &self,
        method: Method,
        url: &str,
        body: Vec<u8>,
        max_reply: usize,
    ) -> Result<HttpReply, RouteError> {
        self.route
            .get_or_try_init(|| Route::new(self.transport, &self.proxy, &self.server))
            .await?
            .request(method, url, body, max_reply)
            .await
    }
}

/// Only HTTPS, or plain HTTP to this very machine.
pub fn check_server_url(url: &str) -> Result<()> {
    let endpoint = Endpoint::parse(url)?;
    ensure!(
        endpoint.is_https() || endpoint.is_loopback(),
        "the search server address must start with https://"
    );
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LookupFailure {
    Unreachable,
    Busy,
    /// It has not indexed the recent blocks yet.
    Behind,
    /// It speaks a protocol this version does not know.
    UpdateNeeded,
    Unreadable,
    /// It follows another chain than the wallet's own server.
    WrongChain,
}

impl LookupFailure {
    fn as_str(self) -> &'static str {
        match self {
            Self::Unreachable => "unreachable",
            Self::Busy => "busy",
            Self::Behind => "behind",
            Self::UpdateNeeded => "update-needed",
            Self::Unreadable => "unreadable",
            Self::WrongChain => "wrong-chain",
        }
    }
}

/// The search server failed and nothing was asked in public instead. The bridge reads the tag at
/// the start of the text.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("[private-lookup:{}:{}] {detail}", .kind.as_str(), if *.can_go_public { "public" } else { "private" })]
pub struct PrivateLookupFailed {
    pub kind: LookupFailure,
    /// The user may agree to a public lookup instead.
    pub can_go_public: bool,
    pub detail: String,
}

impl Transport for Line {
    async fn execute(&self, request: Request) -> Result<ResponseBody, ClientError> {
        let mut collector = request.response_body();
        let method = match request.method {
            PirMethod::Get => Method::GET,
            PirMethod::Post => Method::POST,
        };
        let reply = self
            .request(method, &request.url, request.body, MAX_SESSION_BYTES)
            .await
            .map_err(|error| ClientError::Transport(error.to_string()))?;
        if !(200..300).contains(&reply.status) {
            return Err(ClientError::HttpStatus(reply.status));
        }
        collector.extend(&reply.body)?;
        Ok(collector.finish())
    }
}

/// Why a private lookup gave no details of a transaction.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub(crate) enum DetailsFailure {
    /// The next lookup would meet it too.
    #[error("{0}")]
    Server(String),
    /// This transaction's alone.
    #[error("{0}")]
    Record(String),
}

impl DetailsFailure {
    fn server(error: anyhow::Error) -> Self {
        Self::Server(format!("{error:#}"))
    }
}

impl From<&ClientError> for DetailsFailure {
    fn from(error: &ClientError) -> Self {
        match error {
            ClientError::Row(error) => Self::from(error.as_ref()),
            ClientError::HttpStatus(_) | ClientError::Transport(_) | ClientError::Generation(_) => {
                Self::Server(error.to_string())
            }
            error => Self::Record(error.to_string()),
        }
    }
}

/// The largest table the protocol defines, and how many of them stay set up at a time.
const LIMITS: ClientResourceLimits = ClientResourceLimits::with_cache(32_768, 2);

/// The part of an Ironwood action that compact blocks leave out, asked for by the action's
/// position in the commitment tree, which the server does not learn.
pub(crate) struct Records<T> {
    transport: T,
    url: String,
    client: EnhanceClient,
}

impl<T: Transport> Records<T> {
    pub(crate) async fn open(
        network: &Network,
        transport: T,
        url: &str,
        lwd: &mut Client,
    ) -> Result<Self, DetailsFailure> {
        let (pending, acceptance) = announced(network, &transport, url, lwd).await?;
        let client = pending
            .accept(&acceptance)
            .map_err(|error| DetailsFailure::Server(error.to_string()))?;
        Ok(Self {
            transport,
            url: url.to_string(),
            client,
        })
    }

    /// All of `positions` or nothing: a transaction is read whole.
    pub(crate) async fn get(
        &mut self,
        network: &Network,
        lwd: &mut Client,
        positions: &[u64],
    ) -> Result<HashMap<u64, EnhanceRecord>, DetailsFailure> {
        let mut found = HashMap::new();
        let mut wanted = positions.to_vec();
        // A block that arrives meanwhile makes the server change its tables.
        for last_attempt in [false, true] {
            if self.client.refresh_due() {
                self.refresh(network, lwd).await?;
            }
            let results = self
                .client
                .query_batch(&self.transport, wanted.iter().copied())
                .map_err(|error| DetailsFailure::from(&error))?;
            pin_mut!(results);
            let mut stale = vec![];
            while let Some(result) = results.next().await {
                match result.record {
                    Ok(record) => {
                        found.insert(result.position, record);
                    }
                    Err(error) if !last_attempt && is_stale(&error) => stale.push(result.position),
                    Err(error) => return Err(DetailsFailure::from(&error)),
                }
            }
            if stale.is_empty() {
                break;
            }
            wanted = stale;
        }
        Ok(found)
    }

    async fn refresh(&mut self, network: &Network, lwd: &mut Client) -> Result<(), DetailsFailure> {
        let (pending, acceptance) = announced(network, &self.transport, &self.url, lwd).await?;
        self.client
            .accept_routing(pending, &acceptance)
            .map_err(|error| DetailsFailure::Server(error.to_string()))
    }
}

fn is_stale(error: &ClientError) -> bool {
    matches!(error.http_status(), Some(409 | 410))
}

/// What the server says it holds, and what the wallet's own server has at the same height.
async fn announced(
    network: &Network,
    transport: &impl Transport,
    url: &str,
    lwd: &mut Client,
) -> Result<(PendingClient, GenerationAcceptance), DetailsFailure> {
    let pending = PendingClient::fetch(transport, url)
        .await
        .map_err(|error| DetailsFailure::Server(error.to_string()))?;
    let acceptance = own_view(network, lwd, pending.manifest().anchor_height)
        .await
        .map_err(DetailsFailure::server)?;
    Ok((pending, acceptance))
}

/// The height is the search server's, the same for every wallet: asking for it reveals nothing.
async fn own_view(
    network: &Network,
    lwd: &mut Client,
    height: u64,
) -> Result<GenerationAcceptance> {
    let at = u32::try_from(height)?;
    let hash = lwd.chain_anchor(at).await?;
    let hash = hash.as_slice().try_into().context("size of a block hash")?;
    let (_, _, ironwood) = get_tree_state(network, lwd, at).await?;
    acceptance(
        network,
        AcceptedAnchor::new(height, hash, ironwood.size() as u64),
    )
}

fn acceptance(network: &Network, anchor: AcceptedAnchor) -> Result<GenerationAcceptance> {
    let activation = network
        .activation_height(NetworkUpgrade::Nu6_3)
        .context("this network has no Ironwood")?;
    let activation = u32::from(activation).into();
    Ok(GenerationAcceptance::new(
        "main", activation, anchor, LIMITS,
    ))
}

const COMPACT_BYTES: usize = 52;
const ENC_BYTES: usize = 580;

/// What is known of an output whose recipient and amount are not.
#[derive(Clone, Debug, PartialEq)]
pub enum PirData {
    /// What a private lookup of it needs.
    Action(PendingAction),
    /// No private lookup covers it.
    PublicOnly,
    /// The amounts leave more than the fee unexplained and the server gives no reason: its data
    /// may be wrong, or the payment was made without an outgoing key.
    Unexplained,
}

impl PirData {
    /// `None` for an action a private lookup cannot complete.
    pub fn to_bytes(&self) -> Option<Vec<u8>> {
        match self {
            Self::Action(action) => action.to_bytes(),
            Self::PublicOnly => Some(vec![1]),
            Self::Unexplained => Some(vec![0]),
        }
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        Ok(match bytes {
            [1] => Self::PublicOnly,
            [0] => Self::Unexplained,
            _ => Self::Action(PendingAction::from_bytes(bytes)?),
        })
    }
}

/// An action to look up: its place in the commitment tree and its compact form. Compact blocks
/// are not kept, so the scan stores this.
#[derive(Clone, Debug, PartialEq)]
pub struct PendingAction {
    pub position: u32,
    pub compact: CompactOrchardAction,
}

impl PendingAction {
    const BYTES: usize = 4 + 3 * 32 + COMPACT_BYTES;

    fn to_bytes(&self) -> Option<Vec<u8>> {
        let c = &self.compact;
        let bytes = [
            &self.position.to_le_bytes()[..],
            &c.nullifier,
            &c.cmx,
            &c.ephemeral_key,
            &c.ciphertext,
        ]
        .concat();
        let sized = [&c.nullifier, &c.cmx, &c.ephemeral_key]
            .iter()
            .all(|part| part.len() == 32);
        (sized && bytes.len() == Self::BYTES).then_some(bytes)
    }

    fn from_bytes(bytes: &[u8]) -> Result<Self> {
        ensure!(
            bytes.len() == Self::BYTES,
            "invalid size of a pending action: {}",
            bytes.len()
        );
        let (position, rest) = bytes.split_at(4);
        Ok(Self {
            position: u32::from_le_bytes(position.try_into()?),
            compact: CompactOrchardAction {
                nullifier: rest[..32].to_vec(),
                cmx: rest[32..64].to_vec(),
                ephemeral_key: rest[64..96].to_vec(),
                ciphertext: rest[96..].to_vec(),
            },
        })
    }
}

/// The compact form of the Ironwood action that gave the wallet a note: the sender derived all of
/// it from the note, whose `rho` is the nullifier of the same action. `None` if the parts are not
/// those of a note.
pub(crate) fn compact_action(
    ivk: &IncomingViewingKey,
    diversifier: &[u8],
    value: u64,
    rho: &[u8],
    rseed: &[u8],
) -> Option<CompactOrchardAction> {
    let diversifier = Diversifier::from_bytes(diversifier.try_into().ok()?);
    let rho = Rho::from_bytes(&rho.try_into().ok()?).into_option()?;
    let rseed = RandomSeed::from_bytes(rseed.try_into().ok()?, &rho).into_option()?;
    let note = Note::from_parts(
        ivk.address(diversifier),
        NoteValue::from_raw(value),
        AssetBase::zatoshi(),
        rho,
        rseed,
        NoteVersion::V3,
    )
    .into_option()?;
    let cmx: ExtractedNoteCommitment = note.commitment().into();
    // The memo does not change the start of the ciphertext.
    let encryption = IronwoodNoteEncryption::new(None, note, [0; 512]);
    let enc = encryption.encrypt_note_plaintext();
    Some(CompactOrchardAction {
        nullifier: rho.to_bytes().to_vec(),
        cmx: cmx.to_bytes().to_vec(),
        ephemeral_key: IronwoodDomain::epk_bytes(encryption.epk()).0.to_vec(),
        ciphertext: enc.as_ref()[..COMPACT_BYTES].to_vec(),
    })
}

/// An Ironwood action made whole again from the half the scan saw and the half the server gave.
/// Only the decryption ties the two together: a wrong record does not decrypt.
pub(crate) struct PirAction {
    compact: CompactAction,
    enc_ciphertext: NoteBytesData<ENC_BYTES>,
    cv_net: ValueCommitment,
    out_ciphertext: [u8; 80],
}

impl PirAction {
    pub(crate) fn new(compact: &CompactOrchardAction, record: &EnhanceRecord) -> Result<Self> {
        let array = |bytes: &[u8]| -> Result<[u8; 32]> { Ok(bytes.try_into()?) };
        let start: [u8; COMPACT_BYTES] = compact.ciphertext.as_slice().try_into()?;
        let nullifier = Nullifier::from_bytes(&array(&compact.nullifier)?)
            .into_option()
            .context("invalid nullifier")?;
        let cmx = ExtractedNoteCommitment::from_bytes(&array(&compact.cmx)?)
            .into_option()
            .context("invalid note commitment")?;
        let epk = EphemeralKeyBytes(array(&compact.ephemeral_key)?);
        let cv_net = ValueCommitment::from_bytes(record.cv_net())
            .into_option()
            .context("invalid value commitment")?;

        let mut enc = [0; ENC_BYTES];
        enc[..COMPACT_BYTES].copy_from_slice(&start);
        enc[COMPACT_BYTES..].copy_from_slice(record.enc_ciphertext_suffix());
        Ok(Self {
            compact: CompactAction::from_parts(nullifier, cmx, epk, start),
            enc_ciphertext: NoteBytesData(enc),
            cv_net,
            out_ciphertext: *record.out_ciphertext(),
        })
    }

    fn domain(&self) -> IronwoodDomain {
        IronwoodDomain::for_compact_action(&self.compact)
    }

    /// The note and memo, if it was sent to `ivk`.
    pub(crate) fn received(&self, ivk: &IncomingViewingKey) -> Option<(Note, Address, [u8; 512])> {
        try_note_decryption(&self.domain(), &PreparedIncomingViewingKey::new(ivk), self)
    }

    /// The note and memo, if it was sent with `ovk`.
    pub(crate) fn sent(&self, ovk: &OutgoingViewingKey) -> Option<(Note, Address, [u8; 512])> {
        try_output_recovery_with_ovk(
            &self.domain(),
            ovk,
            self,
            &self.cv_net,
            &self.out_ciphertext,
        )
    }
}

impl ShieldedOutput<IronwoodDomain> for PirAction {
    fn ephemeral_key(&self) -> EphemeralKeyBytes {
        ShieldedOutput::<IronwoodDomain>::ephemeral_key(&self.compact)
    }

    fn cmstar(&self) -> &ExtractedNoteCommitment {
        ShieldedOutput::<IronwoodDomain>::cmstar(&self.compact)
    }

    fn enc_ciphertext(&self) -> Option<&NoteBytesData<ENC_BYTES>> {
        Some(&self.enc_ciphertext)
    }

    fn enc_ciphertext_compact(&self) -> NoteBytesData<COMPACT_BYTES> {
        ShieldedOutput::<IronwoodDomain>::enc_ciphertext_compact(&self.compact)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::api::coin::{local_network_with_nu8, Coin};
    use crate::pay::plan_tests::{BroadcastReply, ScriptedServer};

    fn lookup(mode: PirMode) -> PrivateLookup {
        PrivateLookup::default()
            .changed(&Network::Main, mode, DEFAULT_SERVER)
            .expect("valid setting")
    }

    #[test]
    fn check_server_url_accepts_https_and_http_on_this_machine() {
        for url in [
            DEFAULT_SERVER,
            "https://pir.example:8443/base",
            "http://127.0.0.1:8080",
            "http://localhost",
            "http://[::1]:80",
        ] {
            assert!(check_server_url(url).is_ok(), "{url}");
        }
    }

    #[test]
    fn check_server_url_rejects_everything_else() {
        for url in [
            "",
            "pir.example",
            "http://pir.example",
            "http://127.0.0.1.example",
            "ftp://pir.example",
            "https://user:password@pir.example",
            "https://pir.example?key=1",
            "https:///pir",
        ] {
            assert!(check_server_url(url).is_err(), "{url}");
        }
    }

    #[test]
    fn changed_private_mode_outside_mainnet_is_refused() {
        for network in [Network::Test, local_network_with_nu8(300)] {
            for mode in [PirMode::WhenPossible, PirMode::Always] {
                let changed = PrivateLookup::default().changed(&network, mode, DEFAULT_SERVER);
                assert!(changed.is_err(), "{mode:?}");
            }
            assert!(PrivateLookup::default()
                .changed(&network, PirMode::Off, DEFAULT_SERVER)
                .is_ok());
        }
    }

    #[test]
    fn changed_bad_server_is_refused_only_while_it_would_be_used() {
        let off = PrivateLookup::default();

        assert!(off
            .changed(&Network::Main, PirMode::Always, "http://pir.example")
            .is_err());
        assert!(off
            .changed(&Network::Main, PirMode::Off, "http://pir.example")
            .is_ok());
    }

    #[test]
    fn address_query_needs_no_consent_only_when_off() {
        assert!(lookup(PirMode::Off).address_query(None).is_some());
        assert!(lookup(PirMode::WhenPossible).address_query(None).is_none());
        assert!(lookup(PirMode::Always).address_query(None).is_none());
    }

    #[test]
    fn consent_is_offered_only_when_possible() {
        assert_eq!(lookup(PirMode::Off).consent(), None);
        assert_eq!(lookup(PirMode::Always).consent(), None);
        assert!(lookup(PirMode::WhenPossible).consent().is_some());
    }

    #[test]
    fn address_query_with_consent_is_given_when_possible_and_never_with_always() {
        let when_possible = lookup(PirMode::WhenPossible);
        assert!(when_possible
            .address_query(when_possible.consent())
            .is_some());

        let always = lookup(PirMode::Always);
        let own_number = Some(PublicLookupConsent(always.generation));
        assert!(always.address_query(own_number).is_none());
    }

    #[test]
    fn address_query_consent_of_an_earlier_or_another_setting_does_not_count() {
        let first = lookup(PirMode::WhenPossible);
        let consent = first.consent();
        let back_again = first
            .changed(&Network::Main, PirMode::Always, DEFAULT_SERVER)
            .and_then(|s| s.changed(&Network::Main, PirMode::WhenPossible, DEFAULT_SERVER))
            .expect("valid setting");

        assert!(back_again.address_query(consent).is_none());
        assert!(lookup(PirMode::WhenPossible)
            .address_query(consent)
            .is_none());
    }

    #[test]
    fn tx_query_is_given_only_when_off() {
        assert!(lookup(PirMode::Off).tx_query().is_some());
        assert!(lookup(PirMode::WhenPossible).tx_query().is_none());
        assert!(lookup(PirMode::Always).tx_query().is_none());
    }

    #[test]
    fn leave_ends_when_the_setting_changes_through_another_copy() {
        let coin = Coin::new(Some(0));
        let pass = coin.clone();
        let addresses = pass.private_lookup.address_query(None).expect("off");
        let transactions = pass.private_lookup.tx_query().expect("off");
        assert!(addresses.check().is_ok() && transactions.check().is_ok());

        let coin = coin
            .set_private_lookup(PirMode::Always, DEFAULT_SERVER.to_string())
            .expect("valid setting");

        assert_eq!(coin.private_lookup.mode(), PirMode::Always);
        assert!(addresses.check().is_err());
        assert!(transactions.check().is_err());
        // The old copy still says Off, and what it gives is void from the start.
        let late = pass.private_lookup.address_query(None).expect("off");
        assert!(late.check().is_err());
    }

    #[test]
    fn leave_survives_a_refused_change() {
        let coin = Coin::new(Some(0));
        let query = coin.private_lookup.address_query(None).expect("off");

        assert!(coin
            .clone()
            .set_private_lookup(PirMode::Always, "http://pir.example".to_string())
            .is_err());

        assert!(query.check().is_ok());
    }

    #[test]
    fn leave_of_one_wallet_survives_a_change_in_another() {
        let query = Coin::new(Some(0))
            .private_lookup
            .address_query(None)
            .expect("off");

        lookup(PirMode::Always);

        assert!(query.check().is_ok());
    }

    #[test]
    fn private_lookup_failed_text_starts_with_the_tag() {
        let failed = |kind, can_go_public| {
            PrivateLookupFailed {
                kind,
                can_go_public,
                detail: "timed out".to_string(),
            }
            .to_string()
        };

        assert_eq!(
            failed(LookupFailure::Unreachable, true),
            "[private-lookup:unreachable:public] timed out"
        );
        assert_eq!(
            failed(LookupFailure::UpdateNeeded, false),
            "[private-lookup:update-needed:private] timed out"
        );
    }

    /// The manifest of the public server on 2026-12-19.
    const MANIFEST: &str = include_str!("testdata/pir_init.json");

    /// The record of position 1,668,072 as the public server returned it,
    /// the first output of the coinbase of block
    /// 3,691,799.
    const RECORD: &str =
        "9eec08a9d0d0bebcdc13ce0cf98de91769184b8d98cb988248900c78399204a7026bd63c6f80e6f5\
        44ef4487c3b8519c5e7ba9a192759fa8863a0a67cab78152277e8352cabe2f55c7f0993cce4225fa\
        beb687b64f369c9e3d4f024475d60e4df50d82be92eb0a158a33523a1567b477ded5ab7953e25fcb\
        1df120be896fd89936096e68b57028bfd12a21a2a106aba527ead4b06eac8afdfe7d4d530420fbcc\
        1336ecbc9daf0ca7ed1690c5501b6f38255b7a7c6a01edd8a27874f3a27ea45b374b693b3d502a51\
        e60a11483fb249e37c796fd6f46c85f49d0ec74f764e516949ec315839787f55e94d7cf4804e0afc\
        7291472507fb5c31eb12575c3a2815a890870bcf8eb25c2e4765d719a561ed16246af26ae605fb20\
        470611ec503749d5b8407420360f67be3429d5e66b783adcddd0c3575728284ef1c6793be2d81b83\
        317a9f1eadafd65cd2692291035af2831d94a47993db47197819946408301ccbdc5bbf357c1fddd3\
        3450381744664a3b73138bcd33ad572b6e415a50aa4a707ae3efd97921360616de58682469be7433\
        0f042b0f6929509fccc6b3e46614be2620ccf9e5706ae32780baa0a777ed1a4995c41605d7487d1c\
        26e0fffc11fb1e5dd2667fc25a2b907f001c3ad3dccea4468a65a8989a3b75a860b4767f9ac54572\
        40b26a0f6e365e1f2967615108842d2e702790b8a190965f35691d4da7aa8a493b1276fbac937b31\
        8d46184f5ef9ba0050d38e6ddad96cf3d8cfa5a748b9073b785fb82537facfb9bbe9bebaf41f9a2e\
        e9aae77bcbe5a99f20261949205950d3dd95e4fc6a55d645c6e83a953c7289e88f22adcf97c378e1\
        e8b1ae6806f7070fb26c0f5c9c1f688b1242465616cb18771d08cfa1361c1f71dc58d06cd60d1ba2\
        00175538000000000000000000";

    /// The compact half of the same action.
    pub(crate) fn recorded_compact() -> CompactOrchardAction {
        let bytes = |s: &str| hex::decode(s).unwrap();
        CompactOrchardAction {
            nullifier: bytes("85702f86fb60597ca9c246f536db8572281d58c68120ae4a015bc3340408100a"),
            cmx: bytes("1c86ec6562998f05d0c8dfc372624276129b80d50be18d0f55f338bd663b3606"),
            ephemeral_key: bytes(
                "fc395f14ea7a2c130855a3e700959a04b6409929880d4b3dc2d52d688dab1d0d",
            ),
            ciphertext: bytes(
                "a3aaa7d278ddd19f06fc6513d96771c0a367f6a883efe081000b4a2bcd0323bf30380f9c509ced1f\
                 afd85338daa279992434c8e9",
            ),
        }
    }

    fn recorded_record() -> [u8; 653] {
        hex::decode(RECORD).unwrap().try_into().unwrap()
    }

    #[test]
    fn pir_action_recorded_on_mainnet_is_read_with_the_outgoing_key_alone() {
        let record = EnhanceRecord::from_bytes(recorded_record()).expect("record");
        let action = PirAction::new(&recorded_compact(), &record).expect("action");

        // Consensus has the outgoing key of a coinbase be zero.
        let (note, _, memo) = action.sent(&[0; 32].into()).expect("readable");

        assert_eq!((note.value().inner(), memo[0]), (41_691_868, 0xf6));
        assert!(action.sent(&[1; 32].into()).is_none());
    }

    #[test]
    fn pir_action_changed_record_is_not_read() {
        for at in [0, 300, 527, 528, 560, 639] {
            let mut bytes = recorded_record();
            bytes[at] ^= 1;
            let record = EnhanceRecord::from_bytes(bytes).expect("record");
            let read = PirAction::new(&recorded_compact(), &record)
                .ok()
                .and_then(|action| action.sent(&[0; 32].into()));
            assert!(read.is_none(), "byte {at}");
        }
    }

    #[test]
    fn pir_data_is_stored_whole() {
        let action = PendingAction {
            position: 1_668_072,
            compact: recorded_compact(),
        };
        for data in [
            PirData::Action(action.clone()),
            PirData::PublicOnly,
            PirData::Unexplained,
        ] {
            let bytes = data.to_bytes().expect("bytes");
            assert_eq!(PirData::from_bytes(&bytes).expect("data"), data);
        }
        let bytes = PirData::Action(action.clone()).to_bytes().expect("bytes");
        assert!(PirData::from_bytes(&bytes[1..]).is_err());

        let mut short = action;
        short.compact.ciphertext.pop();
        assert!(PirData::Action(short).to_bytes().is_none());
    }

    /// Answers every request the same way and counts them.
    struct Fixed(Result<&'static str, u16>, Mutex<u32>);

    impl Transport for Fixed {
        async fn execute(&self, request: Request) -> Result<ResponseBody, ClientError> {
            *self.1.lock().unwrap() += 1;
            let body = self.0.map_err(ClientError::HttpStatus)?;
            let mut response = request.response_body();
            response.extend(body.as_bytes())?;
            Ok(response.finish())
        }
    }

    #[tokio::test]
    async fn records_open_server_the_wallet_cannot_use_stops_every_lookup() {
        let mut lwd = ScriptedServer::new(&[1], BroadcastReply::TransportFailure).client();
        // The last one is good, but the wallet's server has no such block.
        for answer in [Err(503), Ok("<html>"), Ok(MANIFEST)] {
            let server = Fixed(answer, Mutex::new(0));

            let opened = Records::open(&Network::Main, server, DEFAULT_SERVER, &mut lwd).await;

            assert!(
                matches!(opened, Err(DetailsFailure::Server(_))),
                "{answer:?}"
            );
        }
    }

    #[tokio::test]
    async fn acceptance_needs_the_block_and_the_action_count_of_the_wallets_own_server() {
        let manifest = || async {
            PendingClient::fetch(&Fixed(Ok(MANIFEST), Mutex::new(0)), DEFAULT_SERVER)
                .await
                .expect("manifest")
        };
        let pending = manifest().await;
        let (height, size) = (
            pending.manifest().anchor_height,
            pending.manifest().coverage.records,
        );
        let hash = hex::decode(&pending.manifest().anchor_block_hash).expect("hash");
        let hash: [u8; 32] = hash.try_into().expect("hash");
        for (what, anchor, accepted) in [
            ("same chain", AcceptedAnchor::new(height, hash, size), true),
            (
                "other block",
                AcceptedAnchor::new(height, [9; 32], size),
                false,
            ),
            (
                "other size",
                AcceptedAnchor::new(height, hash, size + 1),
                false,
            ),
        ] {
            let acceptance = acceptance(&Network::Main, anchor).expect("acceptance");

            let client = manifest().await.accept(&acceptance);

            assert_eq!(client.is_ok(), accepted, "{what}");
        }
    }

    #[test]
    fn details_failure_only_the_servers_own_stops_the_next_lookup() {
        for error in [
            ClientError::HttpStatus(503),
            ClientError::Transport("reset".to_string()),
        ] {
            assert!(matches!(
                DetailsFailure::from(&error),
                DetailsFailure::Server(_)
            ));
        }
        let error = ClientError::Response("garbage".to_string());
        assert!(matches!(
            DetailsFailure::from(&error),
            DetailsFailure::Record(_)
        ));
    }

    /// Looks a shielded coinbase output up on Mainnet, which anyone can read, and compares it with
    /// the public copy. Run with `--ignored --nocapture`.
    #[tokio::test]
    #[ignore]
    async fn records_live_mainnet_record_is_the_public_one() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let coin = Coin::new(None)
            .set_lwd(0, "https://zec.rocks".to_string())
            .expect("server")
            .set_private_lookup(PirMode::Always, DEFAULT_SERVER.to_string())
            .expect("setting");
        let network = coin.network();
        let mut lwd = coin.client().await.expect("client");
        let line = Line::new(&coin, CancellationToken::new());
        let started = std::time::Instant::now();
        let mut records = Records::open(&network, line, DEFAULT_SERVER, &mut lwd)
            .await
            .unwrap_or_else(|error| panic!("{error}"));
        println!("opened in {:?}", started.elapsed());

        let anchor = records.client.manifest().anchor_height as u32;
        let mut blocks = lwd
            .block_range(&network, anchor - 3_000, anchor)
            .await
            .expect("blocks");
        let mut found = None;
        while let Some(block) = blocks.next().await {
            let block = block.expect("block");
            let coinbase = block.vtx.into_iter().find(|tx| tx.index == 0);
            if let Some(tx) = coinbase.filter(|tx| !tx.ironwood_actions.is_empty()) {
                found = Some((block.height as u32, tx));
            }
        }
        let (height, coinbase) = found.expect("a shielded coinbase");
        // The coinbase comes first, so its first action is the first leaf the block adds.
        let (_, _, before) = get_tree_state(&network, &mut lwd, height - 1)
            .await
            .expect("tree");
        let position = before.size() as u64;

        let started = std::time::Instant::now();
        let mut answer = records
            .get(&network, &mut lwd, &[position])
            .await
            .unwrap_or_else(|error| panic!("{error}"));
        println!("looked up in {:?}", started.elapsed());

        let record = answer.remove(&position).expect("record");
        let action = PirAction::new(&coinbase.ironwood_actions[0], &record).expect("action");
        assert!(action.sent(&[0; 32].into()).is_some());
        let (_, public) = lwd
            .transaction(&network, &coinbase.hash)
            .await
            .expect("transaction");
        let public = public.ironwood_bundle().expect("bundle").actions().first();
        assert_eq!(&public.cv_net().to_bytes(), record.cv_net());
        assert_eq!(
            &public.encrypted_note().out_ciphertext,
            record.out_ciphertext()
        );
    }
}
