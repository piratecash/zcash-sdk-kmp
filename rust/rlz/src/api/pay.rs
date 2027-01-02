use anyhow::Result;
use bincode::{config::legacy, error::DecodeError, Decode, Encode};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::{
    api::coin::{network_from_coin, Coin},
    pay::{
        delivery::SendSummary,
        fee::cost_per_action,
        plan::{extract_pczt, plan_transaction, NO_SPENDING_KEY},
        reserve::OwnInputs,
        zip320::FollowUp,
        Recipient, TxPlan,
    },
};
#[cfg(feature = "flutter")]
use flutter_rust_bridge::frb;

pub const DEFAULT_CONFIRMATIONS: u32 = 10;

pub struct PaymentOptions {
    pub src_pools: u8,
    pub recipient_pays_fee: bool,
    pub smart_transparent: bool,
    pub confirmations: u32,
    pub category: Option<u32>,
    /// Forces a v5 (ZIP-244) transaction so an external hardware signer (e.g. Trezor) can sign it.
    pub hardware_signing: bool,
    /// Plans for a device that signs the PCZT field by field (e.g. Ledger); see
    /// [`crate::pay::external`].
    pub external_pczt_signing: bool,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct MaxSendable {
    pub amount: u64,
    pub fee: u64,
    /// The relay size limit, not the balance, bounds `amount`.
    pub limited_by_size: bool,
    /// The source pools to prepare `amount` with, when Max had to choose between Sapling and the
    /// other pools: one transaction may not spend from both after NU8. It is what the plan may
    /// spend from, not what it spends. `None` when there was no choice or nothing to deliver.
    pub source_pools: Option<u8>,
}

/// ZIP-317 marginal fee for a transaction mined at `target_height`, normally the chain tip + 1.
#[cfg_attr(feature = "flutter", frb)]
pub fn fee_per_action(target_height: u32, c: &Coin) -> u64 {
    cost_per_action(&c.network(), target_height)
}

#[cfg_attr(feature = "flutter", frb)]
pub async fn max_sendable(
    recipient: &Recipient,
    options: PaymentOptions,
    c: &Coin,
) -> Result<MaxSendable> {
    let mut connection = c.get_connection().await?;
    let mut client = c.client().await?;
    crate::pay::plan::max_sendable(
        &c.network(),
        &mut *connection,
        &mut client,
        c.account,
        recipient,
        &options,
    )
    .await
}

#[cfg_attr(feature = "flutter", frb)]
pub async fn build_puri(recipients: &[Recipient]) -> Result<String> {
    crate::pay::plan::build_puri(recipients).await
}

#[cfg_attr(feature = "flutter", frb)]
pub async fn prepare(
    recipients: &[Recipient],
    options: PaymentOptions,
    c: &Coin,
) -> Result<PcztPackage> {
    let account = c.account;
    let network = &c.network();
    let mut connection = c.get_connection().await?;
    let mut client = c.client().await?;

    plan_transaction(
        network,
        &mut *connection,
        &mut client,
        account,
        options.src_pools,
        recipients,
        options.recipient_pays_fee,
        Some(options.confirmations),
        options.smart_transparent,
        options.category,
        None,  // issuance — normal sends have no issuance
        false, // migration — only used by note migration
        None,  // preselected
        None,  // anchor_height
        options.hardware_signing,
        options.external_pczt_signing,
    )
    .await
}

/// Prepare a migration transaction (splitting or migrating).
/// Uses `migration=true` to allow Orchard outputs when Ironwood is active.
#[cfg_attr(feature = "flutter", frb)]
pub async fn prepare_migration(
    recipients: &[Recipient],
    src_pools: u8,
    c: &Coin,
) -> Result<PcztPackage> {
    let account = c.account;
    let network = &c.network();
    let mut connection = c.get_connection().await?;
    let mut client = c.client().await?;

    plan_transaction(
        network,
        &mut *connection,
        &mut client,
        account,
        src_pools,
        recipients,
        false, // recipient_pays_fee
        Some(DEFAULT_CONFIRMATIONS),
        false, // smart_transparent
        None,  // category
        None,  // issuance
        true,  // migration
        None,  // preselected
        None,  // anchor_height
        false, // hardware_signing
        false, // external_pczt_signing
    )
    .await
}

#[cfg_attr(feature = "flutter", frb)]
pub async fn sign_transaction(pczt: &PcztPackage, c: &Coin) -> Result<PcztPackage> {
    sign_transaction_with_key(pczt, c, NO_SPENDING_KEY, None).await
}

/// Entry point for hosts that hold the spending key, and the seed for post-quantum inputs,
/// outside the SDK.
pub async fn sign_transaction_with_key(
    pczt: &PcztPackage,
    c: &Coin,
    usk_bytes: &[u8],
    pq_seed: Option<&[u8]>,
) -> Result<PcztPackage> {
    let account = c.account;
    let mut connection = c.get_connection().await?;
    let network = c.network();

    let tx = crate::pay::plan::sign_transaction_with_seed(
        &mut *connection,
        account,
        &network,
        pczt,
        usk_bytes,
        pq_seed,
    )
    .await?;

    Ok(tx)
}

/// JSON payload an external signer (e.g. Trezor) needs to review and sign `pczt`'s
/// transparent bundle. `coin` resolves the network for the fallback address encoding.
pub fn transparent_signing_request(coin: u8, pczt: &PcztPackage) -> Result<String> {
    let network = network_from_coin(coin);
    let request = crate::pay::plan::transparent_signing_request(&network, pczt)?;
    Ok(serde_json::to_string(&request)?)
}

/// Applies device-produced ECDSA signatures (`indices`/`sigs` parallel arrays) to `pczt`'s
/// transparent inputs and finalizes it.
pub fn apply_transparent_signatures(
    pczt: &PcztPackage,
    indices: &[u32],
    sigs: &[Vec<u8>],
) -> Result<PcztPackage> {
    crate::pay::plan::apply_transparent_signatures(pczt, indices, sigs)
}

/// Adds the proofs to a package an external device will sign; needs no spending key.
pub async fn prove_transaction(pczt: &PcztPackage) -> Result<PcztPackage> {
    crate::pay::external::prove_transaction(pczt).await
}

/// JSON of [`crate::pay::external::ExternalSigningView`] for `pczt`, with every path under
/// ZIP-32/BIP-44 account `account_index`.
pub fn external_signing_view(coin: u8, pczt: &PcztPackage, account_index: u32) -> Result<String> {
    let network = network_from_coin(coin);
    let view = crate::pay::external::external_signing_view(&network, pczt, account_index)?;
    Ok(serde_json::to_string(&view)?)
}

/// Applies an external device's signatures to `pczt` and finalizes it.
pub fn apply_external_signatures(
    pczt: &PcztPackage,
    orchard: &[(u32, [u8; 64])],
    ironwood: &[(u32, [u8; 64])],
    transparent: &[(u32, Vec<u8>)],
) -> Result<PcztPackage> {
    crate::pay::external::apply_external_signatures(pczt, orchard, ironwood, transparent)
}

#[cfg_attr(feature = "flutter", frb)]
pub enum SigningEvent {
    Progress(String),
    Result(PcztPackage),
}

#[cfg_attr(feature = "flutter", frb)]
pub async fn extract_transaction(package: &PcztPackage) -> Result<Vec<u8>> {
    crate::pay::plan::extract_transaction(package).await
}

/// The txid of a fully signed transaction, in the display order explorers use.
#[cfg_attr(feature = "flutter", frb)]
pub fn transaction_id(raw: &[u8]) -> Result<String> {
    crate::pay::plan::transaction_id(raw)
}

#[cfg_attr(feature = "flutter", frb(dart_metadata = ("freezed")))]
#[derive(Encode, Decode)]
pub struct PcztPackage {
    pub pczt: Vec<u8>,
    pub n_spends: [usize; 4],
    pub sapling_indices: Vec<usize>,
    pub orchard_indices: Vec<usize>,
    pub ironwood_indices: Vec<usize>,
    pub can_sign: bool,
    pub can_broadcast: bool,
    pub price: Option<f64>,
    pub category: Option<u32>,
    pub is_issuance: bool,
    /// The child of a two-step payment to a TEX address; packages from before it end here.
    pub follow_up: Option<FollowUp>,
}

#[cfg_attr(feature = "flutter", frb)]
pub fn pack_transaction(pczt: &PcztPackage) -> Result<Vec<u8>> {
    let pkg = bincode::encode_to_vec(pczt, legacy())?;
    Ok(pkg)
}

#[cfg_attr(feature = "flutter", frb)]
pub fn unpack_transaction(bytes: &[u8]) -> Result<PcztPackage> {
    let decoded = match bincode::decode_from_slice(bytes, legacy()) {
        // A package packed before `follow_up` ends where its `None` tag would start.
        Err(DecodeError::UnexpectedEnd { .. }) => {
            bincode::decode_from_slice(&[bytes, &[0]].concat(), legacy())
        }
        decoded => decoded,
    };
    let (pkg, _) = decoded?;
    Ok(pkg)
}

#[cfg_attr(feature = "flutter", frb)]
pub async fn broadcast_transaction(height: u32, tx_bytes: &[u8], c: &Coin) -> Result<String> {
    Ok(broadcast(height, tx_bytes, c, OwnInputs::Required)
        .await?
        .message)
}

/// Broadcast keeping the node's verdict: a host that must tell "already in the chain"
/// from a real rejection needs the error code, not just the message.
pub async fn broadcast(
    height: u32,
    tx_bytes: &[u8],
    c: &Coin,
    own_inputs: OwnInputs,
) -> Result<crate::net::BroadcastOutcome> {
    let mut connection = c.get_connection().await?;
    let mut client = c.client().await?;
    crate::pay::reserve::reserve_and_send(
        &c.network(),
        &mut connection,
        &mut client,
        c.account,
        height,
        tx_bytes,
        own_inputs,
    )
    .await
}

#[cfg_attr(feature = "flutter", frb)]
pub async fn reserve_for_broadcast(tx_bytes: &[u8], c: &Coin, own_inputs: OwnInputs) -> Result<()> {
    let mut connection = c.get_connection().await?;
    crate::pay::reserve::reserve_transaction(
        &c.network(),
        &mut connection,
        c.account,
        tx_bytes,
        own_inputs,
        async || c.client().await?.latest_height().await,
    )
    .await
}

/// Reserves a signed package's inputs and returns its txid. With a summary the wallet keeps the
/// send and resends it until it is mined or proven never mined; that reservation makes no network
/// call. Reserving the same package again changes nothing. A payment to a TEX address is two
/// transactions, both always kept without a summary; its txid is the second one's.
pub async fn reserve_package_for_broadcast(
    package: &PcztPackage,
    summary: Option<SendSummary>,
    c: &Coin,
) -> Result<String> {
    let raw = extract_pczt(&package.pczt).await?;
    let mut connection = c.get_connection().await?;
    crate::pay::delivery::reserve_package(
        &c.network(),
        &mut connection,
        c.account,
        &raw,
        package.follow_up.as_ref(),
        summary,
        unix_time()?,
        async || c.client().await?.latest_height().await,
    )
    .await
}

/// Reserves (as [`reserve_package_for_broadcast`]) and broadcasts a signed package. A kept send is
/// `Queued` rather than an error unless the node accepted it or refused it for good.
pub async fn broadcast_package(
    height: u32,
    package: &PcztPackage,
    summary: Option<SendSummary>,
    c: &Coin,
) -> Result<crate::net::BroadcastOutcome> {
    let raw = extract_pczt(&package.pczt).await?;
    let mut connection = c.get_connection().await?;
    crate::pay::delivery::broadcast_package(
        &c.network(),
        &mut connection,
        async || c.client().await,
        c.account,
        height,
        &raw,
        package.follow_up.as_ref(),
        summary,
        unix_time()?,
    )
    .await
}

fn unix_time() -> Result<u32> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() as u32)
}

#[cfg_attr(feature = "flutter", frb)]
pub async fn remember_sent_addresses(
    tx_bytes: &[u8],
    addresses: &[String],
    c: &Coin,
) -> Result<()> {
    let txid = crate::pay::reserve::parse_transaction(tx_bytes)?.txid;
    let mut connection = c.get_connection().await?;
    crate::db::store_sent_addresses(&mut connection, c.account, &c.network(), &txid, addresses)
        .await
}

#[cfg_attr(feature = "flutter", frb(sync))]
pub fn to_plan(package: &PcztPackage, c: &Coin) -> Result<TxPlan> {
    TxPlan::from_package(&c.network(), package)
}

#[cfg_attr(feature = "flutter", frb)]
pub async fn send(height: u32, data: &[u8], c: &Coin) -> Result<String> {
    Ok(broadcast(height, data, c, OwnInputs::Required)
        .await?
        .message)
}

#[cfg_attr(feature = "flutter", frb)]
pub async fn store_pending_tx(
    height: u32,
    txid: &[u8],
    price: Option<f64>,
    category: Option<u32>,
    c: &Coin,
) -> Result<()> {
    let mut connection = c.get_connection().await?;
    crate::db::store_pending_tx(&mut connection, c.account, height, txid, price, category).await?;

    Ok(())
}

#[cfg_attr(feature = "flutter", frb(sync))]
pub fn parse_payment_uri(uri: &str) -> Option<Vec<Recipient>> {
    crate::pay::prepare::parse_payment_uri(uri).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// zcash-sdk desktopTest `TRANSPARENT_SIGNING_FIXTURE_HEX`: a package packed before `follow_up`.
    const LEGACY_PACKAGE_HEX: &str = concat!(
        "4f0200000000000050435a5401000000058ace9cb502b4a1db960c0100c8e16785010000010102030405060708090a0b",
        "0c0d0e0f101112131415161718191a1b1c1d1e1f200000000000b0ea011976a9141dca7033f3ce0b62f794ef26b4ca24",
        "52f7b715cf88ac00000101027fa517bb858426db1571d0a63ebb792d9bfae95d7647d63b59c1dabbdc489e6200000000",
        "000000000000000000000000000000000000000000000000000000000200000000011dca7033f3ce0b62f794ef26b4ca",
        "2452f7b715cf21027fa517bb858426db1571d0a63ebb792d9bfae95d7647d63b59c1dabbdc489e6200020664696e6465",
        "7804000000000573636f7065040000000002904e1976a914090909090909090909090909090909090909090988ac0000",
        "012374314a684e7571797054505a75357664636a737647487a62544372546439587774727500904e1976a914c226cc64",
        "61fa07c7e4e4a56e1a09049335f00d9d88ac000103905ed35a5990c9bdb8aeedfdc956bb3ff0bc931c9d7600b48e1ab0",
        "30683f89f400000000000000000000000000000000000000000000000000000000000000000201030003076164647265",
        "7373237431626142614b3146786f3247704667453534736a645a56724d7036473665676b43770664696e646578040300",
        "00000573636f706504010000000000000000000000000000000000000000000000000000000000000000000000000000",
        "010000000000000000000000000000000000000000000000000000000000000000000300000000000000000000000000",
        "000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000",
        "000000000000000000000000000000000000000000000000000000000000000000000000",
    );

    #[test]
    fn unpack_transaction_legacy_package_decodes_without_a_follow_up() {
        let legacy = hex::decode(LEGACY_PACKAGE_HEX).expect("hex");

        let package = unpack_transaction(&legacy).expect("legacy package");

        assert!(package.follow_up.is_none());
        assert_eq!(package.n_spends, [1, 0, 0, 0]);
        assert_eq!(
            pack_transaction(&package).expect("pack"),
            [legacy.as_slice(), &[0]].concat()
        );
    }

    #[test]
    fn unpack_transaction_package_with_a_follow_up_round_trips() {
        let legacy = hex::decode(LEGACY_PACKAGE_HEX).expect("hex");
        let mut package = unpack_transaction(&legacy).expect("legacy package");
        let follow_up = FollowUp {
            ephemeral_index: 3,
            ephemeral_address: "t1ephemeral".to_string(),
            tex: "tex1recipient".to_string(),
            amount: 50_000,
            fee: 10_000,
            target_height: 3_589_999,
            child: Some(vec![1, 2, 3]),
        };
        package.follow_up = Some(follow_up.clone());

        let unpacked =
            unpack_transaction(&pack_transaction(&package).expect("pack")).expect("unpack");

        assert_eq!(unpacked.follow_up, Some(follow_up));
    }
}
