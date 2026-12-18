use std::str::FromStr as _;

use crate::{
    api::{
        account::{get_ledger, Addresses},
        coin::Network,
    },
    bip38,
    db::{
        ephemeral_gap_end, ephemeral_high_water, highest_stored_dindex, init_account_orchard,
        init_account_sapling, init_account_transparent, mark_ephemeral_addresses_used,
        read_transparent_coverage, store_account_orchard_vk, store_account_sapling_vk,
        store_account_seed_fingerprint, store_account_transparent_addr,
        store_account_transparent_vk, transparent_address_is_used, update_dindex, EPHEMERAL_SCOPE,
    },
    key::{
        is_account_xprv, is_sapling_esk, is_valid_phrase, is_valid_sapling_key,
        is_valid_transparent_key, is_valid_ufvk,
    },
    keys::{sapling_dfvk_to_fvk, ScopeExt},
    tiu,
};
use crate::{
    api::{
        account::{
            Category, Folder, NewAccount, Seed, TxAccount, TxMemo, TxNote, TxOutput, TxSpend,
        },
        key::generate_seed,
    },
    db::{get_account_hw, select_account_transparent, store_account_hw, store_account_metadata},
    pay::pool::{ALL_POOLS, PQ_SOURCE},
};
use secp256k1::{PublicKey, SecretKey};
use secrecy::zeroize::Zeroizing;
use secrecy::ExposeSecret as _;
use zcash_keys::keys::{Era, UnifiedFullViewingKey, UnifiedSpendingKey};
use zcash_transparent::address::TransparentAddress;

use anyhow::{anyhow, Context, Result};
use bincode::config::legacy;
use bip32::{ExtendedPrivateKey, ExtendedPublicKey, PrivateKey};
use jubjub::Fr;
use orchard::{
    keys::FullViewingKey,
    note::{AssetBase, NoteVersion, RandomSeed, Rho},
    tree::MerkleHashOrchard,
    value::NoteValue,
    Note,
};
use ripemd::{Digest as _, Ripemd160};
use sapling_crypto::{zip32::DiversifiableFullViewingKey, PaymentAddress};
use sha2::Sha256;
use sqlx::{sqlite::SqliteRow, Connection, Row, SqliteConnection};
use zcash_keys::{
    address::UnifiedAddress,
    encoding::AddressCodec as _,
    keys::{
        transparent::{AccountPrivKey, AccountPubKey, NonHardenedChildIndex, TransparentKeyScope},
        UnifiedAddressRequest,
    },
};
use zcash_protocol::consensus::{NetworkUpgrade, Parameters};
use zcash_trees::warp::FragmentAuthPath;
use zip32::{fingerprint::SeedFingerprint, AccountId};

use crate::{
    api::account::FrostParams,
    sync::trim_sync_data,
    warp::{AuthPath, Witness, MERKLE_DEPTH},
};

pub(crate) fn seed_from_phrase(phrase: &str, passphrase: &str) -> Result<Zeroizing<[u8; 64]>> {
    Ok(Zeroizing::new(
        crate::key::parse_mnemonic(phrase)?.to_seed(passphrase),
    ))
}

/// Seed -> USK, plus the seed fingerprint used to identify the account.
/// `aindex` is already range-checked by the caller.
fn usk_from_seed(
    network: &Network,
    seed: &[u8],
    aindex: AccountId,
) -> Result<(UnifiedSpendingKey, SeedFingerprint)> {
    let usk = UnifiedSpendingKey::from_seed(network, seed, aindex)?;
    let fingerprint =
        SeedFingerprint::from_seed(seed).ok_or_else(|| anyhow!("invalid seed length"))?;

    Ok((usk, fingerprint))
}

/// Mnemonic -> USK, plus the seed fingerprint used to identify the account.
/// `aindex` is already range-checked by the caller.
fn usk_from_phrase(
    network: &Network,
    phrase: &str,
    passphrase: &str,
    aindex: AccountId,
) -> Result<(UnifiedSpendingKey, SeedFingerprint)> {
    usk_from_seed(
        network,
        seed_from_phrase(phrase, passphrase)?.as_slice(),
        aindex,
    )
}

/// Derives the spending key outside the database: the SDK never stores it.
pub(crate) fn derive_spending_key(
    network: &Network,
    phrase: &str,
    passphrase: Option<&str>,
    aindex: u32,
) -> Result<Vec<u8>> {
    let aindex = AccountId::try_from(aindex).map_err(|_| anyhow!("account index out of range"))?;
    let (usk, _) = usk_from_phrase(network, phrase, passphrase.unwrap_or_default(), aindex)?;

    Ok(usk.to_bytes(Era::Orchard).expose_secret().clone())
}

/// Account-level transparent key (m/44'/<coin>'/0') — the form an external wallet imports.
/// Derived outside the database: the SDK never stores it.
pub(crate) fn derive_transparent_account_key(
    network: &Network,
    phrase: &str,
    passphrase: Option<&str>,
) -> Result<String> {
    let (usk, _) = usk_from_phrase(
        network,
        phrase,
        passphrase.unwrap_or_default(),
        AccountId::ZERO,
    )?;

    let (xprv_prefix, _) = crate::key::transparent_prefixes(network);
    let mut bytes = xprv_prefix.to_bytes().to_vec();
    let tsk = usk
        .transparent()
        .ok_or_else(|| anyhow!("no transparent key"))?;
    bytes.extend_from_slice(&tsk.to_bytes());

    Ok(bs58::encode(bytes).with_check().into_string())
}

/// Derives the account's unified full viewing key outside the database — the address it
/// yields is the one the account reports once it is restored from the same phrase.
pub(crate) fn derive_ufvk(
    network: &Network,
    phrase: &str,
    passphrase: Option<&str>,
    aindex: u32,
) -> Result<String> {
    let aindex = AccountId::try_from(aindex).map_err(|_| anyhow!("account index out of range"))?;
    let (usk, _) = usk_from_phrase(network, phrase, passphrase.unwrap_or_default(), aindex)?;

    Ok(usk.to_unified_full_viewing_key().encode(network)?)
}

pub async fn new_account(
    network: &Network,
    connection: &mut SqliteConnection,
    na: &NewAccount,
) -> Result<u32> {
    let mut db_tx = connection.begin().await?;

    let birth = na.birth.unwrap_or_else(|| {
        network
            .activation_height(zcash_protocol::consensus::NetworkUpgrade::Sapling)
            .unwrap()
            .into()
    });

    // A phrase (including one about to be generated below) and an imported spending-format
    // key (xprv/ESK) leave the account able to sign; a viewing key or a Ledger account do not.
    let can_sign = !na.ledger
        && (na.key.is_empty()
            || is_valid_phrase(&na.key)
            || is_account_xprv(network, &na.key)
            || is_sapling_esk(network, &na.key));

    let account = store_account_metadata(
        &mut db_tx,
        &na.name,
        &na.icon,
        &na.fingerprint,
        birth,
        na.use_internal,
        na.internal,
        can_sign,
    )
    .await?;

    let mut key = na.key.clone();
    if key.is_empty() && !na.ledger {
        key = generate_seed()?;
    }

    let pools = na.pools.unwrap_or(ALL_POOLS);

    if na.ledger {
        let has_seed = !key.is_empty();
        if !has_seed {
            store_account_hw(&mut db_tx, account, 1, na.aindex).await?;
        }

        let ledger = get_ledger(&mut db_tx, account).await?;

        // we must do sapling derivation first to know a valid dindex
        // because in sapling some indices are invalid
        let mut dindex = 0;
        if pools & 2 != 0 {
            init_account_sapling(network, &mut db_tx, account, birth).await?;
            if has_seed {
                let sxsk = crate::recover::recover_ledger_seed(&key, na.aindex).await?;
                let sxvk = sxsk.to_diversifiable_full_viewing_key();
                let (di, _) = sxvk.default_address();
                let di: u128 = di.into();
                dindex = di as u32;
                let address = derive_sapling_address(network, &sxvk, dindex);
                store_account_sapling_vk(&mut db_tx, account, &sxvk, &address).await?;
            } else {
                let fvk = ledger.get_hw_fvk(network, na.aindex).await?;
                let mut dfvk = fvk.to_bytes().to_vec();
                dfvk.extend_from_slice(&[0u8; 32]); // add a dummy dk because we cannot get the one from the Ledger
                let xvk = DiversifiableFullViewingKey::from_bytes(&tiu!(dfvk)).unwrap();
                // We should get the default address dindex by using the get_div_list
                // api but it is currently not working
                // instead, we "assume" the dindex = 0 is the default sapling address
                // let (dindex, address) = get_hw_next_diversifier_address(&network, na.aindex, 0).await?;
                let address = ledger.get_hw_sapling_address(network, na.aindex).await?;
                store_account_sapling_vk(&mut db_tx, account, &xvk, &address).await?;
            }
        }
        if pools & 1 != 0 && !has_seed {
            init_account_transparent(&mut db_tx, account, birth).await?;
            let (pk, taddr) = ledger
                .get_hw_transparent_address(network, na.aindex, 0, dindex)
                .await?;
            store_account_transparent_addr(
                &mut db_tx,
                account,
                0,
                dindex,
                None,
                &pk,
                &taddr.encode(network),
                false,
            )
            .await?;
        }
        update_dindex(&mut db_tx, account, dindex, true).await?;
    } else if is_valid_phrase(&key) {
        let passphrase = na.passphrase.clone().unwrap_or_default();
        let seed = seed_from_phrase(&key, &passphrase)?;
        let (usk, seed_fingerprint) = usk_from_seed(
            &network,
            seed.as_slice(),
            AccountId::try_from(na.aindex).unwrap(),
        )?;
        crate::pq::store_address(&mut db_tx, network, account, seed.as_slice(), na.aindex).await?;

        store_account_seed_fingerprint(
            &mut db_tx,
            account,
            &seed_fingerprint.to_bytes(),
            na.aindex,
        )
        .await?;
        let uvk = usk.to_unified_full_viewing_key();
        let (_, di) = uvk.default_address(UnifiedAddressRequest::AllAvailableKeys)?;
        let dindex: u32 = di.try_into()?;

        if pools & 1 != 0 {
            init_account_transparent(&mut db_tx, account, birth).await?;
            let tsk = usk
                .transparent()
                .ok_or_else(|| anyhow!("no transparent key"))?;
            let tvk = &tsk.to_account_pubkey();
            store_account_transparent_vk(&mut db_tx, account, tvk).await?;
            for di in &[0, dindex] {
                let (pk, taddr) = derive_transparent_address(tvk, 0, *di, false)?;
                store_account_transparent_addr(
                    &mut db_tx,
                    account,
                    0,
                    *di,
                    None,
                    &pk,
                    &taddr.encode(&network),
                    false,
                )
                .await?;
                // do not create two taddrs if dindex == 0
                if dindex == 0 {
                    break;
                }
            }
        }

        if pools & 2 != 0 {
            init_account_sapling(network, &mut db_tx, account, birth).await?;
            let sxsk = usk.sapling().ok_or_else(|| anyhow!("no sapling key"))?;
            let sxvk = sxsk.to_diversifiable_full_viewing_key();
            let address = derive_sapling_address(network, &sxvk, dindex);
            store_account_sapling_vk(&mut db_tx, account, &sxvk, &address).await?;
        }

        if pools & 4 != 0 {
            init_account_orchard(network, &mut db_tx, account, birth).await?;
            let oxsk = usk.orchard().ok_or_else(|| anyhow!("no orchard key"))?;
            let oxvk = FullViewingKey::from(oxsk);
            store_account_orchard_vk(&mut db_tx, account, &oxvk).await?;
        }

        update_dindex(&mut db_tx, account, dindex, true).await?;
    } else if is_valid_transparent_key(network, &key) {
        init_account_transparent(&mut db_tx, account, birth).await?;
        if let Ok(xsk) = ExtendedPrivateKey::<SecretKey>::from_str(&key) {
            let xsk = AccountPrivKey::from_extended_privkey(xsk);
            let xvk = xsk.to_account_pubkey();
            store_account_transparent_vk(&mut db_tx, account, &xvk).await?;
            let (pk, address) = derive_transparent_address(&xvk, 0, 0, false)?;
            store_account_transparent_addr(
                &mut db_tx,
                account,
                0,
                0,
                None,
                &pk,
                &address.encode(&network),
                false,
            )
            .await?;
        } else if let Ok(xvk) = ExtendedPublicKey::<PublicKey>::from_str(&key) {
            // No AccountPubKey::from_extended_pubkey, we need to use the bytes
            let mut buf = xvk.attrs().chain_code.to_vec();
            buf.extend_from_slice(&xvk.to_bytes());
            let xvk = AccountPubKey::deserialize(&buf.try_into().unwrap()).unwrap();
            store_account_transparent_vk(&mut db_tx, account, &xvk).await?;
            let (pk, address) = derive_transparent_address(&xvk, 0, 0, false)?;
            store_account_transparent_addr(
                &mut db_tx,
                account,
                0,
                0,
                None,
                &pk,
                &address.encode(&network),
                false,
            )
            .await?;
        } else if let Ok(sk) = bip38::import_tsk(&key) {
            let pk = sk.0.public_key();
            let tpk = if sk.1 {
                pk.serialize_uncompressed().to_vec()
            } else {
                pk.serialize().to_vec()
            };
            let pkh: [u8; 20] = Ripemd160::digest(Sha256::digest(&tpk)).into();
            let addr = TransparentAddress::PublicKeyHash(pkh);
            let address_str = addr.encode(&network);
            store_account_transparent_addr(
                &mut db_tx,
                account,
                0,
                0,
                None,
                &tpk,
                &address_str,
                sk.1,
            )
            .await?;
        } else if let Ok((_hrp, tpk)) = bech32::decode(&key) {
            let pkh: [u8; 20] = Ripemd160::digest(Sha256::digest(&tpk)).into();
            let addr = TransparentAddress::PublicKeyHash(pkh);
            store_account_transparent_addr(
                &mut db_tx,
                account,
                0,
                0,
                None,
                &tpk,
                &addr.encode(&network),
                false,
            )
            .await?;
            let pkh: [u8; 20] = Ripemd160::digest(Sha256::digest(&tpk)).into();
            let addr = TransparentAddress::PublicKeyHash(pkh);
            store_account_transparent_addr(
                &mut db_tx,
                account,
                0,
                0,
                None,
                &tpk,
                &addr.encode(&network),
                false,
            )
            .await?;
        }
    } else if is_valid_sapling_key(network, &key) {
        init_account_sapling(network, &mut db_tx, account, birth).await?;
        let di = if let Ok(xsk) = zcash_keys::encoding::decode_extended_spending_key(
            zcash_keys::constants::hrp_sapling_extended_spending_key(network.network_type()),
            &key,
        ) {
            let xvk = xsk.to_diversifiable_full_viewing_key();
            let (di, address) = xvk.default_address();
            let address = address.encode(&network);
            store_account_sapling_vk(&mut db_tx, account, &xvk, &address).await?;
            di
        } else if let Ok(xvk) = zcash_keys::encoding::decode_extended_full_viewing_key(
            zcash_keys::constants::hrp_sapling_extended_full_viewing_key(network.network_type()),
            &key,
        ) {
            let (di, address) = xvk.default_address();
            let address = address.encode(&network);
            store_account_sapling_vk(
                &mut db_tx,
                account,
                &xvk.to_diversifiable_full_viewing_key(),
                &address,
            )
            .await?;
            di
        } else {
            return Err(anyhow!("Invalid Sapling Key"));
        };
        let dindex: u32 = di.try_into()?;
        update_dindex(&mut db_tx, account, dindex, true).await?;
    } else if is_valid_ufvk(network, &key) {
        let uvk =
            UnifiedFullViewingKey::decode(&network, &key).map_err(|_| anyhow!("Invalid Key"))?;
        let (ua, di) = uvk.default_address(UnifiedAddressRequest::AllAvailableKeys)?;
        let dindex: u32 = di.try_into()?;

        match uvk.p2pkh() {
            Some(tvk) if pools & 1 != 0 => {
                init_account_transparent(&mut db_tx, account, birth).await?;
                store_account_transparent_vk(&mut db_tx, account, tvk).await?;
                let (pk, address) = derive_transparent_address(tvk, 0, dindex, false)?;
                store_account_transparent_addr(
                    &mut db_tx,
                    account,
                    0,
                    dindex,
                    None,
                    &pk,
                    &address.encode(&network),
                    false,
                )
                .await?;
            }
            _ => {}
        }
        match uvk.sapling() {
            Some(sxvk) if pools & 2 != 0 => {
                init_account_sapling(network, &mut db_tx, account, birth).await?;
                let address = ua.sapling().unwrap();
                let address = address.encode(&network);
                store_account_sapling_vk(&mut db_tx, account, sxvk, &address).await?;
            }
            _ => {}
        }
        match uvk.orchard() {
            Some(ovk) if pools & 4 != 0 => {
                init_account_orchard(network, &mut db_tx, account, birth).await?;
                store_account_orchard_vk(&mut db_tx, account, ovk).await?;
            }
            _ => {}
        }
        update_dindex(&mut db_tx, account, dindex, true).await?;
    } else {
        anyhow::bail!("Unsupported key");
    }
    ensure_ephemeral_addresses(network, &mut db_tx, account).await?;
    db_tx.commit().await?;
    Ok(account)
}

/// Stores every ephemeral address up to the gap past the last used one. An account without a
/// transparent key has none.
async fn ensure_ephemeral_addresses(
    network: &Network,
    connection: &mut SqliteConnection,
    account: u32,
) -> Result<()> {
    let (xsk, xvk) = get_transparent_keys(connection, account).await?;
    let Some(tvk) = xvk else {
        return Ok(());
    };
    let (last_used, _) = ephemeral_high_water(connection, account).await?;
    let first = highest_stored_dindex(connection, account, EPHEMERAL_SCOPE)
        .await?
        .map_or(0, |dindex| dindex + 1);
    for dindex in first..=ephemeral_gap_end(last_used) {
        let (pk, address) = derive_transparent_address(&tvk, EPHEMERAL_SCOPE, dindex, false)?;
        store_derived_transparent_address(
            connection,
            account,
            xsk.as_ref(),
            EPHEMERAL_SCOPE,
            dindex,
            &pk,
            &address.encode(network),
        )
        .await?;
    }
    Ok(())
}

/// Marks the ephemeral addresses the stored history reached, growing the gap until a pass marks
/// nothing new: an address past the old gap is only marked once the rows below it are used.
pub(crate) async fn refresh_ephemeral_addresses(
    network: &Network,
    connection: &mut SqliteConnection,
    account: u32,
) -> Result<()> {
    loop {
        ensure_ephemeral_addresses(network, connection, account).await?;
        if !mark_ephemeral_addresses_used(connection, account).await? {
            return Ok(());
        }
    }
}

pub fn derive_transparent_sk(tsk: &AccountPrivKey, scope: u32, dindex: u32) -> Result<Vec<u8>> {
    let scope = scope.transparent_scope();
    let tsk = tsk
        .derive_secret_key(scope, NonHardenedChildIndex::from_index(dindex).unwrap())
        .unwrap()
        .to_bytes();
    Ok(tsk.to_vec())
}

pub fn derive_transparent_address(
    tvk: &AccountPubKey,
    scope: u32,
    dindex: u32,
    uncompressed: bool,
) -> Result<(Vec<u8>, TransparentAddress)> {
    let sindex =
        TransparentKeyScope::custom(scope).ok_or_else(|| anyhow!("invalid key scope {scope}"))?;
    let dindex = NonHardenedChildIndex::from_index(dindex)
        .ok_or_else(|| anyhow!("hardened address index {dindex}"))?;
    let pk = tvk.derive_address_pubkey(sindex, dindex)?;
    let tpk = if uncompressed {
        pk.serialize_uncompressed().to_vec()
    } else {
        pk.serialize().to_vec()
    };
    let pkh: [u8; 20] = Ripemd160::digest(Sha256::digest(&tpk)).into();
    let addr = TransparentAddress::PublicKeyHash(pkh);
    Ok((tpk, addr))
}

pub async fn get_account_seed(
    connection: &mut SqliteConnection,
    account: u32,
) -> Result<Option<Seed>> {
    let seed = sqlx::query("SELECT seed, passphrase, aindex FROM accounts WHERE id_account = ?")
        .bind(account)
        .map(|row: SqliteRow| {
            let mnemonic: Option<String> = row.get(0);
            let phrase: Option<String> = row.get(1);
            let aindex: u32 = row.get(2);
            let phrase = phrase.unwrap_or_default();
            mnemonic.map(|mnemonic| Seed {
                mnemonic,
                phrase,
                aindex,
            })
        })
        .fetch_one(&mut *connection)
        .await?;
    Ok(seed)
}

pub async fn get_sapling_vk(
    connection: &mut SqliteConnection,
    account: u32,
) -> Result<Option<DiversifiableFullViewingKey>> {
    let vk = sqlx::query("SELECT xvk FROM sapling_accounts WHERE account = ?")
        .bind(account)
        .map(|row: SqliteRow| {
            let vk: Vec<u8> = row.get(0);
            DiversifiableFullViewingKey::from_bytes(&vk.try_into().unwrap()).unwrap()
        })
        .fetch_optional(&mut *connection)
        .await?;

    Ok(vk)
}

pub async fn get_sapling_address(
    network: &Network,
    connection: &mut SqliteConnection,
    account: u32,
) -> Result<Option<PaymentAddress>> {
    let address = sqlx::query("SELECT address FROM sapling_accounts WHERE account = ?")
        .bind(account)
        .map(|row: SqliteRow| {
            let address: String = row.get(0);
            PaymentAddress::decode(network, &address).unwrap()
        })
        .fetch_optional(&mut *connection)
        .await?;

    Ok(address)
}

pub async fn get_sapling_note(
    connection: &mut SqliteConnection,
    id: u32,
    height: u32,
    dfvk: &DiversifiableFullViewingKey,
    edge: &FragmentAuthPath,
    empty_roots: &AuthPath,
) -> Result<(sapling_crypto::Note, u32, sapling_crypto::MerklePath)> {
    let r = sqlx::query(
        "SELECT position, diversifier, value, rcm, witness, scope FROM notes
        JOIN witnesses w ON notes.id_note = w.note
        WHERE id_note = ? AND w.height = ?",
    )
    .bind(id)
    .bind(height)
    .map(|row: SqliteRow| {
        let position: u32 = row.get(0);
        let diversifier: Vec<u8> = row.get(1);
        let value: u64 = row.get::<i64, _>(2) as u64;
        let rcm: Vec<u8> = row.get(3);
        let witness: Vec<u8> = row.get(4);
        let scope: u32 = row.get(5);

        let diversifier = sapling_crypto::Diversifier(diversifier.try_into().unwrap());
        let fvk = sapling_dfvk_to_fvk(scope, dfvk);
        let recipient = fvk.vk.to_payment_address(diversifier).unwrap();

        let value = sapling_crypto::value::NoteValue::from_raw(value);

        let rseed =
            sapling_crypto::Rseed::BeforeZip212(Fr::from_bytes(&rcm.try_into().unwrap()).unwrap());

        let note = sapling_crypto::Note::from_parts(recipient, value, rseed);

        let (witness, _) = bincode::decode_from_slice::<Witness, _>(&witness, legacy()).unwrap();

        let auth_path = witness.build_auth_path(edge, empty_roots).unwrap();
        let mut mp = vec![];
        for i in 0..MERKLE_DEPTH as usize {
            mp.push(sapling_crypto::Node::from_bytes(auth_path.0[i]).unwrap());
        }

        assert_eq!(position, witness.position);
        let merkle_path =
            sapling_crypto::MerklePath::from_parts(mp, (witness.position as u64).into()).unwrap();

        (note, scope, merkle_path)
    })
    .fetch_one(connection)
    .await
    .context("retrieve sinput")?;

    Ok(r)
}

pub async fn get_orchard_vk(
    connection: &mut SqliteConnection,
    account: u32,
) -> Result<Option<orchard::keys::FullViewingKey>> {
    let vk = sqlx::query("SELECT xvk FROM orchard_accounts WHERE account = ?")
        .bind(account)
        .map(|row: SqliteRow| {
            let fvk: Vec<u8> = row.get(0);
            orchard::keys::FullViewingKey::read(&*fvk).unwrap()
        })
        .fetch_optional(&mut *connection)
        .await?;

    Ok(vk)
}

pub async fn get_orchard_note(
    connection: &mut SqliteConnection,
    id: u32,
    witness_height: u32,
    ovk: &orchard::keys::FullViewingKey,
    eo: &FragmentAuthPath,
    ero: &AuthPath,
    note_version: NoteVersion,
    rewind_to_position: Option<u32>,
) -> Result<(orchard::Note, orchard::tree::MerklePath)> {
    let (scope, position, diversifier, value, rcm, rho, witness, asset_base) = sqlx::query(
        "SELECT scope, position, diversifier, value, rcm, rho, witness,
                COALESCE(a.asset_base, X'0000000000000000000000000000000000000000000000000000000000000000') as asset_base
         FROM notes
         JOIN witnesses w ON notes.id_note = w.note
         LEFT JOIN assets a ON notes.id_asset = a.id_asset
         WHERE id_note = ? AND w.height = ?",
    )
    .bind(id)
    .bind(witness_height)
    .map(|row: SqliteRow| {
        let scope: Option<u8> = row.get(0);
        let position: u32 = row.get(1);
        let diversifier: Vec<u8> = row.get(2);
        let value: u64 = row.get::<i64, _>(3) as u64;
        let rcm: Vec<u8> = row.get(4);
        let rho: Vec<u8> = row.get(5);
        let witness: Vec<u8> = row.get(6);
        let asset_base: Vec<u8> = row.get(7);
        (scope, position, diversifier, value, rcm, rho, witness, asset_base)
    })
    .fetch_one(connection)
    .await
    .context("retrieve oinput")?;

    let scope = scope.unwrap_or(0);
    let scope = scope.orchard_scope();
    let (witness, _) = bincode::decode_from_slice::<Witness, _>(&witness, legacy()).unwrap();
    let witness = match rewind_to_position {
        Some(position) => {
            anyhow::ensure!(
                witness.position <= position,
                "Note position {} is after anchor edge position {position}",
                witness.position,
            );
            witness.rewind(position)
        }
        None => witness,
    };
    let rho = Rho::from_bytes(&rho.try_into().unwrap()).unwrap();

    let diversifer = orchard::keys::Diversifier::from_bytes(diversifier.try_into().unwrap());
    let recipient = ovk.address(diversifer, scope);
    let value = NoteValue::from_raw(value);
    let rseed = RandomSeed::from_bytes(rcm.try_into().unwrap(), &rho).unwrap();
    let zec_asset_base = [0u8; 32];
    let asset_base = if asset_base == zec_asset_base {
        AssetBase::zatoshi()
    } else {
        AssetBase::from_bytes(&asset_base.try_into().unwrap()).unwrap()
    };
    let note = Note::from_parts(recipient, value, asset_base, rho, rseed, note_version)
        .into_option()
        .unwrap();

    assert_eq!(witness.position, position);
    let auth_path = witness.build_auth_path(eo, ero).unwrap();
    let auth_path = auth_path
        .0
        .iter()
        .map(|a| MerkleHashOrchard::from_bytes(a).unwrap())
        .collect::<Vec<_>>();
    let auth_path: [MerkleHashOrchard; MERKLE_DEPTH as usize] = auth_path.try_into().unwrap();
    let merkle_path = orchard::tree::MerklePath::from_parts(witness.position, auth_path);

    Ok((note, merkle_path))
}

pub async fn get_birth_height(connection: &mut SqliteConnection, account: u32) -> Result<u32> {
    let (birth,): (u32,) = sqlx::query_as("SELECT birth FROM accounts WHERE id_account = ?")
        .bind(account)
        .fetch_one(connection)
        .await?;

    Ok(birth)
}

pub async fn get_account_full_address(
    network: &Network,
    connection: &mut SqliteConnection,
    account: u32,
    scope: u8,
    hw: u8,
) -> Result<String> {
    let taddress = sqlx::query(
        "SELECT ta.address FROM transparent_address_accounts ta
        JOIN accounts a ON ta.account = a.id_account AND ta.dindex = a.dindex
        AND ta.scope = 0
        WHERE ta.account = ?",
    )
    .bind(account)
    .map(|row: SqliteRow| {
        let taddress: String = row.get(0);
        TransparentAddress::decode(network, &taddress).unwrap()
    })
    .fetch_optional(&mut *connection)
    .await?;

    let saddress = sqlx::query(
        "SELECT sa.xvk, sa.address FROM sapling_accounts sa
        JOIN accounts a ON sa.account = a.id_account AND sa.account = ?",
    )
    .bind(account)
    .map(|row: SqliteRow| {
        let xvk: Vec<u8> = row.get(0);
        let address: String = row.get(1);
        let fvk = DiversifiableFullViewingKey::from_bytes(&xvk.try_into().unwrap()).unwrap();
        if scope == 1 && hw == 0 {
            // we do not need to derive a diversified change address
            // since they are not exposed to the user
            let (_, pa) = fvk.change_address();
            pa
        } else {
            PaymentAddress::decode(network, &address).unwrap()
        }
    })
    .fetch_optional(&mut *connection)
    .await?;

    let oaddress = sqlx::query(
        "SELECT a.dindex, oa.xvk FROM orchard_accounts oa
        JOIN accounts a ON oa.account = a.id_account AND oa.account = ?",
    )
    .bind(account)
    .map(|row: SqliteRow| {
        let dindex: u32 = row.get(0);
        let xvk: Vec<u8> = row.get(1);
        let fvk = FullViewingKey::read(&*xvk).unwrap();
        let scope = scope.orchard_scope();
        fvk.address_at(dindex, scope)
    })
    .fetch_optional(connection)
    .await?;

    let address = match (taddress, saddress, oaddress) {
        (Some(taddress), None, None) => taddress.encode(network),
        _ => {
            let ua =
                UnifiedAddress::from_receivers(oaddress, saddress, taddress, None, None).unwrap();
            ua.encode(network)
        }
    };

    Ok(address)
}

pub async fn generate_next_dindex(
    network: &Network,
    connection: &mut SqliteConnection,
    account: u32,
) -> Result<u32> {
    let mut db_tx = connection.begin().await?;
    let ledger = get_ledger(&mut db_tx, account).await?;
    let (aindex, mut dindex): (u32, u32) =
        sqlx::query_as("SELECT aindex, dindex FROM accounts WHERE id_account = ?")
            .bind(account)
            .fetch_one(&mut *db_tx)
            .await?;
    let hw = get_account_hw(&mut db_tx, account).await?;
    // Next Sapling address. Some dindex must be skipped because they do not
    // correspond to a valid sapling address
    let svk = get_sapling_vk(&mut db_tx, account).await?;
    if let Some(svk) = svk.as_ref() {
        dindex += 1;
        let address = if hw != 0 {
            let (di, address) = ledger
                .get_hw_next_diversifier_address(network, aindex, dindex)
                .await?;
            dindex = di;
            address
        } else {
            let (di, address) = svk.find_address(dindex.into()).unwrap();
            dindex = di.try_into()?;
            address.encode(network)
        };
        sqlx::query("UPDATE sapling_accounts SET address = ?2 WHERE account = ?1")
            .bind(account)
            .bind(&address)
            .execute(&mut *db_tx)
            .await?;
    } else {
        // without sapling, any dindex is ok, just increment
        dindex += 1;
    }

    sqlx::query("UPDATE accounts SET dindex = ? WHERE id_account = ?")
        .bind(dindex)
        .bind(account)
        .execute(&mut *db_tx)
        .await?;

    let tkeys = select_account_transparent(&mut db_tx, account, dindex).await?;
    let (sk, pk, address) = match tkeys.xvk {
        Some(xvk) => {
            let sk = tkeys
                .xsk
                .as_ref()
                .map(|tsk| derive_transparent_sk(tsk, 0, dindex).unwrap());
            let (pk, address) = derive_transparent_address(&xvk, 0, dindex, false)?;
            (sk, pk, Some(address))
        }
        None if hw != 0 => {
            let (pk, address) = ledger
                .get_hw_transparent_address(network, aindex, 0, dindex)
                .await?;
            (None, pk, Some(address))
        }
        _ => (None, vec![], None),
    };

    if let Some(address) = address {
        store_account_transparent_addr(
            &mut db_tx,
            account,
            0,
            dindex,
            sk,
            &pk,
            &address.encode(network),
            false,
        )
        .await?;
    }
    db_tx.commit().await?;

    Ok(dindex)
}

/// The highest change index while nothing has paid it, else a new one: planning without
/// broadcasting must not walk the unused change run past the restore gap limit.
pub async fn unused_change_address(
    network: &Network,
    connection: &mut SqliteConnection,
    account: u32,
) -> Result<Option<String>> {
    let highest: Option<String> = sqlx::query_scalar(
        "SELECT address FROM transparent_address_accounts
        WHERE account = ? AND scope = 1 ORDER BY dindex DESC LIMIT 1",
    )
    .bind(account)
    .fetch_optional(&mut *connection)
    .await?;
    if let Some(address) = highest {
        if !transparent_address_is_used(&mut *connection, account, &address).await? {
            return Ok(Some(address));
        }
    }
    generate_next_transparent_address(network, connection, account, 1).await
}

/// Retries of an index lost to a concurrent allocation before giving up.
const ADDRESS_ALLOCATION_ATTEMPTS: u32 = 8;

/// Next receive-scope transparent address, WITHOUT moving the account's default address the
/// way [`generate_next_dindex`] does — the receive screen has to keep showing the same one.
pub async fn generate_next_receive_address(
    network: &Network,
    connection: &mut SqliteConnection,
    account: u32,
) -> Result<Option<String>> {
    generate_next_transparent_address(network, connection, account, 0).await
}

/// A receive address chosen for the caller, with the coverage statement that describes the very
/// same instant — both read under one lock, so no trim can land between them.
pub struct NextUnusedAddress {
    pub address: String,
    pub certified: bool,
    pub gap: u32,
}

/// The lowest receive-scope index of `account` above `min_index_exclusive` that is neither used
/// nor in `excluded`, stored so `transparent_sync` picks it up. `None` when the account has no
/// transparent key.
///
/// Candidates are derived, not read: discovery only stores addresses with history, so a wallet
/// used at 0 and 2 has no row for 1 and a stored-rows-only query would answer 3.
///
/// `excluded` is a caller contract — every address handed out and not yet seen used must be in
/// it. "Reserved for a swap payout" is knowledge the SDK does not have and must not invent.
///
/// The account's default address is left where it is.
pub async fn next_unused_receive_address(
    network: &Network,
    connection: &mut SqliteConnection,
    account: u32,
    excluded: &[String],
    min_index_exclusive: Option<u32>,
) -> Result<Option<NextUnusedAddress>> {
    let (xsk, xvk) = get_transparent_keys(connection, account).await?;
    let Some(tvk) = xvk.as_ref() else {
        return Ok(None);
    };

    let max_stored: Option<u32> = sqlx::query_scalar(
        "SELECT MAX(dindex) FROM transparent_address_accounts WHERE account = ? AND scope = 0",
    )
    .bind(account)
    .fetch_one(&mut *connection)
    .await?;

    // Pigeonhole bound, and the reason there is no fallback branch: above the floor at most
    // `MAX(stored dindex) - floor` candidates can be used and at most `excluded.len()` more
    // reserved, so the last index of this range can be neither.
    let last = max_stored
        .max(min_index_exclusive)
        .map_or(0, |dindex| dindex + 1)
        + excluded.len() as u32;
    let first = min_index_exclusive.map_or(0, |floor| floor + 1);
    for dindex in first..=last {
        let (pk, address) = derive_transparent_address(tvk, 0, dindex, false)?;
        let address = address.encode(network);
        if excluded.iter().any(|reserved| reserved == &address)
            || transparent_address_is_used(&mut *connection, account, &address).await?
        {
            continue;
        }

        store_derived_transparent_address(
            &mut *connection,
            account,
            xsk.as_ref(),
            0,
            dindex,
            &pk,
            &address,
        )
        .await?;
        let coverage = read_transparent_coverage(&mut *connection, account).await?;

        return Ok(Some(NextUnusedAddress {
            address,
            certified: coverage.certified,
            gap: coverage.gap,
        }));
    }

    Err(anyhow!(
        "no unused receive address for account {account} within the pigeonhole bound {last}"
    ))
}

/// `None` when the account has no transparent key, so no such address exists.
async fn generate_next_transparent_address(
    network: &Network,
    connection: &mut SqliteConnection,
    account: u32,
    scope: u32,
) -> Result<Option<String>> {
    let (xsk, xvk) = get_transparent_keys(connection, account).await?;

    if let Some(tvk) = xvk.as_ref() {
        // A concurrent allocation can claim the index between the SELECT and the INSERT; the
        // unique constraint rejects the loser, which then retries with a fresh index.
        for _ in 0..ADDRESS_ALLOCATION_ATTEMPTS {
            let dindex = sqlx::query(
                "SELECT MAX(dindex) FROM transparent_address_accounts WHERE account = ? AND scope = ?",
            )
            .bind(account)
            .bind(scope)
            .map(|row: SqliteRow| row.get::<Option<u32>, _>(0))
            .fetch_one(&mut *connection)
            .await?
            .map_or(0, |dindex| dindex + 1);

            let (pk, address) = derive_transparent_address(tvk, scope, dindex, false)?;
            let address = address.encode(network);

            let stored = store_derived_transparent_address(
                &mut *connection,
                account,
                xsk.as_ref(),
                scope,
                dindex,
                &pk,
                &address,
            )
            .await?;

            if stored {
                return Ok(Some(address));
            }
        }

        return Err(anyhow!(
            "Could not allocate a transparent address for account {account}, scope {scope}"
        ));
    }

    Ok(None)
}

/// Stores every receive-scope address of `account` above the highest stored index through
/// `through`, in one transaction, so `transparent_sync` polls them. Returns how many rows it
/// created; 0 when the account has no transparent key.
pub async fn reserve_receive_addresses_through(
    network: &Network,
    connection: &mut SqliteConnection,
    account: u32,
    through: u32,
) -> Result<u32> {
    let mut db_tx = connection.begin().await?;
    let (xsk, xvk) = get_transparent_keys(&mut db_tx, account).await?;
    let Some(tvk) = xvk.as_ref() else {
        return Ok(0);
    };

    let first = highest_stored_dindex(&mut db_tx, account, 0)
        .await?
        .map_or(0, |dindex| dindex + 1);
    let mut created = 0;
    for dindex in first..=through {
        let (pk, address) = derive_transparent_address(tvk, 0, dindex, false)?;
        if store_derived_transparent_address(
            &mut db_tx,
            account,
            xsk.as_ref(),
            0,
            dindex,
            &pk,
            &address.encode(network),
        )
        .await?
        {
            created += 1;
        }
    }
    db_tx.commit().await?;

    Ok(created)
}

/// Stores the row of an address the caller has already derived; `false` when it exists already.
async fn store_derived_transparent_address(
    connection: &mut SqliteConnection,
    account: u32,
    xsk: Option<&AccountPrivKey>,
    scope: u32,
    dindex: u32,
    pk: &[u8],
    address: &str,
) -> Result<bool> {
    let sk = xsk
        .map(|tsk| derive_transparent_sk(tsk, scope, dindex))
        .transpose()?;
    store_account_transparent_addr(connection, account, scope, dindex, sk, pk, address, false).await
}

async fn get_transparent_keys(
    connection: &mut SqliteConnection,
    account: u32,
) -> Result<(Option<AccountPrivKey>, Option<AccountPubKey>)> {
    let tkeys = sqlx::query("SELECT xsk, xvk FROM transparent_accounts WHERE account = ?")
        .bind(account)
        .map(|row: SqliteRow| {
            let xsk: Option<Vec<u8>> = row.get(0);
            let xvk: Option<Vec<u8>> = row.get(1);
            let xsk = xsk.map(|xsk| AccountPrivKey::from_bytes(&xsk).unwrap());
            let xvk = xvk.map(|xvk| AccountPubKey::deserialize(&xvk.try_into().unwrap()).unwrap());
            (xsk, xvk)
        })
        .fetch_optional(&mut *connection)
        .await?;
    let (xsk, xvk) = match tkeys {
        Some((xsk, xvk)) => (xsk, xvk),
        None => (None, None),
    };
    Ok((xsk, xvk))
}

pub async fn get_addresses(
    network: &Network,
    connection: &mut SqliteConnection,
    account: u32,
    ua_pools: u8,
) -> Result<Addresses> {
    let dindex = crate::db::get_account_dindex(connection, account).await?;
    let diversifier_index = dindex;

    let tkeys = crate::db::select_account_transparent(connection, account, dindex).await?;
    let skeys = crate::db::select_account_sapling(network, connection, account).await?;
    let okeys = crate::db::select_account_orchard(connection, account).await?;

    let taddr = tkeys
        .xvk
        .as_ref()
        .map(|xvk| derive_transparent_address(xvk, 0, dindex, false).unwrap().1);

    let dindex = dindex as u64;
    let saddr = skeys.address;
    let oaddr = okeys
        .xvk
        .as_ref()
        .map(|xvk| xvk.address_at(dindex, orchard::keys::Scope::External));

    let ua_orchard = UnifiedAddress::from_receivers(oaddr, None, None, None, None);

    let ua_o = if ua_pools & 4 != 0 { oaddr } else { None };
    let ua_s = if ua_pools & 2 != 0 { saddr } else { None };
    let ua_t = if ua_pools & 1 != 0 { taddr } else { None };
    let ua = if ua_o.is_some() || ua_s.is_some() {
        UnifiedAddress::from_receivers(ua_o, ua_s, ua_t, None, None)
    } else {
        None
    };

    // final fallback if we have a transparent address from a BIP 38 secret key
    let taddr = taddr.map(|x| x.encode(&network)).or(tkeys.address);

    let addresses = Addresses {
        taddr,
        saddr: saddr.map(|x| x.encode(&network)),
        oaddr: ua_orchard.map(|x| x.encode(&network)),
        ua: ua.map(|x| x.encode(&network)),
        diversifier_index,
    };

    Ok(addresses)
}

pub async fn reset_sync(
    network: &Network,
    connection: &mut SqliteConnection,
    account: u32,
) -> Result<()> {
    let birth_height = sqlx::query("SELECT birth FROM accounts WHERE id_account = ?")
        .bind(account)
        .map(|row: SqliteRow| row.get::<u32, _>(0))
        .fetch_one(&mut *connection)
        .await?;
    trim_sync_data(&mut *connection, account, 0).await?;
    // A full rescan from birth re-derives every catch-up from what the new walk drops, so nothing
    // is owed against markers at 0; walks still in flight were started against the old state.
    crate::db::clear_catch_up_debts(&mut *connection, account).await?;
    crate::db::retire_transparent_walks(&mut *connection, account).await?;
    init_sync_heights(network, &mut *connection, account, birth_height).await?;
    Ok(())
}

pub async fn init_sync_heights(
    network: &Network,
    connection: &mut SqliteConnection,
    account: u32,
    birth_height: u32,
) -> Result<()> {
    let max_pool = if network.activation_height(NetworkUpgrade::Nu6_3).is_some() {
        4
    } else {
        3
    };
    for pool in 0..max_pool {
        let activation_height: u32 = match pool {
            0 => 0,
            1 => network
                .activation_height(NetworkUpgrade::Sapling)
                .unwrap()
                .into(),
            2 => network
                .activation_height(NetworkUpgrade::Nu5)
                .unwrap()
                .into(),
            3 => network
                .activation_height(NetworkUpgrade::Nu6_3)
                .unwrap()
                .into(),
            _ => unreachable!(),
        };
        sqlx::query("UPDATE sync_heights SET height = ?3 WHERE account = ?1 AND pool = ?2")
            .bind(account)
            .bind(pool)
            .bind(birth_height.max(activation_height))
            .execute(&mut *connection)
            .await?;
    }
    Ok(())
}

pub(crate) fn asset_display(
    id_asset: Option<i32>,
    asset_name: Option<String>,
    asset_desc_hash: Option<Vec<u8>>,
) -> String {
    match id_asset {
        Some(_) => asset_name.filter(|n| !n.is_empty()).unwrap_or_else(|| {
            asset_desc_hash
                .map(|h| hex::encode(&h[..8.min(h.len())]))
                .unwrap_or_else(|| "ZSA".to_string())
        }),
        None => "ZEC".to_string(),
    }
}

pub async fn get_tx_details(
    connection: &mut SqliteConnection,
    account: u32,
    id_tx: u32,
) -> Result<TxAccount> {
    let mut tx = sqlx::query(
        "SELECT txid, height, time, price, category FROM transactions t
        WHERE account = ? AND id_tx = ?",
    )
    .bind(account)
    .bind(id_tx)
    .map(|row: SqliteRow| {
        let txid: Vec<u8> = row.get(0);
        let height: u32 = row.get(1);
        let time: u32 = row.get(2);
        let price: Option<f64> = row.get(3);
        let category: Option<u32> = row.get(4);
        TxAccount {
            id: id_tx,
            account,
            txid,
            height,
            time,
            price,
            category,
            notes: vec![],
            spends: vec![],
            outputs: vec![],
            memos: vec![],
            user_memo: None,
        }
    })
    .fetch_one(&mut *connection)
    .await?;

    let notes = sqlx::query(
        "SELECT n.id_note, n.pool, n.height, n.tx, n.scope,
        n.diversifier, n.value, n.locked, m.memo_text, n.id_asset,
        a.asset_name, a.asset_desc_hash
        FROM notes n
        LEFT JOIN memos m ON n.id_note = m.note
        LEFT JOIN assets a ON n.id_asset = a.id_asset
        WHERE n.account = ? AND n.tx = ?",
    )
    .bind(account)
    .bind(tx.id)
    .map(|row: SqliteRow| {
        let id_note: u32 = row.get(0);
        let pool: u8 = row.get(1);
        let height: u32 = row.get(2);
        let tx: u32 = row.get(3);
        let scope: u8 = row.get(4);
        let diversifier: Option<Vec<u8>> = row.get(5);
        let value: u64 = row.get(6);
        let locked: bool = row.get(7);
        let memo = row.get(8);
        let id_asset: Option<i32> = row.get(9);
        let asset_name: Option<String> = row.get(10);
        let asset_desc_hash: Option<Vec<u8>> = row.get(11);
        TxNote {
            id: id_note,
            pool,
            height,
            tx,
            scope,
            diversifier,
            diversifier_index: None,
            value,
            locked,
            memo,
            id_asset: id_asset.map(|v| v as u32),
            asset_display: asset_display(id_asset, asset_name, asset_desc_hash),
        }
    })
    .fetch_all(&mut *connection)
    .await?;

    let outputs = sqlx::query(
        "SELECT o.id_output, o.pool, o.height, o.value, o.address,
                c.name as contact_name
         FROM outputs o
         LEFT JOIN contact_addresses ca ON o.address = ca.receiver AND o.pool = ca.pool
         LEFT JOIN contacts c ON ca.contact_id = c.id_contact
         WHERE o.account = ? AND o.tx = ?",
    )
    .bind(account)
    .bind(tx.id)
    .map(|row: SqliteRow| {
        let id_output: u32 = row.get(0);
        let pool: u8 = row.get(1);
        let height: u32 = row.get(2);
        let value: u64 = row.get(3);
        let address: String = row.get(4);
        let contact_name: Option<String> = row.get(5);
        TxOutput {
            id: id_output,
            pool,
            height,
            value,
            address,
            contact_name,
        }
    })
    .fetch_all(&mut *connection)
    .await?;

    let spends = sqlx::query(
        "SELECT s.id_note, s.pool, s.height, s.value,
        n.id_asset, a.asset_name, a.asset_desc_hash
        FROM spends s
        JOIN notes n ON s.id_note = n.id_note
        LEFT JOIN assets a ON n.id_asset = a.id_asset
        WHERE s.account = ? AND s.tx = ?",
    )
    .bind(account)
    .bind(tx.id)
    .map(|row: SqliteRow| {
        let id: u32 = row.get(0);
        let pool: u8 = row.get(1);
        let height: u32 = row.get(2);
        let value: i64 = row.get(3);
        let id_asset: Option<i32> = row.get(4);
        let asset_name: Option<String> = row.get(5);
        let asset_desc_hash: Option<Vec<u8>> = row.get(6);
        TxSpend {
            id,
            pool,
            height,
            value: -value as u64,
            id_asset: id_asset.map(|v| v as u32),
            asset_display: asset_display(id_asset, asset_name, asset_desc_hash),
        }
    })
    .fetch_all(&mut *connection)
    .await?;

    let memos = sqlx::query(
        "SELECT note, output, pool, memo_text, memo_bytes FROM memos
        WHERE account = ? AND tx = ?",
    )
    .bind(account)
    .bind(tx.id)
    .map(|row: SqliteRow| {
        let note: Option<u32> = row.get(0);
        let output: Option<u32> = row.get(1);
        let pool: u8 = row.get(2);
        let memo: Option<String> = row.get(3);
        let memo_bytes: Vec<u8> = row.get(4);
        TxMemo {
            note,
            output,
            pool,
            memo,
            memo_bytes,
        }
    })
    .fetch_all(&mut *connection)
    .await?;

    tx.notes = notes;
    tx.spends = spends;
    tx.memos = memos;
    tx.outputs = outputs;

    let user_memo: Option<String> =
        sqlx::query("SELECT user_memo FROM user_memos WHERE account = ?1 AND id_tx = ?2")
            .bind(account)
            .bind(id_tx)
            .map(|row: SqliteRow| row.get(0))
            .fetch_optional(&mut *connection)
            .await?
            .flatten();
    tx.user_memo = user_memo;

    Ok(tx)
}

pub async fn get_account_frost_params(
    connection: &mut SqliteConnection,
    account: u32,
) -> Result<Option<FrostParams>> {
    let frost = sqlx::query("SELECT id, n, t FROM dkg_params WHERE account = ?")
        .bind(account)
        .map(|row: SqliteRow| {
            let id: u8 = row.get(0);
            let n: u8 = row.get(1);
            let t: u8 = row.get(2);
            FrostParams { id, n, t }
        })
        .fetch_optional(connection)
        .await?;

    Ok(frost)
}

pub async fn list_folders(connection: &mut SqliteConnection) -> Result<Vec<Folder>> {
    let folders = sqlx::query("SELECT id_folder, name FROM folders ORDER BY name")
        .map(|r: SqliteRow| Folder {
            id: r.get(0),
            name: r.get(1),
        })
        .fetch_all(connection)
        .await?;
    Ok(folders)
}

pub async fn create_new_folder(connection: &mut SqliteConnection, name: &str) -> Result<Folder> {
    sqlx::query("INSERT OR IGNORE INTO folders(name) VALUES (?1)")
        .bind(name)
        .execute(&mut *connection)
        .await?;
    let id = sqlx::query("SELECT id_folder FROM folders WHERE name = ?1")
        .bind(name)
        .map(|r: SqliteRow| r.get::<u32, _>(0))
        .fetch_one(&mut *connection)
        .await?;

    Ok(Folder {
        id,
        name: name.to_string(),
    })
}

pub async fn rename_folder(connection: &mut SqliteConnection, id: u32, name: &str) -> Result<()> {
    if sqlx::query("SELECT 1 FROM folders WHERE name = ?1")
        .bind(name)
        .fetch_optional(&mut *connection)
        .await?
        .is_some()
    {
        anyhow::bail!("Folder name already exists");
    }

    sqlx::query("UPDATE folders SET name = ?2 WHERE id_folder = ?1")
        .bind(id)
        .bind(name)
        .execute(connection)
        .await?;
    Ok(())
}

pub async fn delete_folders(connection: &mut SqliteConnection, ids: &[u32]) -> Result<()> {
    for id in ids {
        sqlx::query("UPDATE accounts SET folder = NULL where folder = ?1")
            .bind(id)
            .execute(&mut *connection)
            .await?;

        sqlx::query("DELETE FROM folders WHERE id_folder = ?1")
            .bind(id)
            .execute(&mut *connection)
            .await?;
    }
    Ok(())
}

pub async fn list_categories(connection: &mut SqliteConnection) -> Result<Vec<Category>> {
    let folders =
        sqlx::query("SELECT id_category, name, income FROM categories ORDER BY income, name")
            .map(|r: SqliteRow| Category {
                id: r.get(0),
                name: r.get(1),
                is_income: r.get(2),
            })
            .fetch_all(connection)
            .await?;
    Ok(folders)
}

pub async fn create_new_category(
    connection: &mut SqliteConnection,
    category: &Category,
) -> Result<u32> {
    sqlx::query("INSERT OR IGNORE INTO categories(name, income) VALUES (?1, ?2)")
        .bind(&category.name)
        .bind(category.is_income)
        .execute(&mut *connection)
        .await?;
    let id = sqlx::query("SELECT id_category FROM categories WHERE name = ?1")
        .bind(&category.name)
        .map(|r: SqliteRow| r.get::<u32, _>(0))
        .fetch_one(&mut *connection)
        .await?;

    Ok(id)
}

pub async fn rename_category(connection: &mut SqliteConnection, category: &Category) -> Result<()> {
    if sqlx::query("SELECT 1 FROM categories WHERE name = ?1")
        .bind(&category.name)
        .fetch_optional(&mut *connection)
        .await?
        .is_some()
    {
        anyhow::bail!("Category name already exists");
    }

    sqlx::query("UPDATE categories SET name = ?2, income = ?3 WHERE id_category = ?1")
        .bind(category.id)
        .bind(&category.name)
        .bind(category.is_income)
        .execute(connection)
        .await?;
    Ok(())
}

pub async fn delete_categories(connection: &mut SqliteConnection, ids: &[u32]) -> Result<()> {
    for id in ids {
        sqlx::query("UPDATE transactions SET category = NULL where category = ?1")
            .bind(id)
            .execute(&mut *connection)
            .await?;

        sqlx::query("DELETE FROM categories WHERE id_category = ?1")
            .bind(id)
            .execute(&mut *connection)
            .await?;
    }
    Ok(())
}

pub async fn has_transparent_pub_key(
    connection: &mut SqliteConnection,
    account: u32,
) -> Result<bool> {
    let r = sqlx::query("SELECT xvk FROM transparent_accounts WHERE account = ?1")
        .bind(account)
        .map(|r: SqliteRow| r.get::<Option<Vec<u8>>, _>(0))
        .fetch_optional(connection)
        .await?
        .flatten();
    Ok(r.is_some())
}

pub async fn has_pool(connection: &mut SqliteConnection, account: u32, pool: u8) -> Result<bool> {
    let has_pool = match pool {
        0 => sqlx::query("SELECT 1 FROM transparent_accounts WHERE account = ?1")
            .bind(account)
            .fetch_optional(connection)
            .await?
            .is_some(),
        1 => sqlx::query("SELECT 1 FROM sapling_accounts WHERE account = ?1")
            .bind(account)
            .fetch_optional(connection)
            .await?
            .is_some(),
        2 => sqlx::query("SELECT 1 FROM orchard_accounts WHERE account = ?1")
            .bind(account)
            .fetch_optional(connection)
            .await?
            .is_some(),
        3 => sqlx::query("SELECT 1 FROM orchard_accounts WHERE account = ?1")
            .bind(account)
            .fetch_optional(connection)
            .await?
            .is_some(),
        PQ_SOURCE => crate::pq::stored_address(connection, account)
            .await?
            .is_some(),
        _ => unreachable!(),
    };
    Ok(has_pool)
}

pub(crate) fn derive_sapling_address(
    network: &Network,
    sxvk: &DiversifiableFullViewingKey,
    dindex: u32,
) -> String {
    let address = sxvk.address(dindex.into()).unwrap();
    address.encode(network)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::db::tests::{
        blob, memory_db, non_null_rows, pre_can_sign_migration_db, SECRET_COLUMNS, VIEWING_COLUMNS,
    };
    use crate::db::{create_schema, get_account_can_sign, write_transparent_coverage};
    use bip32::{ChildNumber, ExtendedKeyAttrs, Prefix};
    use sha2::{Digest, Sha256};
    use zcash_keys::encoding::{encode_extended_full_viewing_key, encode_extended_spending_key};

    /// Published BIP-39 vector (all-zero entropy) — never holds funds.
    pub(crate) const TEST_PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    pub(crate) struct WatchOnlyKey {
        pub(crate) label: &'static str,
        pub(crate) key: String,
        /// Table and column carrying this form's viewing material after the restore.
        pub(crate) viewing: (&'static str, &'static str),
    }

    pub(crate) async fn restore(
        connection: &mut SqliteConnection,
        key: &str,
        aindex: u32,
        pools: Option<u8>,
    ) -> Result<u32> {
        let na = NewAccount {
            icon: None,
            name: "test".to_string(),
            restore: true,
            key: key.to_string(),
            passphrase: None,
            fingerprint: None,
            aindex,
            birth: Some(2_000_000),
            folder: String::new(),
            pools,
            use_internal: false,
            internal: false,
            ledger: false,
        };

        new_account(&Network::Main, connection, &na).await
    }

    fn ephemeral_address(dindex: u32) -> String {
        let tvk = test_usk(0)
            .transparent()
            .expect("transparent")
            .to_account_pubkey();
        let (_, address) = derive_transparent_address(&tvk, 2, dindex, false).expect("derive");
        address.encode(&Network::Main)
    }

    async fn stored_ephemeral_addresses(
        connection: &mut SqliteConnection,
        account: u32,
    ) -> Vec<(u32, String)> {
        sqlx::query_as(
            "SELECT dindex, address FROM transparent_address_accounts
            WHERE account = ? AND scope = 2 ORDER BY dindex",
        )
        .bind(account)
        .fetch_all(connection)
        .await
        .expect("ephemeral rows")
    }

    /// An own transaction with one transparent output to `address`, as its details store it.
    async fn own_output_to(
        connection: &mut SqliteConnection,
        account: u32,
        txid: u8,
        address: &str,
    ) {
        let id_tx: u32 = sqlx::query_scalar(
            "INSERT INTO transactions(txid, height, account) VALUES (?, 100, ?) RETURNING id_tx",
        )
        .bind(vec![txid])
        .bind(account)
        .fetch_one(&mut *connection)
        .await
        .expect("transaction");
        sqlx::query(
            "INSERT INTO outputs(account, height, tx, pool, vout, value, address)
            VALUES (?, 100, ?, 0, 0, 1000, ?)",
        )
        .bind(account)
        .bind(id_tx)
        .bind(address)
        .execute(connection)
        .await
        .expect("output");
    }

    #[tokio::test]
    async fn new_account_phrase_account_stores_ten_ephemeral_addresses() {
        let mut connection = memory_db().await;

        let account = restore(&mut connection, TEST_PHRASE, 0, None)
            .await
            .expect("restore");

        let expected: Vec<_> = (0..10).map(|d| (d, ephemeral_address(d))).collect();
        assert_eq!(
            stored_ephemeral_addresses(&mut connection, account).await,
            expected
        );
    }

    #[tokio::test]
    async fn new_account_without_transparent_pool_stores_no_ephemeral_address() {
        let mut connection = memory_db().await;

        let account = restore(&mut connection, TEST_PHRASE, 0, Some(6))
            .await
            .expect("restore");

        assert!(stored_ephemeral_addresses(&mut connection, account)
            .await
            .is_empty());
    }

    #[tokio::test]
    async fn refresh_ephemeral_addresses_index_eleven_seen_first_is_marked_once_the_gap_reaches_it()
    {
        let mut connection = memory_db().await;
        let account = restore(&mut connection, TEST_PHRASE, 0, None)
            .await
            .expect("restore");
        own_output_to(&mut connection, account, 1, &ephemeral_address(11)).await;

        refresh_ephemeral_addresses(&Network::Main, &mut connection, account)
            .await
            .expect("refresh");
        let before = ephemeral_high_water(&mut connection, account)
            .await
            .unwrap();
        for dindex in 0..=10 {
            own_output_to(
                &mut connection,
                account,
                dindex as u8 + 2,
                &ephemeral_address(dindex),
            )
            .await;
        }
        refresh_ephemeral_addresses(&Network::Main, &mut connection, account)
            .await
            .expect("refresh");

        assert_eq!(before, (None, None));
        assert_eq!(
            ephemeral_high_water(&mut connection, account)
                .await
                .unwrap(),
            (Some(11), Some(11))
        );
        assert_eq!(
            highest_stored_dindex(&mut connection, account, 2)
                .await
                .unwrap(),
            Some(21)
        );
    }

    #[test]
    fn derive_transparent_sk_ephemeral_scope_matches_the_ephemeral_address() {
        let tsk = test_usk(0).transparent().expect("transparent").clone();

        let sk: [u8; 32] = derive_transparent_sk(&tsk, 2, 3)
            .expect("secret key")
            .try_into()
            .expect("32 bytes");
        let (pk, _) =
            derive_transparent_address(&tsk.to_account_pubkey(), 2, 3, false).expect("address");

        let sk = SecretKey::from_bytes(&sk).expect("valid key");
        assert_eq!(PublicKey::from_secret_key(&sk).serialize().to_vec(), pk);
    }

    #[test]
    fn derive_transparent_address_hardened_index_is_an_error() {
        let pubkey = test_usk(0)
            .transparent()
            .expect("transparent")
            .to_account_pubkey();
        assert!(derive_transparent_address(&pubkey, 2, 1 << 31, false).is_err());
    }

    pub(crate) fn test_usk(aindex: u32) -> UnifiedSpendingKey {
        let aindex = AccountId::try_from(aindex).expect("account index");
        usk_from_phrase(&Network::Main, TEST_PHRASE, "", aindex)
            .expect("usk")
            .0
    }

    /// Account-level transparent `xpub` for `test_usk(0)` — the viewing-only counterpart
    /// `watch_only_keys` does not carry, since it only exercises what `new_account` stores.
    pub(crate) fn account_xpub() -> String {
        let data = test_usk(0)
            .transparent()
            .expect("transparent")
            .to_account_pubkey()
            .serialize();
        let chain_code: [u8; 32] = data[..32].try_into().expect("chain code");
        let public_key = PublicKey::from_slice(&data[32..]).expect("pubkey");
        let xpub = ExtendedPublicKey::new(
            public_key,
            ExtendedKeyAttrs {
                depth: 3,
                parent_fingerprint: [0xff, 0xff, 0xff, 0xff],
                child_number: ChildNumber::new(0, true).expect("child"),
                chain_code,
            },
        );
        xpub.to_extended_key(Prefix::XPUB).to_string()
    }

    /// Account-level Sapling EFVK for `test_usk(0)` — the viewing-only counterpart
    /// `watch_only_keys` does not carry.
    #[allow(deprecated)]
    pub(crate) fn account_efvk() -> String {
        let efvk = test_usk(0)
            .sapling()
            .expect("sapling")
            .to_extended_full_viewing_key();
        encode_extended_full_viewing_key(
            zcash_keys::constants::hrp_sapling_extended_full_viewing_key(
                Network::Main.network_type(),
            ),
            &efvk,
        )
    }

    /// The same seed in every non-mnemonic form `new_account` accepts.
    pub(crate) fn watch_only_keys() -> Vec<WatchOnlyKey> {
        let network = Network::Main;
        let usk = test_usk(0);
        let seed = bip39::Mnemonic::from_str(TEST_PHRASE)
            .expect("phrase")
            .to_seed("");

        let mut wif = vec![0x80u8];
        wif.extend_from_slice(
            &derive_transparent_sk(usk.transparent().expect("transparent"), 0, 0).expect("tsk"),
        );
        wif.push(0x01);

        vec![
            WatchOnlyKey {
                label: "ufvk",
                key: usk
                    .to_unified_full_viewing_key()
                    .encode(&network)
                    .expect("ufvk"),
                viewing: ("orchard_accounts", "xvk"),
            },
            WatchOnlyKey {
                label: "wif",
                key: bs58::encode(wif).with_check().into_string(),
                viewing: ("transparent_address_accounts", "pk"),
            },
            WatchOnlyKey {
                label: "tprv",
                key: ExtendedPrivateKey::<SecretKey>::new(&seed)
                    .expect("xprv")
                    .to_string(Prefix::XPRV)
                    .to_string(),
                viewing: ("transparent_accounts", "xvk"),
            },
            WatchOnlyKey {
                label: "sapling xsk",
                key: encode_extended_spending_key(
                    zcash_keys::constants::hrp_sapling_extended_spending_key(
                        network.network_type(),
                    ),
                    usk.sapling().expect("sapling"),
                ),
                viewing: ("sapling_accounts", "xvk"),
            },
        ]
    }

    #[tokio::test]
    async fn new_account_from_mnemonic_stores_viewing_keys_only() {
        let mut connection = memory_db().await;

        restore(&mut connection, TEST_PHRASE, 0, None)
            .await
            .expect("restore");

        for (table, column) in SECRET_COLUMNS {
            assert_eq!(
                non_null_rows(&mut connection, table, column).await,
                0,
                "{table}.{column}"
            );
        }
        for (table, column) in VIEWING_COLUMNS {
            assert!(
                blob(&mut connection, table, column).await.is_some(),
                "{table}.{column}"
            );
        }
    }

    #[tokio::test]
    async fn new_phrase_account_can_sign_after_can_sign_column_migration() {
        let mut connection = pre_can_sign_migration_db().await;
        create_schema(&mut connection).await.expect("migration");

        let account = restore(&mut connection, TEST_PHRASE, 0, None)
            .await
            .expect("restore");

        assert!(get_account_can_sign(&mut connection, account)
            .await
            .expect("can sign"));
    }

    #[tokio::test]
    async fn new_account_from_watch_only_key_stores_viewing_material_only() {
        for WatchOnlyKey {
            label,
            key,
            viewing: (table, column),
        } in watch_only_keys()
        {
            let mut connection = memory_db().await;

            restore(&mut connection, &key, 0, None)
                .await
                .unwrap_or_else(|error| panic!("{label}: {error}"));

            for (secret_table, secret_column) in SECRET_COLUMNS {
                assert_eq!(
                    non_null_rows(&mut connection, secret_table, secret_column).await,
                    0,
                    "{label}: {secret_table}.{secret_column}"
                );
            }
            assert!(
                blob(&mut connection, table, column).await.is_some(),
                "{label}: {table}.{column}"
            );
        }
    }

    #[tokio::test]
    async fn new_account_from_wif_stores_the_address() {
        let mut connection = memory_db().await;
        let wif = watch_only_keys()
            .into_iter()
            .find(|k| k.label == "wif")
            .expect("wif vector");

        restore(&mut connection, &wif.key, 0, None)
            .await
            .expect("restore");

        let address: String =
            sqlx::query_scalar("SELECT address FROM transparent_address_accounts")
                .fetch_one(&mut connection)
                .await
                .expect("address");
        assert!(address.starts_with("t1"), "{address}");
    }

    async fn sync_height_pools(connection: &mut SqliteConnection) -> Vec<u32> {
        sqlx::query_scalar("SELECT pool FROM sync_heights ORDER BY pool")
            .fetch_all(connection)
            .await
            .expect("sync heights")
    }

    /// A per-pool row is what keeps `MIN(height)` from following the transparent pool alone.
    #[tokio::test]
    async fn new_account_with_all_pools_tracks_a_sync_height_per_pool() {
        let mut connection = memory_db().await;

        restore(&mut connection, TEST_PHRASE, 0, None)
            .await
            .expect("restore");

        assert_eq!(sync_height_pools(&mut connection).await, vec![0, 1, 2]);
    }

    #[tokio::test]
    async fn new_account_with_the_transparent_pool_only_tracks_that_pool_alone() {
        let mut connection = memory_db().await;

        restore(&mut connection, TEST_PHRASE, 0, Some(1))
            .await
            .expect("restore");

        assert_eq!(sync_height_pools(&mut connection).await, vec![0]);
    }

    /// Pinned in Kotlin too: the JNI boundary must derive the very same key.
    const TEST_PHRASE_USK_SHA256: &str =
        "3fabc1d61f40e5cb045261c10c1e0c559f48f7305d19c4200716424846fd1285";

    #[test]
    fn derive_spending_key_matches_the_cross_language_vector() {
        let key = derive_spending_key(&Network::Main, TEST_PHRASE, None, 0).expect("derive");

        assert_eq!(hex::encode(Sha256::digest(&key)), TEST_PHRASE_USK_SHA256);
    }

    #[test]
    fn derive_spending_key_is_deterministic() {
        let first = derive_spending_key(&Network::Main, TEST_PHRASE, None, 0).expect("derive");
        let second = derive_spending_key(&Network::Main, TEST_PHRASE, None, 0).expect("derive");

        assert_eq!(first, second);
        assert!(!first.is_empty());
    }

    #[test]
    fn derive_spending_key_differs_per_account_index_and_passphrase() {
        let base = derive_spending_key(&Network::Main, TEST_PHRASE, None, 0).expect("derive");
        let other_index =
            derive_spending_key(&Network::Main, TEST_PHRASE, None, 1).expect("derive");
        let peppered =
            derive_spending_key(&Network::Main, TEST_PHRASE, Some("pepper"), 0).expect("derive");

        assert_ne!(base, other_index);
        assert_ne!(base, peppered);
    }

    #[test]
    fn derive_spending_key_invalid_phrase_errors() {
        assert!(derive_spending_key(&Network::Main, "not a mnemonic", None, 0).is_err());
    }

    #[test]
    fn derive_spending_key_account_index_out_of_range_errors() {
        assert!(derive_spending_key(&Network::Main, TEST_PHRASE, None, 0x8000_0000).is_err());
    }

    /// The external address at dindex 0 that a transparent account key controls.
    fn account_key_taddr(tvk: &AccountPubKey) -> String {
        let (_, address) = derive_transparent_address(tvk, 0, 0, false).expect("address");
        address.encode(&Network::Main)
    }

    /// The same address, reached through the import path an external wallet would use.
    fn imported_taddr(xprv: &str) -> String {
        let xsk = ExtendedPrivateKey::<SecretKey>::from_str(xprv).expect("xprv");
        account_key_taddr(&AccountPrivKey::from_extended_privkey(xsk).to_account_pubkey())
    }

    fn exported_account_key(phrase: &str, passphrase: Option<&str>) -> String {
        derive_transparent_account_key(&Network::Main, phrase, passphrase).expect("derive")
    }

    #[test]
    fn derive_transparent_account_key_controls_the_accounts_own_transparent_address() {
        let exported = exported_account_key(TEST_PHRASE, None);

        assert_eq!(
            imported_taddr(&exported),
            account_key_taddr(
                &test_usk(0)
                    .transparent()
                    .expect("transparent")
                    .to_account_pubkey()
            )
        );
    }

    #[test]
    fn derive_transparent_account_key_matches_the_hand_derived_bip44_node() {
        assert_eq!(exported_account_key(TEST_PHRASE, None), account_xprv());
    }

    #[test]
    fn derive_transparent_account_key_is_importable_as_an_account_xprv() {
        assert!(is_account_xprv(
            &Network::Main,
            &exported_account_key(TEST_PHRASE, None)
        ));
    }

    #[test]
    fn derive_transparent_account_key_non_english_phrase_controls_its_own_address() {
        for phrase in [SPANISH_TEST_PHRASE, CHINESE_TEST_PHRASE] {
            let (usk, _) = usk_and_fingerprint(phrase).expect("usk");

            assert_eq!(
                imported_taddr(&exported_account_key(phrase, None)),
                account_key_taddr(&usk.transparent().expect("transparent").to_account_pubkey()),
                "{phrase}"
            );
        }
    }

    #[test]
    fn derive_transparent_account_key_testnet_uses_coin_type_1_and_the_testnet_prefix() {
        let exported =
            derive_transparent_account_key(&Network::Test, TEST_PHRASE, None).expect("derive");

        assert_eq!(exported, account_key(1).to_string(Prefix::TPRV).to_string());
    }

    #[test]
    fn derive_transparent_account_key_passphrase_controls_the_passphrased_address() {
        let peppered = exported_account_key(TEST_PHRASE, Some("pepper"));
        let (usk, _) =
            usk_from_phrase(&Network::Main, TEST_PHRASE, "pepper", AccountId::ZERO).expect("usk");

        assert_ne!(peppered, exported_account_key(TEST_PHRASE, None));
        assert_eq!(
            imported_taddr(&peppered),
            account_key_taddr(&usk.transparent().expect("transparent").to_account_pubkey())
        );
    }

    /// Zero-entropy vectors from the Spanish and both Chinese wordlists, generated once
    /// from the lists themselves. The Chinese one is the ambiguous class: its twelve words
    /// exist in both Chinese lists, at identical indices.
    const SPANISH_TEST_PHRASE: &str =
        "ábaco ábaco ábaco ábaco ábaco ábaco ábaco ábaco ábaco ábaco ábaco abierto";
    const CHINESE_TEST_PHRASE: &str = "的 的 的 的 的 的 的 的 的 的 的 在";

    /// Computed outside this crate from the published BIP-39 vector.
    const TEST_PHRASE_SEED: &str =
        "5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc1\
         9a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4";
    const TEST_PHRASE_SEED_FINGERPRINT: &str =
        "21ed3d7882c7e37fe012b54a6408048048cb09782d4b2938617da793ccd27815";

    fn usk_and_fingerprint(phrase: &str) -> Result<(UnifiedSpendingKey, SeedFingerprint)> {
        let aindex = AccountId::try_from(0u32).expect("account index");
        usk_from_phrase(&Network::Main, phrase, "", aindex)
    }

    #[test]
    fn usk_from_phrase_spanish_phrase_derives_a_key() {
        assert!(usk_and_fingerprint(SPANISH_TEST_PHRASE).is_ok());
    }

    #[test]
    fn usk_from_phrase_chinese_shared_words_phrase_derives_a_key() {
        assert!(usk_and_fingerprint(CHINESE_TEST_PHRASE).is_ok());
    }

    #[test]
    fn usk_from_phrase_english_phrase_pins_seed_and_fingerprint() {
        let seed = crate::key::parse_mnemonic(TEST_PHRASE)
            .expect("english phrase")
            .to_seed("");
        let (_, fingerprint) = usk_and_fingerprint(TEST_PHRASE).expect("usk");

        assert_eq!(hex::encode(seed), TEST_PHRASE_SEED);
        assert_eq!(
            hex::encode(fingerprint.to_bytes()),
            TEST_PHRASE_SEED_FINGERPRINT
        );
    }

    #[tokio::test]
    async fn derive_ufvk_matches_the_account_restored_from_the_same_phrase() {
        let mut connection = memory_db().await;
        let account = restore(&mut connection, TEST_PHRASE, 0, None)
            .await
            .expect("restore");

        let stored = crate::key::get_account_ufvk(&Network::Main, &mut connection, account, 7)
            .await
            .expect("stored ufvk");

        assert_eq!(
            stored,
            derive_ufvk(&Network::Main, TEST_PHRASE, None, 0).expect("derive")
        );
    }

    #[test]
    fn derive_ufvk_differs_per_account_index_and_passphrase() {
        let base = derive_ufvk(&Network::Main, TEST_PHRASE, None, 0).expect("derive");
        let other_index = derive_ufvk(&Network::Main, TEST_PHRASE, None, 1).expect("derive");
        let peppered = derive_ufvk(&Network::Main, TEST_PHRASE, Some("pepper"), 0).expect("derive");

        assert_ne!(base, other_index);
        assert_ne!(base, peppered);
    }

    #[test]
    fn derive_ufvk_invalid_phrase_errors() {
        assert!(derive_ufvk(&Network::Main, "not a mnemonic", None, 0).is_err());
    }

    async fn account_taddress(connection: &mut SqliteConnection, account: u32) -> Option<String> {
        sqlx::query_scalar(
            "SELECT ta.address FROM transparent_address_accounts ta
            JOIN accounts a ON ta.account = a.id_account AND ta.dindex = a.dindex AND ta.scope = 0
            WHERE ta.account = ?",
        )
        .bind(account)
        .fetch_optional(&mut *connection)
        .await
        .expect("account address")
    }

    async fn scope_of(connection: &mut SqliteConnection, address: &str) -> u32 {
        sqlx::query_scalar("SELECT scope FROM transparent_address_accounts WHERE address = ?")
            .bind(address)
            .fetch_one(&mut *connection)
            .await
            .expect("scope")
    }

    #[tokio::test]
    async fn generate_next_receive_address_returns_a_fresh_address_each_call() {
        let mut connection = memory_db().await;
        let account = restore(&mut connection, TEST_PHRASE, 0, None)
            .await
            .expect("restore");
        let own = account_taddress(&mut connection, account)
            .await
            .expect("own address");

        let first = generate_next_receive_address(&Network::Main, &mut connection, account)
            .await
            .expect("first")
            .expect("some");
        let second = generate_next_receive_address(&Network::Main, &mut connection, account)
            .await
            .expect("second")
            .expect("some");

        assert_ne!(first, second);
        assert_ne!(first, own);
        assert_ne!(second, own);
        assert_eq!(scope_of(&mut connection, &first).await, 0);
        assert_eq!(scope_of(&mut connection, &second).await, 0);
    }

    #[tokio::test]
    async fn generate_next_receive_address_leaves_the_account_address_alone() {
        let mut connection = memory_db().await;
        let account = restore(&mut connection, TEST_PHRASE, 0, None)
            .await
            .expect("restore");
        let before = get_account_full_address(&Network::Main, &mut connection, account, 0, 0)
            .await
            .expect("address before");

        generate_next_receive_address(&Network::Main, &mut connection, account)
            .await
            .expect("generate");

        let after = get_account_full_address(&Network::Main, &mut connection, account, 0, 0)
            .await
            .expect("address after");
        assert_eq!(before, after);
    }

    async fn transparent_xvk(connection: &mut SqliteConnection, account: u32) -> AccountPubKey {
        let (_, xvk) = get_transparent_keys(connection, account)
            .await
            .expect("keys");

        xvk.expect("the fixture account has a transparent key")
    }

    /// The receive-scope address `account` derives at `dindex`, stored or not.
    async fn receive_address_at(
        connection: &mut SqliteConnection,
        account: u32,
        dindex: u32,
    ) -> String {
        let xvk = transparent_xvk(connection, account).await;
        let (_, address) = derive_transparent_address(&xvk, 0, dindex, false).expect("derive");

        address.encode(&Network::Main)
    }

    /// A stored row and nothing else — what the legacy `MAX(dindex) + 1` allocator leaves behind.
    async fn store_receive_row(
        connection: &mut SqliteConnection,
        account: u32,
        dindex: u32,
    ) -> String {
        let xvk = transparent_xvk(connection, account).await;
        let (pk, address) = derive_transparent_address(&xvk, 0, dindex, false).expect("derive");
        let address = address.encode(&Network::Main);
        store_account_transparent_addr(connection, account, 0, dindex, None, &pk, &address, false)
            .await
            .expect("store");

        address
    }

    /// A stored row plus a transparent note at height 100 — the wallet's definition of "used".
    async fn mark_used(connection: &mut SqliteConnection, account: u32, dindex: u32) -> String {
        let address = store_receive_row(connection, account, dindex).await;
        let id_taddress = crate::db::transparent_address_row(connection, account, 0, dindex)
            .await
            .expect("row query")
            .expect("row just stored")
            .0;
        sqlx::query(
            "INSERT INTO notes(height, account, pool, nullifier, tx, value, taddress)
             VALUES (100, ?1, 0, ?2, 0, 1000, ?3)",
        )
        .bind(account)
        .bind(dindex.to_le_bytes().to_vec())
        .bind(id_taddress)
        .execute(&mut *connection)
        .await
        .expect("transparent note");

        address
    }

    async fn select(
        connection: &mut SqliteConnection,
        account: u32,
        excluded: &[String],
    ) -> NextUnusedAddress {
        select_above(connection, account, excluded, None).await
    }

    async fn select_above(
        connection: &mut SqliteConnection,
        account: u32,
        excluded: &[String],
        min_index_exclusive: Option<u32>,
    ) -> NextUnusedAddress {
        next_unused_receive_address(
            &Network::Main,
            connection,
            account,
            excluded,
            min_index_exclusive,
        )
        .await
        .expect("select")
        .expect("the fixture account has a transparent key")
    }

    #[tokio::test]
    async fn next_unused_receive_address_returns_the_lowest_unused_index_across_a_gap() {
        let mut connection = memory_db().await;
        let account = restore(&mut connection, TEST_PHRASE, 0, None)
            .await
            .expect("restore");
        mark_used(&mut connection, account, 0).await;
        mark_used(&mut connection, account, 2).await;
        let expected = receive_address_at(&mut connection, account, 1).await;

        let answer = select(&mut connection, account, &[]).await;

        // d1 has no stored row, so a stored-rows-only query would have answered d3.
        assert_eq!(answer.address, expected);
    }

    /// Seen paid above the seam, with no note in the database yet: still not a fresh address.
    #[tokio::test]
    async fn next_unused_receive_address_skips_a_seen_used_address() {
        let mut connection = memory_db().await;
        let account = restore(&mut connection, TEST_PHRASE, 0, None)
            .await
            .expect("restore");
        sqlx::query(
            "UPDATE transparent_address_accounts SET seen_used = TRUE
            WHERE account = ? AND scope = 0 AND dindex = 0",
        )
        .bind(account)
        .execute(&mut connection)
        .await
        .expect("flag");
        let expected = receive_address_at(&mut connection, account, 1).await;

        let answer = select(&mut connection, account, &[]).await;

        assert_eq!(answer.address, expected);
    }

    #[tokio::test]
    async fn next_unused_receive_address_skips_an_excluded_address() {
        let mut connection = memory_db().await;
        let account = restore(&mut connection, TEST_PHRASE, 0, None)
            .await
            .expect("restore");
        mark_used(&mut connection, account, 0).await;
        let excluded = receive_address_at(&mut connection, account, 1).await;
        let expected = receive_address_at(&mut connection, account, 2).await;

        let answer = select(&mut connection, account, &[excluded.clone()]).await;

        assert_eq!(answer.address, expected);
        assert_ne!(answer.address, excluded);
    }

    #[tokio::test]
    async fn next_unused_receive_address_allocates_a_fresh_index_when_everything_is_used_or_excluded(
    ) {
        let mut connection = memory_db().await;
        let account = restore(&mut connection, TEST_PHRASE, 0, None)
            .await
            .expect("restore");
        mark_used(&mut connection, account, 0).await;
        mark_used(&mut connection, account, 1).await;
        let excluded = receive_address_at(&mut connection, account, 2).await;
        let expected = receive_address_at(&mut connection, account, 3).await;

        let answer = select(&mut connection, account, &[excluded]).await;

        assert_eq!(answer.address, expected);
        assert!(
            crate::db::transparent_address_row(&mut connection, account, 0, 3)
                .await
                .expect("row query")
                .is_some(),
            "the answer must be stored so transparent_sync picks it up"
        );
    }

    #[tokio::test]
    async fn next_unused_receive_address_does_not_return_an_excluded_address_beyond_the_stored_maximum(
    ) {
        let mut connection = memory_db().await;
        let account = restore(&mut connection, TEST_PHRASE, 0, None)
            .await
            .expect("restore");
        mark_used(&mut connection, account, 0).await;
        let reserved = vec![
            receive_address_at(&mut connection, account, 1).await,
            receive_address_at(&mut connection, account, 2).await,
        ];
        let expected = receive_address_at(&mut connection, account, 3).await;

        let answer = select(&mut connection, account, &reserved).await;

        // `MAX(dindex) + 1` is d1, which is reserved for a swap payout — the answer the removed
        // fallback would have given, and a second payment to a one-time address.
        assert_eq!(answer.address, expected);
        assert!(!reserved.contains(&answer.address));
    }

    #[tokio::test]
    async fn next_unused_receive_address_returns_a_stored_index_with_no_history_unless_it_is_excluded(
    ) {
        let mut connection = memory_db().await;
        let account = restore(&mut connection, TEST_PHRASE, 0, None)
            .await
            .expect("restore");
        mark_used(&mut connection, account, 0).await;
        let allocated = store_receive_row(&mut connection, account, 1).await;
        let after = receive_address_at(&mut connection, account, 2).await;

        // A row the legacy allocator stored and nobody has paid to *is* the lowest unused index;
        // the caller's exclusion list is the only thing that keeps it out of the answer.
        assert_eq!(
            select(&mut connection, account, &[]).await.address,
            allocated
        );
        assert_eq!(
            select(&mut connection, account, &[allocated]).await.address,
            after
        );
    }

    #[tokio::test]
    async fn next_unused_receive_address_without_a_transparent_key_returns_none() {
        let mut connection = memory_db().await;
        let account = restore(&mut connection, TEST_PHRASE, 0, Some(2))
            .await
            .expect("restore sapling-only account");

        let answer =
            next_unused_receive_address(&Network::Main, &mut connection, account, &[], None)
                .await
                .expect("select");

        assert!(answer.is_none());
    }

    #[tokio::test]
    async fn next_unused_receive_address_reports_certified_after_a_completed_walk() {
        let mut connection = memory_db().await;
        let account = restore(&mut connection, TEST_PHRASE, 0, None)
            .await
            .expect("restore");
        write_transparent_coverage(&mut connection, account, 100)
            .await
            .expect("a walk at gap 100 completed");

        let answer = select(&mut connection, account, &[]).await;

        assert!(answer.certified);
        assert_eq!(answer.gap, 100);
    }

    #[tokio::test]
    async fn next_unused_receive_address_reports_uncertified_after_a_trim() {
        let mut connection = memory_db().await;
        let account = restore(&mut connection, TEST_PHRASE, 0, None)
            .await
            .expect("restore");
        let used = mark_used(&mut connection, account, 0).await;
        write_transparent_coverage(&mut connection, account, 100)
            .await
            .expect("a walk at gap 100 completed");

        crate::sync::trim_sync_data(&mut connection, account, 50)
            .await
            .expect("a trim that deletes the used address's only note");

        let answer = select(&mut connection, account, &[]).await;
        assert_eq!(
            answer.address, used,
            "the note is gone, so d0 reads unused again"
        );
        assert!(
            !answer.certified,
            "the answer is no longer backed by a walk this database has seen"
        );
    }

    #[tokio::test]
    async fn next_unused_receive_address_reports_uncertified_when_no_walk_has_run() {
        let mut connection = memory_db().await;
        let account = restore(&mut connection, TEST_PHRASE, 0, None)
            .await
            .expect("restore");

        let answer = select(&mut connection, account, &[]).await;

        assert!(!answer.certified);
        assert_eq!(answer.gap, 0);
    }

    #[tokio::test]
    async fn next_unused_receive_address_with_a_floor_above_the_stored_rows_stores_the_next_index()
    {
        let mut connection = memory_db().await;
        let account = restore(&mut connection, TEST_PHRASE, 0, None)
            .await
            .expect("restore");
        let expected = receive_address_at(&mut connection, account, 6).await;

        let answer = select_above(&mut connection, account, &[], Some(5)).await;

        assert_eq!(answer.address, expected);
        assert!(
            crate::db::transparent_address_row(&mut connection, account, 0, 6)
                .await
                .expect("row query")
                .is_some(),
            "the answer must be stored so transparent_sync picks it up"
        );
    }

    #[tokio::test]
    async fn next_unused_receive_address_skips_an_unused_row_at_the_floor() {
        let mut connection = memory_db().await;
        let account = restore(&mut connection, TEST_PHRASE, 0, None)
            .await
            .expect("restore");
        store_receive_row(&mut connection, account, 1).await;
        let expected = receive_address_at(&mut connection, account, 2).await;

        let answer = select_above(&mut connection, account, &[], Some(1)).await;

        assert_eq!(answer.address, expected);
    }

    #[tokio::test]
    async fn next_unused_receive_address_with_a_floor_still_skips_an_excluded_address() {
        let mut connection = memory_db().await;
        let account = restore(&mut connection, TEST_PHRASE, 0, None)
            .await
            .expect("restore");
        let excluded = receive_address_at(&mut connection, account, 6).await;
        let expected = receive_address_at(&mut connection, account, 7).await;

        let answer = select_above(&mut connection, account, &[excluded], Some(5)).await;

        assert_eq!(answer.address, expected);
    }

    async fn receive_rows(
        connection: &mut SqliteConnection,
        account: u32,
    ) -> Vec<(u32, String, Vec<u8>, Option<Vec<u8>>)> {
        sqlx::query_as(
            "SELECT dindex, address, pk, sk FROM transparent_address_accounts
            WHERE account = ? AND scope = 0 ORDER BY dindex",
        )
        .bind(account)
        .fetch_all(&mut *connection)
        .await
        .expect("receive rows")
    }

    async fn reserve_through(connection: &mut SqliteConnection, account: u32, through: u32) -> u32 {
        reserve_receive_addresses_through(&Network::Main, connection, account, through)
            .await
            .expect("reserve")
    }

    #[tokio::test]
    async fn reserve_receive_addresses_through_creates_only_the_missing_rows() {
        let mut connection = memory_db().await;
        let account = restore(&mut connection, TEST_PHRASE, 0, None)
            .await
            .expect("restore");

        assert_eq!(reserve_through(&mut connection, account, 3).await, 3);
        let mut expected = vec![];
        for dindex in 0..=3 {
            expected.push(receive_address_at(&mut connection, account, dindex).await);
        }
        let stored: Vec<String> = receive_rows(&mut connection, account)
            .await
            .into_iter()
            .map(|(_, address, _, _)| address)
            .collect();
        assert_eq!(stored, expected);
    }

    #[tokio::test]
    async fn reserve_receive_addresses_through_is_idempotent() {
        let mut connection = memory_db().await;
        let account = restore(&mut connection, TEST_PHRASE, 0, None)
            .await
            .expect("restore");
        reserve_through(&mut connection, account, 3).await;

        assert_eq!(reserve_through(&mut connection, account, 3).await, 0);
        assert_eq!(reserve_through(&mut connection, account, 1).await, 0);
        assert_eq!(reserve_through(&mut connection, account, 5).await, 2);
        let dindexes: Vec<u32> = receive_rows(&mut connection, account)
            .await
            .into_iter()
            .map(|(dindex, _, _, _)| dindex)
            .collect();
        assert_eq!(dindexes, vec![0, 1, 2, 3, 4, 5]);
    }

    #[tokio::test]
    async fn reserve_receive_addresses_through_stores_the_row_the_allocator_would() {
        let mut connection = memory_db().await;
        let account = restore(&mut connection, TEST_PHRASE, 0, None)
            .await
            .expect("restore");
        reserve_through(&mut connection, account, 1).await;
        let reserved = receive_rows(&mut connection, account).await;
        sqlx::query("DELETE FROM transparent_address_accounts WHERE account = ? AND dindex = 1")
            .bind(account)
            .execute(&mut connection)
            .await
            .expect("drop the reserved row");

        generate_next_receive_address(&Network::Main, &mut connection, account)
            .await
            .expect("allocate")
            .expect("transparent key");

        assert_eq!(receive_rows(&mut connection, account).await, reserved);
    }

    #[tokio::test]
    async fn reserve_receive_addresses_through_rows_are_scanned_by_transparent_sync() {
        let mut connection = memory_db().await;
        let account = restore(&mut connection, TEST_PHRASE, 0, None)
            .await
            .expect("restore");
        reserve_through(&mut connection, account, 4).await;

        let scanned: Vec<String> =
            crate::db::transparent_addresses_to_scan(&mut connection, account, 0)
                .await
                .expect("scan set")
                .into_iter()
                .map(|(_, address)| address)
                .collect();

        for dindex in 0..=4 {
            let address = receive_address_at(&mut connection, account, dindex).await;
            assert!(
                scanned.contains(&address),
                "d{dindex} missing from {scanned:?}"
            );
        }
    }

    #[tokio::test]
    async fn reserve_receive_addresses_through_without_a_transparent_key_creates_nothing() {
        let mut connection = memory_db().await;
        let account = restore(&mut connection, TEST_PHRASE, 0, Some(2))
            .await
            .expect("restore sapling-only account");

        assert_eq!(reserve_through(&mut connection, account, 3).await, 0);
        assert!(receive_rows(&mut connection, account).await.is_empty());
    }

    #[tokio::test]
    async fn unused_change_address_uses_the_change_scope() {
        let mut connection = memory_db().await;
        let account = restore(&mut connection, TEST_PHRASE, 0, None)
            .await
            .expect("restore");

        let change = unused_change_address(&Network::Main, &mut connection, account)
            .await
            .expect("generate")
            .expect("some");

        assert_eq!(scope_of(&mut connection, &change).await, 1);
    }

    async fn highest_change_index(connection: &mut SqliteConnection, account: u32) -> u32 {
        sqlx::query_scalar(
            "SELECT MAX(dindex) FROM transparent_address_accounts WHERE account = ? AND scope = 1",
        )
        .bind(account)
        .fetch_one(connection)
        .await
        .expect("change index")
    }

    #[tokio::test]
    async fn unused_change_address_nothing_paid_it_returns_the_same_address() {
        let mut connection = memory_db().await;
        let account = restore(&mut connection, TEST_PHRASE, 0, None)
            .await
            .expect("restore");
        let first = unused_change_address(&Network::Main, &mut connection, account)
            .await
            .expect("generate");
        let highest = highest_change_index(&mut connection, account).await;

        let second = unused_change_address(&Network::Main, &mut connection, account)
            .await
            .expect("generate");

        assert_eq!(first, second);
        assert_eq!(
            highest_change_index(&mut connection, account).await,
            highest
        );
    }

    #[tokio::test]
    async fn unused_change_address_once_it_holds_a_note_returns_a_new_index() {
        let mut connection = memory_db().await;
        let account = restore(&mut connection, TEST_PHRASE, 0, None)
            .await
            .expect("restore");
        let first = unused_change_address(&Network::Main, &mut connection, account)
            .await
            .expect("generate");
        let highest = highest_change_index(&mut connection, account).await;
        sqlx::query(
            "INSERT INTO notes(height, account, pool, nullifier, tx, value, taddress)
            SELECT 100, account, 0, x'01', 0, 1000, id_taddress
            FROM transparent_address_accounts WHERE account = ?1 AND scope = 1 AND dindex = ?2",
        )
        .bind(account)
        .bind(highest)
        .execute(&mut connection)
        .await
        .expect("note");

        let second = unused_change_address(&Network::Main, &mut connection, account)
            .await
            .expect("generate");

        assert_ne!(first, second);
        assert_eq!(
            highest_change_index(&mut connection, account).await,
            highest + 1
        );
    }

    #[tokio::test]
    async fn generate_next_receive_address_without_transparent_key_returns_none() {
        let mut connection = memory_db().await;
        let account = restore(&mut connection, TEST_PHRASE, 0, Some(2))
            .await
            .expect("restore");

        let address = generate_next_receive_address(&Network::Main, &mut connection, account)
            .await
            .expect("generate");

        assert!(address.is_none());
    }
    /// Account-level transparent key (m/44'/133'/0') — the form an external wallet exports.
    pub(crate) fn account_xprv() -> String {
        account_key(133).to_string(Prefix::XPRV).to_string()
    }

    fn account_key(coin: u32) -> ExtendedPrivateKey<SecretKey> {
        let seed = bip39::Mnemonic::from_str(TEST_PHRASE)
            .expect("phrase")
            .to_seed("");
        let mut key = ExtendedPrivateKey::<SecretKey>::new(&seed).expect("master");
        for index in [44u32, coin, 0] {
            key = key
                .derive_child(ChildNumber::new(index, true).expect("child number"))
                .expect("derive");
        }
        key
    }

    /// [`account_xprv`]'s node re-serialized under another coin's or network's version bytes:
    /// same key material, foreign prefix.
    pub(crate) fn foreign_extended_keys() -> Vec<(&'static str, String)> {
        const LTPV: Prefix = Prefix::from_parts_unchecked("Ltpv", 0x019d9cfe);
        const LTUB: Prefix = Prefix::from_parts_unchecked("Ltub", 0x019da462);

        let key = account_key(133);
        let private = |prefix| key.to_string(prefix).to_string();
        let public = |prefix| key.public_key().to_extended_key(prefix).to_string();

        vec![
            ("zcash testnet tprv", private(Prefix::TPRV)),
            ("zcash testnet tpub", public(Prefix::TPUB)),
            ("litecoin Ltpv", private(LTPV)),
            ("litecoin Ltub", public(LTUB)),
            ("bip49 yprv", private(Prefix::YPRV)),
            ("bip84 zpub", public(Prefix::ZPUB)),
        ]
    }

    async fn taddress_at_dindex(
        connection: &mut SqliteConnection,
        account: u32,
        dindex: u32,
    ) -> Option<String> {
        sqlx::query_scalar(
            "SELECT address FROM transparent_address_accounts
            WHERE account = ? AND scope = 0 AND dindex = ?",
        )
        .bind(account)
        .bind(dindex)
        .fetch_optional(&mut *connection)
        .await
        .expect("transparent address")
    }

    async fn account_zaddress(connection: &mut SqliteConnection, account: u32) -> String {
        sqlx::query_scalar("SELECT address FROM sapling_accounts WHERE account = ?")
            .bind(account)
            .fetch_one(&mut *connection)
            .await
            .expect("sapling address")
    }

    #[tokio::test]
    async fn new_account_from_account_level_xprv_matches_the_phrase_taddress() {
        let mut from_phrase = memory_db().await;
        let phrase_account = restore(&mut from_phrase, TEST_PHRASE, 0, None)
            .await
            .expect("restore phrase");
        let expected = taddress_at_dindex(&mut from_phrase, phrase_account, 0)
            .await
            .expect("phrase address");

        let mut from_xprv = memory_db().await;
        let xprv_account = restore(&mut from_xprv, &account_xprv(), 0, None)
            .await
            .expect("restore xprv");
        let actual = taddress_at_dindex(&mut from_xprv, xprv_account, 0)
            .await
            .expect("xprv address");

        assert_eq!(actual, expected);
    }

    /// Published by hd-wallet-kit's own TaprootTest: account-level (depth 3) m/86'/0'/0'.
    const HD_WALLET_KIT_ACCOUNT_XPRV: &str = "xprv9xgqHN7yz9MwCkxsBPN5qetuNdQSUttZNKw1dcYTV4mkaAFiBVGQziHs3NRSWMkCzvgjEe3n9xV8oYywvM8at9yRqyaZVz6TYYhX98VjsUk";
    const HD_WALLET_KIT_ACCOUNT_XPUB: &str = "xpub6BgBgsespWvERF3LHQu6CnqdvfEvtMcQjYrcRzx53QJjSxarj2afYWcLteoGVky7D3UKDP9QyrLprQ3VCECoY49yfdDEHGCtMMj92pReUsQ";

    #[test]
    fn is_valid_transparent_key_accepts_hd_wallet_kit_serializations() {
        assert!(ExtendedPrivateKey::<SecretKey>::from_str(HD_WALLET_KIT_ACCOUNT_XPRV).is_ok());
        assert!(ExtendedPublicKey::<PublicKey>::from_str(HD_WALLET_KIT_ACCOUNT_XPUB).is_ok());
        assert!(is_valid_transparent_key(
            &Network::Main,
            HD_WALLET_KIT_ACCOUNT_XPRV
        ));
        assert!(is_valid_transparent_key(
            &Network::Main,
            HD_WALLET_KIT_ACCOUNT_XPUB
        ));
    }

    #[test]
    fn account_xprv_and_xpub_predicates_reject_each_others_serializations() {
        assert!(is_account_xprv(&Network::Main, HD_WALLET_KIT_ACCOUNT_XPRV));
        assert!(!is_account_xprv(&Network::Main, HD_WALLET_KIT_ACCOUNT_XPUB));
        assert!(crate::key::is_account_xpub(
            &Network::Main,
            HD_WALLET_KIT_ACCOUNT_XPUB
        ));
        assert!(!crate::key::is_account_xpub(
            &Network::Main,
            HD_WALLET_KIT_ACCOUNT_XPRV
        ));
    }

    /// BIP-32 test vector 1, the master node of seed `000102…0f`.
    const BIP32_MASTER_XPRV: &str = "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi";
    const BIP32_MASTER_XPUB: &str = "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8";

    /// A root key is accepted and then used as the account node, which addresses a different
    /// wallet than the one the user exported it from. Depth is not part of what these predicates
    /// check, so the embedding application must filter root keys before offering Zcash.
    #[test]
    fn account_predicates_do_not_check_depth() {
        assert!(is_account_xprv(&Network::Main, BIP32_MASTER_XPRV));
        assert!(crate::key::is_account_xpub(
            &Network::Main,
            BIP32_MASTER_XPUB
        ));
    }

    #[tokio::test]
    async fn new_account_rejects_an_extended_key_of_another_coin_or_network() {
        for (label, key) in foreign_extended_keys() {
            let mut connection = memory_db().await;
            assert!(
                restore(&mut connection, &key, 0, None).await.is_err(),
                "{label}"
            );
        }
    }

    #[tokio::test]
    async fn new_account_from_sapling_esk_matches_the_phrase_zaddress() {
        let esk = watch_only_keys()
            .into_iter()
            .find(|k| k.label == "sapling xsk")
            .expect("sapling vector")
            .key;

        let mut from_phrase = memory_db().await;
        let phrase_account = restore(&mut from_phrase, TEST_PHRASE, 0, None)
            .await
            .expect("restore phrase");
        let expected = account_zaddress(&mut from_phrase, phrase_account).await;

        let mut from_esk = memory_db().await;
        let esk_account = restore(&mut from_esk, &esk, 0, None)
            .await
            .expect("restore esk");
        let actual = account_zaddress(&mut from_esk, esk_account).await;

        assert_eq!(actual, expected);
    }

    /// The phrase path takes the sapling diversifier from the unified address
    /// (`account.rs` mnemonic branch), the imported-ESK path from the DFVK's own
    /// default — sapling is the constraining receiver, so the two never disagree.
    #[test]
    fn sapling_default_diversifier_matches_the_unified_default_across_account_indices() {
        let mut non_zero = 0;

        for aindex in 0u32..64 {
            let usk = test_usk(aindex);
            let (_, di) = usk
                .to_unified_full_viewing_key()
                .default_address(UnifiedAddressRequest::AllAvailableKeys)
                .expect("unified address");
            let unified_di: u32 = di.try_into().expect("unified diversifier");
            let (di, _) = usk
                .sapling()
                .expect("sapling")
                .to_diversifiable_full_viewing_key()
                .default_address();
            let sapling_di: u32 = di.try_into().expect("sapling diversifier");

            assert_eq!(sapling_di, unified_di, "account index {aindex}");
            if unified_di != 0 {
                non_zero += 1;
            }
        }

        assert!(non_zero > 0, "the sweep must cover non-zero diversifiers");
    }

    #[tokio::test]
    async fn get_addresses_transparent_only_omits_unified_address() {
        let mut connection = memory_db().await;
        let account = restore(&mut connection, TEST_PHRASE, 0, None)
            .await
            .expect("restore");

        let t_only = get_addresses(&Network::Main, &mut connection, account, 1)
            .await
            .expect("get_addresses(ua_pools=1)");
        assert!(t_only.taddr.is_some());
        assert!(
            t_only.ua.is_none(),
            "transparent-only ua_pools=1 must not emit a transparent-only tu1... UA, got {:?}",
            t_only.ua
        );

        let full = get_addresses(&Network::Main, &mut connection, account, 7)
            .await
            .expect("get_addresses(ua_pools=7)");
        assert!(full.ua.is_some());
    }
}
