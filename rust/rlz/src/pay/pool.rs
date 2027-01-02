use super::error::{Error, Result};
use zcash_address::{
    unified::{self, Encoding as _},
    ZcashAddress,
};
use zcash_keys::address::{TransparentReceiver, UnifiedAddress};
use zcash_protocol::{PoolType, ShieldedPool};

// A bit field to represent the pools that a transaction can use
// in a single byte. The bits are as follows:
// 0 - Transparent
// 1 - Sapling
// 2 - Orchard
// 3 - Ironwood
#[derive(Clone, Copy, PartialEq, Default, Debug)]
pub struct PoolMask(pub u8);

pub const NUM_POOLS: usize = 4;
pub const ALL_POOLS: u8 = 0b1111;
pub const ALL_SHIELDED_POOLS: u8 = 0b1110;
/// Post-quantum coins: physically pool 0, but a source and recipient bit of their own.
pub const PQ_SOURCE: u8 = 4;

impl PoolMask {
    pub fn empty() -> Self {
        PoolMask(0)
    }

    // Create a new PoolMask from a single bit value
    pub fn from_pool(pool: u8) -> Self {
        Self(1 << pool)
    }

    pub fn has_pool(&self, pool: u8) -> bool {
        self.0 & (1 << pool) != 0
    }

    // Return the best pool available in the mask
    // or None if no pools are available.
    // Priority: Ironwood > Orchard > Sapling > Transparent > PQ
    pub fn to_best_pool(&self) -> Option<u8> {
        if self.0 & 8 != 0 {
            return Some(3);
        }
        if self.0 & 4 != 0 {
            return Some(2);
        }
        if self.0 & 2 != 0 {
            return Some(1);
        }
        if self.0 & 1 != 0 {
            return Some(0);
        }
        self.has_pool(PQ_SOURCE).then_some(PQ_SOURCE)
    }

    // Return true if the pool mask has a single pool
    pub fn single_pool(&self) -> bool {
        if self.0 != 0 {
            (self.0 & (self.0 - 1)) == 0
        } else {
            false
        }
    }

    pub fn is_empty(&self) -> bool {
        self.0 == 0
    }

    pub fn intersect(&self, other: &Self) -> Self {
        PoolMask(self.0 & other.0)
    }

    pub fn union(&self, other: &Self) -> Self {
        PoolMask(self.0 | other.0)
    }

    pub fn from_address(address: &str) -> Result<Self> {
        let address = address.trim();
        if let Ok((_net, _rev, ua)) = unified::Address::decode(address) {
            let ua = UnifiedAddress::try_from(ua)
                .map_err(|e| anyhow::anyhow!("Invalid unified address: {e}"))?;
            if ua.expiry_height().is_some() || ua.expiry_time().is_some() {
                return Err(anyhow::anyhow!(
                    "Unified addresses with expiry metadata are not supported"
                )
                .into());
            }
            let has_orchard = ua.has_orchard();
            let has_sapling = ua.has_sapling();
            if !has_orchard && !has_sapling {
                if crate::pq::payable_receiver(&ua)?.is_some() {
                    return Ok(PoolMask::from_pool(PQ_SOURCE));
                }
                return Err(anyhow::anyhow!("Address has no shielded receivers").into());
            }
            let mut pool_mask = 0u8;
            if matches!(ua.transparent(), Some(TransparentReceiver::Legacy(_))) {
                pool_mask |= 1;
            }
            if has_sapling {
                pool_mask |= 2;
            }
            if has_orchard {
                pool_mask |= 4 | 8; // I and O share the same addresses
            }
            return Ok(PoolMask(pool_mask));
        }
        let address = ZcashAddress::try_from_encoded(address).map_err(anyhow::Error::from)?;
        let mut pool_mask = 0u8;
        if address.can_receive_as(PoolType::Transparent) {
            pool_mask |= 1;
        }
        if address.can_receive_as(PoolType::Shielded(ShieldedPool::Sapling)) {
            pool_mask |= 2;
        }
        if address.can_receive_as(PoolType::Shielded(ShieldedPool::Orchard)) {
            pool_mask |= 4 | 8; // I and O share the same addresses
        }
        Ok(PoolMask(pool_mask))
    }

    pub fn trim_transparent(self) -> Result<Self> {
        if self.0 == 0 {
            return Err(Error::InvalidPoolMask);
        }
        // if the mask only contains the transparent pool, return it
        if self.0 == 1 {
            return Ok(PoolMask(1));
        }
        // otherwise, mask out the transparent pool
        let masked = self.0 & !1;
        Ok(PoolMask(masked))
    }
}

impl From<Option<u8>> for PoolMask {
    fn from(value: Option<u8>) -> Self {
        let p = match value {
            Some(p) => 1 << p,
            None => 0,
        };
        PoolMask(p)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::coin::Network;
    use crate::pay::{Recipient, RecipientState};
    use zcash_address::unified::{PqP2shReceiver, PqScheme};

    fn pq_only_ua() -> String {
        UnifiedAddress::from_pq_p2sh_receiver(
            None,
            PqP2shReceiver::from_parts(PqScheme::BONSAI, [0x5A; 32]),
            None,
            None,
        )
        .encode(&Network::Main)
    }

    #[test]
    fn from_address_pq_only_ua_is_the_pq_source() {
        assert_eq!(
            PoolMask::from_address(&pq_only_ua()).expect("mask"),
            PoolMask::from_pool(PQ_SOURCE)
        );
    }

    #[test]
    fn to_best_pool_pq_alone_is_pq_and_loses_to_any_physical_pool() {
        let pq = PoolMask::from_pool(PQ_SOURCE);

        assert_eq!(pq.to_best_pool(), Some(PQ_SOURCE));
        for pool in 0..NUM_POOLS as u8 {
            assert_eq!(
                pq.union(&PoolMask::from_pool(pool)).to_best_pool(),
                Some(pool)
            );
        }
    }

    #[test]
    fn trim_transparent_keeps_pq_and_drops_transparent_beside_it() {
        let pq = PoolMask::from_pool(PQ_SOURCE);

        assert_eq!(pq.trim_transparent().expect("pq"), pq);
        assert_eq!(PoolMask(pq.0 | 1).trim_transparent().expect("t + pq"), pq);
    }

    #[test]
    fn recipient_state_new_pq_only_recipient_is_the_pq_source() {
        let state = RecipientState::new(Recipient {
            address: pq_only_ua(),
            amount: 1_000,
            ..Recipient::default()
        })
        .expect("pq recipient");

        assert_eq!(state.pool_mask, PoolMask::from_pool(PQ_SOURCE));
    }
}
