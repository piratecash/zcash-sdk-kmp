use thiserror::Error;

#[derive(Error, Debug)]
pub enum Error {
    #[error("InvalidPoolMask. Mask must have at least one pool")]
    InvalidPoolMask,
    #[error("Not enough funds, {0} more ZEC required")]
    NotEnoughFunds(String),
    #[error("No Signing Key")]
    NoSigningKey,
    #[error("No feasible note selection found")]
    NoFeasibleSelection,
    #[error("The proposal included a payment to a TEX address and a spend from a shielded input in the same step.")]
    PaysTexFromShielded,
    #[error("[sapling-closed] Sapling accepts no deposits after NU8 and is not spent together with other pools")]
    SaplingPoolClosed,
    #[error("[post-quantum-address] The signing device cannot pay a post-quantum address")]
    HardwareRecipientUnsupported,
    #[error("Hardware signing cannot spend or receive Ironwood funds")]
    HardwareIronwoodUnsupported,
    #[error("[memo-not-allowed] A transparent or post-quantum output cannot carry a memo")]
    MemoNotAllowed,
    #[error("[op-return-not-allowed] Only a payment to a P2PKH or TEX address can carry an OP_RETURN text")]
    OpReturnNotAllowed,
    #[error("[tx-too-large] The transaction would exceed the relay size limit")]
    TransactionTooLarge,
    #[error("[dust-output] A post-quantum output is below the dust threshold")]
    DustOutput,
    #[error("[dust-change] Post-quantum change would be below the dust threshold")]
    DustChange,
    #[error(transparent)]
    Sqlx(#[from] sqlx::Error),
    #[error(transparent)]
    Other(#[from] anyhow::Error),
}

pub type Result<T> = std::result::Result<T, Error>;
