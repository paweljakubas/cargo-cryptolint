use crate::context::FileContext;
use crate::finding::{Finding, Severity};

pub mod missing_cryptorng;
pub mod path_scan;
pub mod predictable_nonce;
pub mod rng_misuse;
pub mod secret_lifecycle;
pub mod weak_cipher;
pub mod weak_curve;
pub mod weak_hash;
pub mod weak_rsa;

pub trait Rule: Sync {
    fn id(&self) -> &'static str;
    fn default_severity(&self) -> Severity;
    fn check(&self, context: &FileContext<'_>, findings: &mut Vec<Finding>);
}

pub fn all() -> &'static [&'static dyn Rule] {
    static RULES: &[&dyn Rule] = &[
        &weak_hash::MD5,
        &weak_hash::SHA1,
        &weak_cipher::DES,
        &weak_cipher::RC4,
        &weak_curve::UNSAFE_CURVE,
        &weak_rsa::RSA_KEY_SIZE,
        &rng_misuse::THREAD_RNG,
        &missing_cryptorng::MISSING_CRYPTORNG_BOUND,
        &predictable_nonce::PREDICTABLE_NONCE,
        &secret_lifecycle::INSECURE_DEBUG,
    ];
    RULES
}
