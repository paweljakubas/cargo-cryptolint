// References to non-approved and approved EC curves.

pub fn use_bitcoin_curve() {
    let _ = k256::Secp256k1::default();
}

pub fn use_custom_curve() {
    let _ = my_crypto::CustomCurve::new();
}

pub fn use_approved_curve() {
    let _ = p256::NistP256::default();
}
