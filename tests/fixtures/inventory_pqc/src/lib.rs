pub fn use_crypto() {
    let _ = ml_dsa::MlDsa65::new();
    let _ = ml_kem::MlKem1024::new();
    let _ = slh_dsa::SlhDsaSha2_128s::new();

    let _ = pqcrypto::kyber::Kyber::new();
    let _ = pqcrypto::dilithium::Dilithium::new();
    let _ = pqcrypto::sphincs::SphincsPlus::new();
    let _ = pqcrypto::falcon::Falcon::new();
    let _ = pqcrypto::hqc::Hqc::new();
    let _ = pqcrypto::mceliece::ClassicMcEliece::new();
    let _ = pqcrypto::bike::Bike::new();
    let _ = ntru::Ntru::new();
    let _ = ntruprime::NtruPrime::new();
    let _ = frodokem::FrodoKem::new();
    let _ = picnic::Picnic::new();
    let _ = sike::Sike::new();
    let _ = rainbow::Rainbow::new();
    let _ = gemss::GeMSS::new();
    let _ = xmss::Xmss::new();
    let _ = lms::Lms::new();
}
