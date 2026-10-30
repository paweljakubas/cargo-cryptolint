use openssl::nid::Nid;

pub fn weak_imported() {
    let _ = Nid::SECP112R1;
}

pub fn weak_qualified() {
    let _ = openssl::nid::Nid::SECP160K1;
}

pub fn weak_type() {
    let _ = NistP192::default();
}
