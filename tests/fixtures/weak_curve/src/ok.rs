use openssl::nid::Nid;

pub fn ok_curves() {
    let _ = Nid::X9_62_PRIME256V1;
    let _ = Nid::SECP384R1;
    let _ = Nid::SECP521R1;
}
