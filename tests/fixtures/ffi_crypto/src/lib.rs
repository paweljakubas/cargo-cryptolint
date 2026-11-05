use openssl_sys::{EVP_md5, EVP_sha1};

pub unsafe fn weak_md5() {
    let _ = EVP_md5();
}

pub unsafe fn weak_sha1() {
    let _ = EVP_sha1();
}

pub unsafe fn weak_des() {
    let _ = openssl_sys::EVP_des_cbc();
}

pub unsafe fn weak_rc4() {
    let _ = openssl_sys::EVP_rc4();
}

pub unsafe fn aead_okish() {
    let _ = openssl_sys::EVP_aes_256_gcm();
}

pub unsafe fn not_in_map() {
    let _ = openssl_sys::EVP_sha256();
}
