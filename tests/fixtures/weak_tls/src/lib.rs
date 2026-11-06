pub fn weak_protocols() {
    let _ = openssl::ssl::SslMethod::tlsv1();
    let _ = openssl::ssl::SslMethod::tlsv1_1();
    let _ = native_tls::Protocol::Tlsv10;
    let _ = native_tls::Protocol::Tlsv11;
}

pub fn strong_protocols() {
    let _ = openssl::ssl::SslMethod::tls();
    let _ = native_tls::Protocol::Tlsv12;
}
