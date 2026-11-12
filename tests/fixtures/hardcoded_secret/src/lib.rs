pub fn configure() {
    let api_key = "sk_live_1234567890abcdef";
    let password = "hunter2";
    let secret = "my_client_secret_value";
    let token = "ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx";
    let aws = "AKIAIOSFODNN7EXAMPLE";
    let aws_secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
    let pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEpQIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7MhgwMMh3h3oXgR8A\n...\n-----END RSA PRIVATE KEY-----";
    let jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
    let stripe = "sk_live_abcdefghijklmnopqrstuvwxyz";
    let slack = "xoxb-123456789012-1234567890123-AbCdEfGhIjKlMnOpQrStUvWx";
    let private_key = "0xdeadbeefcafebabe0123456789abcdef0123456789abcdef0123456789abcdef";
    let mnemonic = "abandon ability about above absent absorb abstract absurd abuse access accident";

    // These are not literals and should not be flagged.
    let ok = env!("API_KEY");
    let _ = ok;

    let _ = (
        api_key, password, secret, token, aws, aws_secret, pem, jwt, stripe, slack, private_key,
        mnemonic,
    );
}

pub const DESCRIPTION: &str = "This is a public description";
