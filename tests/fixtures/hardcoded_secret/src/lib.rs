pub fn configure() {
    let api_key = "sk_live_1234567890abcdef";
    let password = "hunter2";
    let secret = "my_client_secret_value";
    let token = "ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx";
    let aws = "AKIAIOSFODNN7EXAMPLE";

    // These are not literals and should not be flagged.
    let ok = env!("API_KEY");
    let _ = ok;

    let _ = (api_key, password, secret, token, aws);
}

pub const DESCRIPTION: &str = "This is a public description";
