use serde::Serialize;

#[derive(Serialize)]
pub struct SecretKey {
    bytes: [u8; 32],
}

impl SecretKey {
    pub fn expose(&self) -> String {
        // Should flag: secret material passed to format!/to_string.
        format!("{:?}", self)
    }

    pub fn clone_secret(&self) -> SecretKey {
        // Should flag: explicit clone of secret material.
        self.clone()
    }
}

pub fn log_secret(key: SecretKey) {
    // Should flag: secret local used in println! macro.
    println!("key = {:?}", key);
}

pub fn serialize_secret(key: SecretKey) {
    // Should flag: secret local serialized.
    let _ = serde_json::to_string(&key);
}

pub fn safe_use(key: SecretKey) -> Vec<u8> {
    // Not a sink; just return it.
    key.bytes.to_vec()
}

pub fn reassign(key: SecretKey) {
    let leaked = key;
    println!("{}", leaked);
}

pub struct Config {
    pub key: SecretKey,
    pub name: String,
}

pub fn field_sensitive_leak(config: Config) {
    // Should flag: only the secret field is exposed.
    let _ = config.key.to_string();
}

pub fn field_insensitive_safe(config: Config) {
    // Should NOT flag: `name` is a public, non-secret field.
    let _ = config.name.to_string();
}

pub fn field_sensitive_leak_ref(config: &Config) {
    // Should flag: secret field exposed through a borrowed config.
    let _ = config.key.to_string();
}

pub fn field_insensitive_safe_ref(config: &Config) {
    // Should NOT flag: non-secret field on borrowed config.
    let _ = config.name.to_string();
}

impl Config {
    pub fn leak_key(&self) {
        // Should flag: secret field exposed through &self.
        let _ = self.key.to_string();
    }

    pub fn safe_name(&self) {
        // Should NOT flag: non-secret field through &self.
        let _ = self.name.to_string();
    }

    pub fn get_key(&self) -> SecretKey {
        self.key.clone()
    }
}

pub fn leak_from_method(config: &Config) {
    // Should flag: secret returned from method flows to sink.
    let key = config.get_key();
    println!("{:?}", key);
}

pub fn typed_local_secret_field() {
    // Should flag: secret field accessed through explicitly typed local.
    let config: Config = Config {
        key: SecretKey { bytes: [0; 32] },
        name: String::from("ok"),
    };
    let _ = config.key.to_string();
}

pub fn make_config() -> Config {
    Config {
        key: SecretKey { bytes: [0; 32] },
        name: String::from("ok"),
    }
}

pub fn typed_from_call_secret_field() {
    // Should flag: return type propagation gives `config` a known type.
    let config = make_config();
    let _ = config.key.to_string();
}

impl Config {
    pub fn clone_config(&self) -> Config {
        Config {
            key: self.key.clone(),
            name: self.name.clone(),
        }
    }
}

pub fn typed_from_method_call_secret_field(config: &Config) {
    // Should flag: method return type propagation gives `other` a known type.
    let other = config.clone_config();
    let _ = other.key.to_string();
}

pub fn destructured_secret_field(config: Config) {
    let Config { key, .. } = config;
    println!("{:?}", key);
}

pub fn destructured_param(Config { key, .. }: Config) {
    println!("{:?}", key);
}

pub fn match_destructured_secret_field(config: Config) {
    match config {
        Config { key, .. } => println!("{:?}", key),
    }
}

pub fn for_destructured_secret_field(configs: Vec<Config>) {
    for Config { key, .. } in configs {
        println!("{:?}", key);
    }
}

pub struct RawSecret([u8; 16]);

pub fn tuple_struct_constructed_secret() {
    let key = RawSecret([0u8; 16]);
    println!("{:?}", key);
}

pub fn destructured_tuple_struct_secret(key: SecretKey) {
    let SecretKey(bytes) = key;
    println!("{:?}", bytes);
}

pub fn whole_holder_leak(config: Config) {
    println!("{:?}", config);
}

pub fn if_let_destructured_secret_field(config: Config) {
    if let Config { key, .. } = config {
        println!("{:?}", key);
    }
}

pub fn while_let_destructured_secret_field(configs: Vec<Config>) {
    let mut iter = configs.into_iter();
    while let Some(Config { key, .. }) = iter.next() {
        println!("{:?}", key);
    }
}

pub fn if_let_secret_binding(key: SecretKey) {
    if let secret = key {
        println!("{:?}", secret);
    }
}

pub fn let_else_destructured_secret_field(config: Config) {
    let Config { key, .. } = config else { return; };
    println!("{:?}", key);
}

pub fn try_propagates_secret_expr() -> Result<(), ()> {
    let key = SecretKey { bytes: [0u8; 32] };
    let leaked = (&key)?;
    println!("{:?}", leaked);
    Ok(())
}

pub fn match_secret_scrutinee_binding(secret: SecretKey) {
    match secret {
        key => println!("{:?}", key),
    }
}

pub fn if_let_secret_scrutinee_binding(secret: SecretKey) {
    if let key = secret {
        println!("{:?}", key);
    }
}

pub fn for_secret_scrutinee_binding(secrets: Vec<SecretKey>) {
    for key in secrets {
        println!("{:?}", key);
    }
}

pub fn option_wrapped_secret_binding(opt: Option<SecretKey>) {
    if let Some(key) = opt {
        println!("{:?}", key);
    }
}

pub fn result_wrapped_secret_binding(res: Result<SecretKey, ()>) {
    match res {
        Ok(key) => println!("{:?}", key),
        Err(_) => {}
    }
}

pub fn option_wrapped_secret_constructed() {
    let key = SecretKey { bytes: [0u8; 32] };
    let wrapped = Some(key);
    println!("{:?}", wrapped);
}

pub fn returns_option_secret() -> Option<SecretKey> {
    Some(SecretKey { bytes: [0u8; 32] })
}

pub fn leak_option_secret_from_call() {
    let key = returns_option_secret();
    println!("{:?}", key);
}

pub fn returns_result_config() -> Result<Config, ()> {
    Ok(Config {
        key: SecretKey { bytes: [0u8; 32] },
        name: "ok".to_string(),
    })
}

pub fn if_let_nested_secret_field_from_result() {
    if let Ok(Config { key, .. }) = returns_result_config() {
        println!("{:?}", key);
    }
}

pub fn returns_option_config() -> Option<Config> {
    Some(Config {
        key: SecretKey { bytes: [0u8; 32] },
        name: "cfg".to_string(),
    })
}

pub fn leak_config_field_from_option_result() {
    if let Some(config) = returns_option_config() {
        println!("{:?}", config.key);
    }
}

pub fn tuple_contains_secret(key: SecretKey) {
    let pair = (key, "ok");
    println!("{:?}", pair);
}

pub fn array_contains_secret(key: SecretKey) {
    let arr = [key];
    println!("{:?}", arr);
}

pub fn array_index_contains_secret(key: SecretKey) {
    let arr = [key];
    println!("{:?}", arr[0]);
}

pub fn deref_secret_reference(key: &SecretKey) {
    println!("{:?}", *key);
}

pub fn returns_tuple_secret() -> (SecretKey, String) {
    (SecretKey { bytes: [0u8; 32] }, "ok".to_string())
}

pub fn leak_tuple_secret_from_call() {
    let (key, _) = returns_tuple_secret();
    println!("{:?}", key);
}

pub fn slice_destructure_secret_array(key: SecretKey) {
    let arr = [key];
    let [k] = arr;
    println!("{:?}", k);
}

pub fn returns_option_tuple_secret() -> Option<(SecretKey, String)> {
    Some((SecretKey { bytes: [0u8; 32] }, "ok".to_string()))
}

pub fn leak_option_tuple_secret_from_call() {
    if let Some((key, _)) = returns_option_tuple_secret() {
        println!("{:?}", key);
    }
}

pub fn leak_tuple_secret_field_access() {
    println!("{:?}", returns_tuple_secret().0);
}

pub fn leak_secret_from_unwrap() {
    let key = returns_option_secret().unwrap();
    println!("{:?}", key);
}

pub fn leak_secret_from_if() {
    let cond = true;
    let key = if cond {
        SecretKey { bytes: [1u8; 32] }
    } else {
        SecretKey { bytes: [2u8; 32] }
    };
    println!("{:?}", key);
}

pub fn leak_secret_from_match() {
    let maybe = returns_option_secret();
    let key = match maybe {
        Some(k) => k,
        None => SecretKey { bytes: [2u8; 32] },
    };
    println!("{:?}", key);
}

pub fn no_false_positive_on_secret_word_in_literal() {
    println!("This diagnostic message mentions secret-like types but leaks nothing");
}
