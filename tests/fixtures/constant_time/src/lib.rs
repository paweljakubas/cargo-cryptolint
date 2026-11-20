pub struct SecretKey([u8; 32]);
pub struct SecretBool(bool);

pub fn compare_secret(left: SecretKey, right: SecretKey) -> bool {
    // Should flag: direct equality comparison on secret-typed values.
    left == right
}

pub fn branch_secret(flag: SecretBool) {
    // Should flag: branching on secret material.
    if flag.0 {
        println!("true");
    }
}

pub fn match_secret(flag: SecretBool) {
    // Should flag: matching on secret material.
    match flag.0 {
        true => {}
        false => {}
    }
}

pub fn safe_compare(left: SecretKey, right: SecretKey) -> bool {
    // Should NOT flag: constant-time comparison.
    use subtle::ConstantTimeEq;
    left.ct_eq(&right).into()
}

pub fn public_compare(a: u64, b: u64) -> bool {
    // Should NOT flag: non-secret scalar comparison.
    a == b
}

pub fn ordering_secret(left: SecretKey, right: SecretKey) -> bool {
    // Should flag: ordering comparison on secret material.
    left < right
}

pub fn assert_eq_secret(left: SecretKey, right: SecretKey) {
    // Should flag: assert macro comparing secrets.
    assert_eq!(left, right);
}

pub fn clamp_secret(value: SecretKey) -> SecretKey {
    // Should flag: clamp on secret material.
    value.clamp(SecretKey([0u8; 32]), SecretKey([255u8; 32]))
}

pub fn compare_secret_refs(left: &SecretKey, right: &SecretKey) -> bool {
    // Should flag: equality comparison on secret references.
    left == right
}

impl SecretKey {
    pub fn equals(&self, other: &Self) -> bool {
        // Should flag: comparison using secret receiver.
        self == other
    }
}

pub fn eq_method_with_secret_arg(public: u64, secret: &SecretKey) -> bool {
    // Should flag: equality method with secret argument.
    public.eq(secret)
}
