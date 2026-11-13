// Chapter 5: Secret lifecycle.
//
// Secret types should not be easy to log, print, copy, or serialize.
// They should also be zeroized on drop.

// CR010: Debug can leak the key into logs.
// CR011: Clone creates implicit duplicates.
// CR012: Display turns the key into a string.
// CR038: Copy duplicates secret bytes on every assignment.
// CR039: Serialize can write the key to JSON, config files, or logs.
// CR013: No Zeroize or ZeroizeOnDrop means bytes may linger in memory.
#[derive(Debug, Clone, Copy, Display, Serialize)]
pub struct SecretKey {
    bytes: [u8; 32],
}
