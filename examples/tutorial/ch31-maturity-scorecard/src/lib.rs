// Chapter 31: Codebase maturity scorecard.
//
// This crate is intentionally plain. The maturity scorecard inspects files
// around the project (README, tests, CI, Cargo.lock, etc.) rather than source
// findings. Run the report from the tutorial directory to see the ratings.

/// Returns a greeting.
pub fn greet(name: &str) -> Result<String, std::fmt::Error> {
    Ok(format!("Hello, {name}!"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn greet_works() {
        assert_eq!(greet("world").unwrap(), "Hello, world!");
    }
}
