use crate::context::FileContext;
use crate::finding::{Finding, Severity};

pub mod weak_hash;

pub trait Rule: Sync {
    fn id(&self) -> &'static str;
    fn default_severity(&self) -> Severity;
    fn check(&self, context: &FileContext<'_>, findings: &mut Vec<Finding>);
}

pub fn all() -> &'static [&'static dyn Rule] {
    static RULES: &[&dyn Rule] = &[&weak_hash::MD5, &weak_hash::SHA1];
    RULES
}
