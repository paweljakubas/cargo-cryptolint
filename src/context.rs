use std::collections::HashSet;
use std::path::Path;

use crate::config::Config;

pub struct FileContext<'a> {
    pub path: &'a Path,
    pub source: &'a str,
    pub ast: &'a syn::File,
    pub package: &'a str,
    pub dependencies: &'a HashSet<String>,
    pub config: &'a Config,
}
