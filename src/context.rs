use std::collections::HashSet;
use std::path::Path;

use crate::config::Config;
use crate::recommendations::Catalog;

pub struct FileContext<'a> {
    pub path: &'a Path,
    pub source: &'a str,
    pub ast: &'a syn::File,
    pub package: &'a str,
    pub dependencies: &'a HashSet<String>,
    pub config: &'a Config,
    pub catalog: &'a Catalog,
}
