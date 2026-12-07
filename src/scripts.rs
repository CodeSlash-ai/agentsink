//! Reading the script files a workflow calls.

use crate::engine::RunHost;
use crate::model::Taint;
use crate::shell::{Nested, TMap};
use std::path::PathBuf;

pub struct Index {
    pub roots: Vec<PathBuf>,
}

impl Index {
    pub fn new(roots: Vec<PathBuf>) -> Index {
        Index { roots }
    }
}

pub fn follow(_host: &mut RunHost, _text: &str, _line: usize, _vars: &TMap, _files: &mut TMap, _here: &[Taint]) -> Option<Nested> {
    None
}
