//! Two-digit jamo codebook (69 symbols mapped to 00..99 via keyed Fisher-Yates shuffle).

use std::collections::{BTreeMap, BTreeSet};

use crate::chain::chain_digits;
use crate::hangul::{FINALS, INITIALS, MEDIALS};

pub const NO_FINAL: &str = "(없음)";
pub const SPACE: &str = "(띄움)";
pub const PHRASE: &str = "(암호책)";
pub const FIGURE: &str = "(숫자)";
pub const DEFAULT_CODEBOOK_KEY: &str = "3141592653";

pub const PUNCT: &[char] = &['.', ',', '?', '!', '-'];
pub const DIGITS: &[char] = &['0', '1', '2', '3', '4', '5', '6', '7', '8', '9'];

pub fn consonants() -> Vec<String> {
    let mut set = BTreeSet::new();
    for &c in INITIALS {
        set.insert(c);
    }
    for f in FINALS.iter().flatten() {
        set.insert(*f);
    }
    set.into_iter().map(|c| c.to_string()).collect()
}

pub fn vowels() -> Vec<String> {
    MEDIALS.iter().map(|c| c.to_string()).collect()
}

/// The 69 symbols in the jamo codebook, in canonical order matching Python `SYMBOLS`.
pub fn symbols() -> Vec<String> {
    let mut out = consonants();
    out.extend(vowels());
    out.push(SPACE.to_string());
    out.push(NO_FINAL.to_string());
    out.push(PHRASE.to_string());
    out.extend(DIGITS.iter().map(|c| c.to_string()));
    out.extend(PUNCT.iter().map(|c| c.to_string()));
    out
}

/// Deterministic Fisher-Yates shuffle driven by two-digit chain-addition draws.
pub fn keyed_shuffle<T: Clone>(items: &[T], key: &str) -> Result<Vec<T>, String> {
    if items.len() > 100 {
        return Err("100개 이하만 섞을 수 있습니다".to_string());
    }
    let mut out = items.to_vec();
    let mut gen = chain_digits(key)?;
    for i in (1..out.len()).rev() {
        let bound = i + 1;
        let limit = 100 - (100 % bound);
        let r = loop {
            let d1 = gen.next().unwrap() as usize;
            let d2 = gen.next().unwrap() as usize;
            let val = d1 * 10 + d2;
            if val < limit {
                break val;
            }
        };
        let j = r % bound;
        out.swap(i, j);
    }
    Ok(out)
}

#[derive(Debug, Clone)]
pub struct Codebook {
    pub key: String,
    pub to_code: BTreeMap<String, String>,
    pub to_symbol: BTreeMap<String, String>,
}

impl Codebook {
    /// Sorted list of `(code, symbol)` pairs ordered by code.
    pub fn table(&self) -> Vec<(String, String)> {
        self.to_symbol
            .iter()
            .map(|(c, s)| (c.clone(), s.clone()))
            .collect()
    }
}

pub fn make_codebook(key: &str) -> Result<Codebook, String> {
    let all_codes: Vec<String> = (0..100).map(|n| format!("{n:02}")).collect();
    let codes = keyed_shuffle(&all_codes, key)?;
    let syms = symbols();
    let mut to_code = BTreeMap::new();
    let mut to_symbol = BTreeMap::new();
    for (i, sym) in syms.into_iter().enumerate() {
        let code = codes[i].clone();
        to_symbol.insert(code.clone(), sym.clone());
        to_code.insert(sym, code);
    }
    Ok(Codebook {
        key: key.to_string(),
        to_code,
        to_symbol,
    })
}
