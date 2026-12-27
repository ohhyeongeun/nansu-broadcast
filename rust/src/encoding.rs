//! Text <-> digit encoding: JamoEncoder (2-digit codebook) and Checkerboard (straddling).

use std::collections::BTreeMap;

use rand::Rng;

use crate::codebook::{
    consonants, keyed_shuffle, make_codebook, vowels, Codebook, DIGITS, FIGURE, NO_FINAL, PHRASE,
    PUNCT, SPACE,
};
use crate::hangul::{compose, decompose, is_final, is_initial, is_medial, is_syllable};
use crate::phrases::{PhraseBook, Token};

const SINGLES: &[&str] = &[SPACE, NO_FINAL, "ㅇ", "ㅏ"];

fn cb_symbols() -> Vec<String> {
    let mut out = consonants();
    out.extend(vowels());
    out.push(SPACE.to_string());
    out.push(NO_FINAL.to_string());
    out.push(PHRASE.to_string());
    out.push(FIGURE.to_string());
    out.extend(PUNCT.iter().map(|c| c.to_string()));
    out
}

#[derive(Debug, Clone)]
pub struct JamoEncoder {
    pub book: Codebook,
}

impl JamoEncoder {
    pub fn new(book: Codebook) -> Self {
        Self { book }
    }

    pub fn code(&self, sym: &str) -> &str {
        &self.book.to_code[sym]
    }

    pub fn number(&self, digits: &str) -> String {
        let mut out = String::with_capacity(digits.len() * 2);
        for c in digits.chars() {
            let s = c.to_string();
            out.push_str(&self.book.to_code[&s]);
        }
        out
    }

    pub fn describe(&self) -> Vec<String> {
        let mut lines = vec![
            format!(
                "■ 부호화: 자모 부호표 (부호표 열쇠 {}), 모든 기호 2자리",
                self.book.key
            ),
            "  한 글자 = 초성·중성·종성 세 부호. (암호책) 뒤 4자리는 암호책 번호.".to_string(),
        ];
        let table = self.book.table();
        for chunk in table.chunks(6) {
            let row = chunk
                .iter()
                .map(|(c, s)| format!("{c} {s}"))
                .collect::<Vec<_>>()
                .join("   ");
            lines.push(format!("    {row}"));
        }
        lines
    }
}

#[derive(Debug, Clone)]
pub struct Checkerboard {
    pub key: String,
    pub single_digits: Vec<char>,
    pub row_digits: Vec<char>,
    pub to_code: BTreeMap<String, String>,
    pub to_symbol: BTreeMap<String, String>,
}

impl Checkerboard {
    pub fn new(key: &str) -> Result<Self, String> {
        let digit_chars: Vec<char> = "0123456789".chars().collect();
        let cols = keyed_shuffle(&digit_chars, key)?;
        let single_digits = cols[..4].to_vec();
        let row_digits = cols[4..].to_vec();

        let rev_key: String = key.chars().rev().collect::<String>() + "7";
        let rest_syms: Vec<String> = cb_symbols()
            .into_iter()
            .filter(|s| !SINGLES.contains(&s.as_str()))
            .collect();
        let rest = keyed_shuffle(&rest_syms, &rev_key)?;

        let mut to_code = BTreeMap::new();
        for (&sym, &d) in SINGLES.iter().zip(single_digits.iter()) {
            to_code.insert(sym.to_string(), d.to_string());
        }
        let mut two_digit = Vec::with_capacity(60);
        for &r in &row_digits {
            for c in '0'..='9' {
                two_digit.push(format!("{r}{c}"));
            }
        }
        for (sym, code) in rest.iter().zip(two_digit.into_iter()) {
            to_code.insert(sym.clone(), code);
        }

        let fig = to_code[FIGURE].clone();
        let fig_bytes = fig.as_bytes();
        if fig_bytes[0] == fig_bytes[1] {
            for sym in &rest {
                let c = to_code[sym].clone();
                let cb = c.as_bytes();
                if cb[0] != cb[1] {
                    to_code.insert(FIGURE.to_string(), c);
                    to_code.insert(sym.clone(), fig);
                    break;
                }
            }
        }
        let to_symbol = to_code
            .iter()
            .map(|(s, c)| (c.clone(), s.clone()))
            .collect();
        Ok(Self {
            key: key.to_string(),
            single_digits,
            row_digits,
            to_code,
            to_symbol,
        })
    }

    pub fn code(&self, sym: &str) -> &str {
        &self.to_code[sym]
    }

    pub fn number(&self, digits: &str) -> String {
        let f = &self.to_code[FIGURE];
        let mut out = String::with_capacity(f.len() * 2 + digits.len() * 2);
        out.push_str(f);
        for c in digits.chars() {
            out.push(c);
            out.push(c);
        }
        out.push_str(f);
        out
    }

    pub fn describe(&self) -> Vec<String> {
        let mut lines = vec![
            format!("■ 부호화: 스트래들링 체커보드 (열쇠 {})", self.key),
            "  첫 숫자가 한 자리 기호 숫자면 그것만 읽고, 줄 머리 숫자면 다음 숫자와 함께 읽는다."
                .to_string(),
            "  (숫자) … (숫자) 사이는 숫자를 두 번씩 겹쳐 적은 것. (암호책) 뒤 4자리는 암호책 번호."
                .to_string(),
        ];
        let singles = self
            .single_digits
            .iter()
            .map(|&d| format!("{d} {}", self.to_symbol[&d.to_string()]))
            .collect::<Vec<_>>()
            .join("   ");
        lines.push(format!("  한 자리: {singles}"));
        for &r in &self.row_digits {
            let cells: Vec<String> = ('0'..='9')
                .filter_map(|c| {
                    let k = format!("{r}{c}");
                    self.to_symbol.get(&k).map(|s| format!("{k} {s}"))
                })
                .collect();
            lines.push(format!("  {}", cells.join("   ")));
        }
        lines
    }
}

#[derive(Debug, Clone)]
pub enum Encoder {
    Jamo(JamoEncoder),
    Checkerboard(Checkerboard),
}

impl Encoder {
    pub fn name(&self) -> &'static str {
        match self {
            Encoder::Jamo(_) => "jamo",
            Encoder::Checkerboard(_) => "checkerboard",
        }
    }

    pub fn code(&self, sym: &str) -> &str {
        match self {
            Encoder::Jamo(e) => e.code(sym),
            Encoder::Checkerboard(e) => e.code(sym),
        }
    }

    pub fn number(&self, digits: &str) -> String {
        match self {
            Encoder::Jamo(e) => e.number(digits),
            Encoder::Checkerboard(e) => e.number(digits),
        }
    }

    pub fn describe(&self) -> Vec<String> {
        match self {
            Encoder::Jamo(e) => e.describe(),
            Encoder::Checkerboard(e) => e.describe(),
        }
    }

    pub fn encode(&self, text: &str, phrases: Option<&PhraseBook>) -> Result<String, String> {
        let tokens: Vec<Token> = match phrases {
            Some(pb) => pb.tokenize(text),
            None => text.chars().map(Token::Char).collect(),
        };
        let mut out = String::new();
        let mut last_space = false;
        let mut k = 0;
        while k < tokens.len() {
            match &tokens[k] {
                Token::Phrase(code) => {
                    out.push_str(self.code(PHRASE));
                    out.push_str(code);
                    last_space = false;
                    k += 1;
                }
                Token::Char(ch) => {
                    let ch = *ch;
                    if DIGITS.contains(&ch) {
                        let mut run = String::new();
                        while k < tokens.len() {
                            if let Token::Char(d) = tokens[k] {
                                if DIGITS.contains(&d) {
                                    run.push(d);
                                    k += 1;
                                    continue;
                                }
                            }
                            break;
                        }
                        out.push_str(&self.number(&run));
                        last_space = false;
                        continue;
                    }
                    if is_syllable(ch) {
                        let (i, m, f) = decompose(ch)?;
                        out.push_str(self.code(&i.to_string()));
                        out.push_str(self.code(&m.to_string()));
                        match f {
                            Some(fc) => out.push_str(self.code(&fc.to_string())),
                            None => out.push_str(self.code(NO_FINAL)),
                        }
                        last_space = false;
                    } else if ch.is_whitespace() {
                        if !out.is_empty() && !last_space {
                            out.push_str(self.code(SPACE));
                        }
                        last_space = true;
                    } else if PUNCT.contains(&ch) {
                        out.push_str(self.code(&ch.to_string()));
                        last_space = false;
                    } else {
                        return Err(format!(
                            "부호화할 수 없는 글자입니다: {ch:?} (한글 음절, 숫자, 띄어쓰기, . , ? ! - 만 쓸 수 있어요)"
                        ));
                    }
                    k += 1;
                }
            }
        }
        Ok(out)
    }

    pub fn decode(&self, digits: &str, phrases: Option<&PhraseBook>) -> Result<String, String> {
        let mut pos = 0usize;
        let bytes = digits.as_bytes();
        let mut out = String::new();

        let raw = |pos: &mut usize, n: usize| -> Option<&str> {
            if *pos + n > bytes.len() {
                *pos = bytes.len();
                None
            } else {
                let s = &digits[*pos..*pos + n];
                *pos += n;
                Some(s)
            }
        };

        let next_sym = |pos: &mut usize| -> Result<Option<&str>, String> {
            match self {
                Encoder::Jamo(e) => {
                    let Some(two) = raw(pos, 2) else {
                        return Ok(None);
                    };
                    e.book
                        .to_symbol
                        .get(two)
                        .map(|s| Some(s.as_str()))
                        .ok_or_else(|| format!("{}번째 자리의 부호 {two}는 부호표에 없습니다", *pos - 1))
                }
                Encoder::Checkerboard(cb) => {
                    let Some(d) = raw(pos, 1) else {
                        return Ok(None);
                    };
                    let dc = d.chars().next().unwrap();
                    if cb.single_digits.contains(&dc) {
                        return Ok(Some(cb.to_symbol[d].as_str()));
                    }
                    let Some(e) = raw(pos, 1) else {
                        return Ok(None);
                    };
                    let pair = format!("{d}{e}");
                    cb.to_symbol
                        .get(&pair)
                        .map(|s| Some(s.as_str()))
                        .ok_or_else(|| format!("{}번째 자리의 부호 {pair}는 체커보드에 없습니다", *pos - 1))
                }
            }
        };

        loop {
            let start = pos;
            let Some(sym) = next_sym(&mut pos)? else {
                break;
            };
            if is_initial(sym) {
                let Some(med) = next_sym(&mut pos)? else {
                    break;
                };
                let Some(fin) = next_sym(&mut pos)? else {
                    break;
                };
                if !is_medial(med) || !(fin == NO_FINAL || is_final(fin)) {
                    return Err(format!("{}번째 자리에서 음절을 맞출 수 없습니다", start + 1));
                }
                let ic = sym.chars().next().unwrap();
                let mc = med.chars().next().unwrap();
                let fc = if fin == NO_FINAL {
                    None
                } else {
                    fin.chars().next()
                };
                out.push(compose(ic, mc, fc)?);
            } else if sym == SPACE {
                out.push(' ');
            } else if sym == PHRASE {
                let Some(code) = raw(&mut pos, 4) else {
                    break;
                };
                let pb = phrases
                    .ok_or_else(|| "암호책 번호가 들어 있습니다. 같은 암호책을 주세요".to_string())?;
                out.push_str(pb.lookup(code)?);
            } else if sym == FIGURE {
                let Encoder::Checkerboard(cb) = self else {
                    return Err("이 부호화에는 숫자 구간 표시가 없습니다".to_string());
                };
                let fig = cb.to_code[FIGURE].as_str();
                loop {
                    let Some(pair) = raw(&mut pos, 2) else {
                        break;
                    };
                    if pair == fig {
                        break;
                    }
                    let pb = pair.as_bytes();
                    if pb[0] != pb[1] {
                        return Err(format!("{}번째 자리: 숫자 구간이 깨졌습니다", pos - 1));
                    }
                    out.push(pb[0] as char);
                }
            } else if sym.len() == 1 {
                let c = sym.chars().next().unwrap();
                if DIGITS.contains(&c) || PUNCT.contains(&c) {
                    out.push(c);
                } else {
                    return Err(format!(
                        "{}번째 자리의 기호 {sym}로는 글자가 시작될 수 없습니다",
                        start + 1
                    ));
                }
            } else {
                return Err(format!(
                    "{}번째 자리의 기호 {sym}로는 글자가 시작될 수 없습니다",
                    start + 1
                ));
            }
        }
        Ok(out.trim_end().to_string())
    }

    pub fn pad(&self, digits: &str, group: usize) -> String {
        let rem = digits.len() % group;
        let need = if rem == 0 { 0 } else { group - rem };
        let unit = self.code(SPACE);
        let mut filler = String::with_capacity(need);
        while need - filler.len() >= unit.len() {
            filler.push_str(unit);
        }
        let mut rng = rand::thread_rng();
        while filler.len() < need {
            let d = rng.gen_range(0u8..10);
            filler.push((b'0' + d) as char);
        }
        format!("{digits}{filler}")
    }
}

pub fn make_encoder(name: &str, key: &str) -> Result<Encoder, String> {
    match name {
        "jamo" => Ok(Encoder::Jamo(JamoEncoder::new(make_codebook(key)?))),
        "checkerboard" => Ok(Encoder::Checkerboard(Checkerboard::new(key)?)),
        _ => Err("부호화는 jamo 또는 checkerboard 입니다".to_string()),
    }
}
