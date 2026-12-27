//! Phrasebook: maps common words/phrases to 4-digit codes (0000..9999).

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

pub const DEFAULT_PHRASES: &[(&str, &str)] = &[
    ("0001", "오늘"),
    ("0002", "내일"),
    ("0003", "모레"),
    ("0004", "아침"),
    ("0005", "저녁"),
    ("0006", "오전"),
    ("0007", "오후"),
    ("0008", "만납시다"),
    ("0009", "도착했습니다"),
    ("0010", "출발합니다"),
    ("0011", "확인했습니다"),
    ("0012", "취소합니다"),
    ("0013", "기다리십시오"),
    ("0014", "연락하십시오"),
    ("0015", "다시 보내십시오"),
    ("0016", "날씨"),
    ("0017", "맑음"),
    ("0018", "흐림"),
    ("0019", "비"),
    ("0020", "눈"),
    ("0021", "도서관"),
    ("0022", "정류장"),
    ("0023", "학교"),
    ("0024", "복습과제"),
    ("0025", "시험"),
    ("0026", "수고하셨습니다"),
    ("0027", "이상입니다"),
    ("0028", "축하합니다"),
    ("0029", "감사합니다"),
    ("0030", "갤러리"),
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Token {
    Phrase(String),
    Char(char),
}

#[derive(Debug, Clone)]
pub struct PhraseBook {
    pub by_code: BTreeMap<String, String>,
    pub by_text: BTreeMap<String, String>,
    longest_first: Vec<String>,
}

impl PhraseBook {
    pub fn new(entries: BTreeMap<String, String>) -> Result<Self, String> {
        let mut by_code = BTreeMap::new();
        let mut by_text = BTreeMap::new();
        for (code, text) in entries {
            if code.len() != 4 || !code.bytes().all(|b| b.is_ascii_digit()) {
                return Err(format!("암호책 번호는 4자리 숫자여야 합니다: {code:?}"));
            }
            if text.is_empty() {
                return Err(format!("암호책 {code}의 문구가 비었습니다"));
            }
            if by_text.insert(text.clone(), code.clone()).is_some() {
                return Err("같은 문구가 두 번 들어 있습니다".to_string());
            }
            by_code.insert(code, text);
        }
        let mut longest_first: Vec<String> = by_text.keys().cloned().collect();
        longest_first.sort_by(|a, b| b.chars().count().cmp(&a.chars().count()).then_with(|| a.cmp(b)));
        Ok(Self {
            by_code,
            by_text,
            longest_first,
        })
    }

    pub fn default_book() -> Self {
        let map = DEFAULT_PHRASES
            .iter()
            .map(|&(k, v)| (k.to_string(), v.to_string()))
            .collect();
        Self::new(map).expect("default phrases are valid")
    }

    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, String> {
        let text = fs::read_to_string(path.as_ref())
            .map_err(|e| format!("암호책 파일을 읽을 수 없습니다: {e}"))?;
        let map: BTreeMap<String, String> = serde_json::from_str(&text)
            .map_err(|e| format!("암호책 JSON 형식이 잘못되었습니다: {e}"))?;
        Self::new(map)
    }

    /// Tokenize text into `Phrase(code)` or `Char(ch)`, matching longest phrases first.
    pub fn tokenize(&self, text: &str) -> Vec<Token> {
        let mut out = Vec::new();
        let mut rest = text;
        while !rest.is_empty() {
            let mut matched = false;
            for phrase in &self.longest_first {
                if rest.starts_with(phrase.as_str()) {
                    out.push(Token::Phrase(self.by_text[phrase].clone()));
                    rest = &rest[phrase.len()..];
                    matched = true;
                    break;
                }
            }
            if !matched {
                let ch = rest.chars().next().unwrap();
                out.push(Token::Char(ch));
                rest = &rest[ch.len_utf8()..];
            }
        }
        out
    }

    pub fn lookup(&self, code: &str) -> Result<&str, String> {
        self.by_code
            .get(code)
            .map(String::as_str)
            .ok_or_else(|| format!("암호책에 {code}번이 없습니다"))
    }
}
