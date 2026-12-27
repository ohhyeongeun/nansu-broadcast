//! Hangul syllable decomposition and composition (11,172 modern syllables).

pub const SBASE: u32 = 0xAC00;
pub const SCOUNT: u32 = 11_172;
pub const NCOUNT: u32 = 21 * 28;

pub const INITIALS: &[char] = &[
    'ㄱ', 'ㄲ', 'ㄴ', 'ㄷ', 'ㄸ', 'ㄹ', 'ㅁ', 'ㅂ', 'ㅃ', 'ㅅ', 'ㅆ', 'ㅇ', 'ㅈ', 'ㅉ', 'ㅊ',
    'ㅋ', 'ㅌ', 'ㅍ', 'ㅎ',
];

pub const MEDIALS: &[char] = &[
    'ㅏ', 'ㅐ', 'ㅑ', 'ㅒ', 'ㅓ', 'ㅔ', 'ㅕ', 'ㅖ', 'ㅗ', 'ㅘ', 'ㅙ', 'ㅚ', 'ㅛ', 'ㅜ', 'ㅝ',
    'ㅞ', 'ㅟ', 'ㅠ', 'ㅡ', 'ㅢ', 'ㅣ',
];

pub const FINALS: &[Option<char>] = &[
    None,
    Some('ㄱ'),
    Some('ㄲ'),
    Some('ㄳ'),
    Some('ㄴ'),
    Some('ㄵ'),
    Some('ㄶ'),
    Some('ㄷ'),
    Some('ㄹ'),
    Some('ㄺ'),
    Some('ㄻ'),
    Some('ㄼ'),
    Some('ㄽ'),
    Some('ㄾ'),
    Some('ㄿ'),
    Some('ㅀ'),
    Some('ㅁ'),
    Some('ㅂ'),
    Some('ㅄ'),
    Some('ㅅ'),
    Some('ㅆ'),
    Some('ㅇ'),
    Some('ㅈ'),
    Some('ㅊ'),
    Some('ㅋ'),
    Some('ㅌ'),
    Some('ㅍ'),
    Some('ㅎ'),
];

pub fn is_syllable(ch: char) -> bool {
    let cp = ch as u32;
    (SBASE..SBASE + SCOUNT).contains(&cp)
}

pub fn is_initial(s: &str) -> bool {
    let mut chars = s.chars();
    match (chars.next(), chars.next()) {
        (Some(c), None) => INITIALS.contains(&c),
        _ => false,
    }
}

pub fn is_medial(s: &str) -> bool {
    let mut chars = s.chars();
    match (chars.next(), chars.next()) {
        (Some(c), None) => MEDIALS.contains(&c),
        _ => false,
    }
}

pub fn is_final(s: &str) -> bool {
    if s.is_empty() {
        return true;
    }
    let mut chars = s.chars();
    match (chars.next(), chars.next()) {
        (Some(c), None) => FINALS.contains(&Some(c)),
        _ => false,
    }
}

/// `'강'` -> `('ㄱ', 'ㅏ', Some('ㅇ'))`. Without final consonant -> `None`.
pub fn decompose(ch: char) -> Result<(char, char, Option<char>), String> {
    if !is_syllable(ch) {
        return Err(format!("한글 음절이 아닙니다: {ch:?}"));
    }
    let idx = (ch as u32) - SBASE;
    let i = (idx / NCOUNT) as usize;
    let m = ((idx % NCOUNT) / 28) as usize;
    let f = (idx % 28) as usize;
    Ok((INITIALS[i], MEDIALS[m], FINALS[f]))
}

pub fn compose(initial: char, medial: char, final_jamo: Option<char>) -> Result<char, String> {
    let i = INITIALS
        .iter()
        .position(|&c| c == initial)
        .ok_or_else(|| format!("합칠 수 없는 자모: {initial:?} {medial:?} {final_jamo:?}"))?;
    let m = MEDIALS
        .iter()
        .position(|&c| c == medial)
        .ok_or_else(|| format!("합칠 수 없는 자모: {initial:?} {medial:?} {final_jamo:?}"))?;
    let f = FINALS
        .iter()
        .position(|&c| c == final_jamo)
        .ok_or_else(|| format!("합칠 수 없는 자모: {initial:?} {medial:?} {final_jamo:?}"))?;
    let cp = SBASE + (i as u32) * NCOUNT + (m as u32) * 28 + (f as u32);
    char::from_u32(cp).ok_or_else(|| "invalid hangul codepoint".to_string())
}
