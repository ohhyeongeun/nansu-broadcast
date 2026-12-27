//! Broadcast formatting: 5-digit groups, headers, check digits, script/groups render & parse,
//! dummy traffic, byte<->digit encoding, and decode sheet.

use std::collections::BTreeMap;

use regex::Regex;

use crate::handcipher::random_digits;

pub const GROUP: usize = 5;
pub const REPEAT_MARK: &str = "다시 한번 반복하겠습니다.";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub body: String,
    pub call_sign: Option<String>,
    pub indicator: Option<String>,
}

impl Message {
    pub fn new(body: impl Into<String>) -> Self {
        Self {
            body: body.into(),
            call_sign: None,
            indicator: None,
        }
    }

    pub fn with_call_sign(mut self, cs: Option<String>) -> Self {
        self.call_sign = cs;
        self
    }

    pub fn with_indicator(mut self, ind: Option<String>) -> Self {
        self.indicator = ind;
        self
    }

    pub fn groups(&self) -> Result<Vec<String>, String> {
        to_groups(&self.body)
    }

    pub fn check(&self) -> Result<String, String> {
        check_group(&self.body)
    }
}

pub fn to_groups(digits: &str) -> Result<Vec<String>, String> {
    if digits.len() % GROUP != 0 {
        return Err("숫자열 길이가 5의 배수가 아닙니다".to_string());
    }
    Ok(digits
        .as_bytes()
        .chunks(GROUP)
        .map(|c| std::str::from_utf8(c).unwrap().to_string())
        .collect())
}

pub fn check_group(digits: &str) -> Result<String, String> {
    let mut sums = [0u32; GROUP];
    for g in to_groups(digits)? {
        for (k, b) in g.bytes().enumerate() {
            sums[k] += (b - b'0') as u32;
        }
    }
    Ok(sums
        .iter()
        .map(|&s| (b'0' + (s % 10) as u8) as char)
        .collect())
}

pub fn read_group(g: &str) -> String {
    format!("{}페지 {}번", &g[..3], &g[3..])
}

pub fn render(
    msg: &Message,
    style: &str,
    recipient: &str,
    subject: &str,
    repeat: usize,
) -> Result<String, String> {
    let groups = msg.groups()?;
    let chk = msg.check()?;

    let mut head = Vec::new();
    if let Some(cs) = &msg.call_sign {
        head.push(format!("호출부호 {cs}."));
    }
    head.push(format!("{}묶음.", groups.len()));

    let mut block = vec![head.join(" ")];
    if let Some(ind) = &msg.indicator {
        block.push(format!("지표군 {ind}."));
    }
    match style {
        "script" => {
            let spoken = groups
                .iter()
                .map(|g| read_group(g))
                .collect::<Vec<_>>()
                .join(", ");
            block.push(format!("{spoken}."));
        }
        "groups" => {
            for chunk in groups.chunks(10) {
                block.push(chunk.join(" "));
            }
        }
        _ => return Err("style은 script 또는 groups".to_string()),
    }
    block.push(format!("검사 {chk}."));

    if style == "groups" {
        return Ok(block.join("\n") + "\n");
    }

    let mut lines = vec![
        format!("지금부터 {recipient}들을 위한 원격교육대학 {subject} 복습과제를 알려드리겠습니다."),
        String::new(),
    ];
    lines.extend(block.iter().cloned());
    for _ in 0..repeat.saturating_sub(1) {
        lines.push(String::new());
        lines.push(REPEAT_MARK.to_string());
        lines.push(String::new());
        lines.extend(block.iter().cloned());
    }
    lines.push(String::new());
    lines.push(format!(
        "이상으로 {recipient}들을 위한 원격교육대학 {subject} 복습과제를 마치겠습니다."
    ));
    Ok(lines.join("\n") + "\n")
}

pub fn parse(text: &str, verify: bool) -> Result<Message, String> {
    let mut first = text.split(REPEAT_MARK).next().unwrap_or("").to_string();

    let take = |first: &mut String, pattern: &str| -> Option<String> {
        let re = Regex::new(pattern).unwrap();
        let caps = re.captures(first)?;
        let m = caps.get(0)?;
        let val = caps.get(1)?.as_str().to_string();
        let start = m.start();
        let end = m.end();
        first.replace_range(start..end, " ");
        Some(val)
    };

    let call = take(&mut first, r"호출부호\s*(\d+)\s*\.?");
    let count = take(&mut first, r"(\d+)\s*묶음\s*\.?");
    let ind = take(&mut first, r"지표군\s*(\d{5})\s*\.?");
    let chk = take(&mut first, r"검사\s*(\d{5})\s*\.?");

    let page_re = Regex::new(r"(\d{3})\s*페지\s*(\d{2})\s*번").unwrap();
    let pairs: Vec<String> = page_re
        .captures_iter(&first)
        .map(|c| format!("{}{}", &c[1], &c[2]))
        .collect();

    let groups: Vec<String> = if !pairs.is_empty() {
        pairs
    } else {
        // Find standalone 5-digit runs (not preceded or followed by another ASCII digit)
        let bytes = first.as_bytes();
        let mut found = Vec::new();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i].is_ascii_digit() {
                let start = i;
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
                if i - start == 5 {
                    found.push(first[start..i].to_string());
                }
            } else {
                i += 1;
            }
        }
        found
    };

    if groups.is_empty() {
        return Err("숫자 묶음을 찾지 못했습니다".to_string());
    }
    let msg = Message {
        body: groups.join(""),
        call_sign: call,
        indicator: ind,
    };
    if verify {
        if let Some(c_str) = count {
            let expected: usize = c_str.parse().unwrap_or(0);
            if expected != groups.len() {
                return Err(format!(
                    "묶음 수가 맞지 않습니다: 머리말은 {c_str}, 받은 것은 {}",
                    groups.len()
                ));
            }
        }
        if let Some(chk_str) = chk {
            let actual = msg.check()?;
            if chk_str != actual {
                return Err(format!(
                    "검사숫자가 맞지 않습니다 ({chk_str} ≠ {actual}). 받아 적다가 틀렸을 수 있어요"
                ));
            }
        }
    }
    Ok(msg)
}

pub fn dummy(
    groups: usize,
    call_sign: Option<String>,
    with_indicator: bool,
) -> Result<Message, String> {
    if groups < 1 {
        return Err("묶음 수는 1 이상".to_string());
    }
    Ok(Message {
        body: random_digits(groups * GROUP),
        call_sign: Some(call_sign.unwrap_or_else(|| random_digits(3))),
        indicator: if with_indicator {
            Some(random_digits(GROUP))
        } else {
            None
        },
    })
}

pub fn bytes_to_digits(data: &[u8]) -> String {
    let mut digits = String::with_capacity(data.len() * 3 + GROUP);
    for &b in data {
        use std::fmt::Write;
        let _ = write!(&mut digits, "{b:03}");
    }
    let rem = digits.len() % GROUP;
    if rem != 0 {
        for _ in 0..(GROUP - rem) {
            digits.push('9');
        }
    }
    digits
}

pub fn digits_to_bytes(digits: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut k = 0;
    while k + 3 <= digits.len() {
        let v: u16 = digits[k..k + 3]
            .parse()
            .map_err(|_| "숫자열이 잘못되었습니다".to_string())?;
        if v > 255 {
            break;
        }
        out.push(v as u8);
        k += 3;
    }
    Ok(out)
}

pub fn decode_sheet(
    encoder_lines: &[String],
    seed: Option<&str>,
    refs: Option<&[String]>,
    pad_digits: Option<&str>,
    indicator: Option<&str>,
    phrases: Option<&BTreeMap<String, String>>,
) -> Result<String, String> {
    let mut lines = vec!["[해독표] 받는 사람만 가질 것".to_string(), String::new()];
    if let Some(ind) = indicator {
        lines.push(format!("■ 지표군 {ind}: 이 장의 난수표를 쓸 것"));
    }
    lines.extend([
        "■ 1단계: 방송의 묶음 수와 검사숫자로 받아 적은 숫자를 확인한다. 반복 부분은 버린다.".to_string(),
        "■ 2단계: 아래 난수를 자리마다 뺀다 (받아내림 없음, 음수면 +10)".to_string(),
        "■ 3단계: 아래 부호화 규칙으로 숫자를 글자로 바꾼다. 자음으로 시작하면 초성·중성·종성 세 기호가 한 글자".to_string(),
        "■ 끝에 남는 (띄움)과 자투리 숫자는 버린다".to_string(),
        String::new(),
    ]);
    if let Some(s) = seed {
        if let Some(ref_list) = refs {
            if !ref_list.is_empty() {
                lines.push(
                    "■ 난수 만들기: 아래 참조 번호들에서 숫자만 뽑아 순서대로 이어 붙인 것이 씨앗수"
                        .to_string(),
                );
                for r in ref_list {
                    lines.push(format!("    {r}"));
                }
            }
        }
        lines.push(format!("■ 씨앗수: {s}"));
        lines.push(
            "■ 사슬덧셈: 이웃한 두 숫자를 더해 일의 자리만 뒤에 붙인다. 씨앗 뒤에 새로 생긴 숫자부터 쓴다."
                .to_string(),
        );
    }
    if let Some(pd) = pad_digits {
        lines.push("■ 일회용 난수표 (한 번 쓰면 버릴 것. 두 번 쓰면 암호가 무너짐)".to_string());
        let groups = to_groups(pd)?;
        for chunk in groups.chunks(6) {
            lines.push(format!("    {}", chunk.join(" ")));
        }
    }
    lines.push(String::new());
    lines.extend(encoder_lines.iter().cloned());
    if let Some(pb) = phrases {
        lines.push(String::new());
        lines.push("■ 암호책".to_string());
        let items: Vec<_> = pb.iter().collect();
        for chunk in items.chunks(4) {
            let row = chunk
                .iter()
                .map(|(c, t)| format!("{c} {t}"))
                .collect::<Vec<_>>()
                .join("   ");
            lines.push(format!("    {row}"));
        }
    }
    Ok(lines.join("\n") + "\n")
}
