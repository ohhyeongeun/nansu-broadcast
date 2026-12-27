use std::env;
use std::fs;
use std::io::{self, Read};
use std::path::Path;
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand};

use nansu_broadcast::codebook::DEFAULT_CODEBOOK_KEY;
use nansu_broadcast::encoding::make_encoder;
use nansu_broadcast::phrases::PhraseBook;
use nansu_broadcast::{audio, broadcast, chain, modern, pipeline, stego};

#[derive(Debug, Parser)]
#[command(
    name = "nansu",
    version,
    about = "난수방송 스타일 암호 놀이 도구 (교육·취미용)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Args)]
struct HandArgs {
    /// 손 암호 방식: otp, seed, refs
    #[arg(long, value_parser = ["seed", "refs", "otp"])]
    hand: Option<String>,
    /// 씨앗수 (5자리 이상 숫자)
    #[arg(long)]
    seed: Option<String>,
    /// 참조 번호 (여러 번 지정 가능, 순서도 열쇠)
    #[arg(long = "ref")]
    refs: Vec<String>,
    /// 부호화 방식: jamo 또는 checkerboard
    #[arg(long, default_value = "jamo", value_parser = ["jamo", "checkerboard"])]
    encoding: String,
    /// 부호표·체커보드를 섞는 열쇠 숫자
    #[arg(long, default_value = DEFAULT_CODEBOOK_KEY)]
    codebook_key: String,
    /// 암호책: none, default, 또는 JSON 파일 경로
    #[arg(long, default_value = "none")]
    phrasebook: String,
    /// 해독표 파일 경로 (otp에서는 필수)
    #[arg(long)]
    sheet: Option<String>,
}

#[derive(Debug, Args)]
struct ScriptArgs {
    /// 출력 형식: script, groups, armor, plain
    #[arg(long, default_value = "script", value_parser = ["script", "groups", "armor", "plain"])]
    format: String,
    /// 호출부호 (숫자)
    #[arg(long)]
    call_sign: Option<String>,
    /// 방송문에서 부르는 이름
    #[arg(long, default_value = "15호 탐사대원")]
    recipient: String,
    /// 방송문의 과목 이름
    #[arg(long, default_value = "물리")]
    subject: String,
    /// 본문을 몇 번 읽을지
    #[arg(long, default_value_t = 2)]
    repeat: usize,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// 글을 암호로 바꿔 방송문·포장 글자·PNG·WAV로 내보내기
    Send {
        /// 보낼 글 (없으면 --in 파일이나 표준입력)
        text: Option<String>,
        /// 보낼 글이 든 파일
        #[arg(long = "in")]
        infile: Option<String>,
        #[command(flatten)]
        script: ScriptArgs,
        #[command(flatten)]
        hand: HandArgs,
        /// 현대 암호 층: passphrase 또는 pubkey
        #[arg(long, value_parser = ["passphrase", "pubkey"])]
        lock: Option<String>,
        /// 암호문 열쇠를 읽을 환경변수
        #[arg(long)]
        passphrase_env: Option<String>,
        /// 받는 사람 공개키 파일 (pubkey)
        #[arg(long)]
        to: Option<String>,
        /// AEAD 알고리즘
        #[arg(long, default_value = "chacha20-poly1305", value_parser = ["aes-256-gcm", "chacha20-poly1305"])]
        alg: String,
        /// 바탕 그림 (PNG 숨기기)
        #[arg(long)]
        cover: Option<String>,
        /// MFSK 소리 파일로 내보내기
        #[arg(long)]
        wav: bool,
        /// 리드-솔로몬 여유 바이트 (WAV)
        #[arg(long, default_value_t = audio::DEFAULT_ECC)]
        ecc: usize,
        /// 결과 파일 경로
        #[arg(long)]
        out: Option<String>,
        /// 그림 흩뿌리기 열쇠 환경변수
        #[arg(long)]
        scatter_env: Option<String>,
    },
    /// 방송문·포장 글자·PNG·WAV 풀기
    Receive {
        /// 받은 방송문/글자 파일 (없으면 표준입력)
        #[arg(long = "in")]
        infile: Option<String>,
        /// 묶음 수·검사숫자 확인 건너뛰기
        #[arg(long)]
        no_verify: bool,
        #[command(flatten)]
        hand: HandArgs,
        /// 현대 암호 층: passphrase 또는 pubkey
        #[arg(long, value_parser = ["passphrase", "pubkey"])]
        lock: Option<String>,
        /// 암호문 열쇠를 읽을 환경변수
        #[arg(long)]
        passphrase_env: Option<String>,
        /// 개인키 파일 (pubkey)
        #[arg(long)]
        key: Option<String>,
        /// 숨긴 내용이 든 PNG
        #[arg(long)]
        image: Option<String>,
        /// nansu가 만든 WAV
        #[arg(long)]
        wav: Option<String>,
        /// 그림 흩뿌리기 열쇠 환경변수
        #[arg(long)]
        scatter_env: Option<String>,
    },
    /// 공개키 모드용 열쇠쌍 만들기 (X25519 + ML-KEM-768)
    Keygen {
        /// 파일 이름 앞부분 (NAME.key, NAME.pub)
        name: String,
        /// 기존 파일 덮어쓰기
        #[arg(long)]
        force: bool,
    },
    /// 같은 형식의 가짜 방송(무작위 숫자) 만들기
    Dummy {
        #[arg(long, default_value_t = 20)]
        groups: usize,
        #[arg(long)]
        no_indicator: bool,
        #[command(flatten)]
        script: ScriptArgs,
    },
    /// 사슬덧셈 난수 보기
    Keystream {
        #[arg(long)]
        seed: Option<String>,
        #[arg(long = "ref")]
        refs: Vec<String>,
        #[arg(short = 'n', default_value_t = 50)]
        n: usize,
    },
    /// 부호표나 체커보드 보기
    Table {
        #[arg(long, default_value = "jamo", value_parser = ["jamo", "checkerboard"])]
        encoding: String,
        #[arg(long, default_value = DEFAULT_CODEBOOK_KEY)]
        codebook_key: String,
    },
    /// 그림에 숨길 수 있는 바이트 수
    Capacity {
        image: String,
    },
}

fn load_phrases(spec: &str) -> Result<Option<PhraseBook>, String> {
    match spec {
        "none" => Ok(None),
        "default" => Ok(Some(PhraseBook::default_book())),
        path => Ok(Some(PhraseBook::from_file(path)?)),
    }
}

fn build_hand(args: &HandArgs, receiving: bool) -> Result<Option<pipeline::HandLayer>, String> {
    let Some(method) = &args.hand else {
        return Ok(None);
    };
    let mut h = pipeline::HandLayer::new(method);
    h.seed = args.seed.clone();
    h.refs = args.refs.clone();
    h.encoding = args.encoding.clone();
    h.codebook_key = args.codebook_key.clone();
    h.phrases = load_phrases(&args.phrasebook)?;
    if method == "otp" {
        let sheet_path = args
            .sheet
            .as_deref()
            .ok_or_else(|| "otp 방식에는 --sheet 파일이 필요합니다".to_string())?;
        if receiving {
            let content = fs::read_to_string(sheet_path)
                .map_err(|e| format!("해독표 파일을 읽을 수 없습니다: {e}"))?;
            h.pad_digits = Some(pipeline::pad_from_sheet(&content)?);
        }
    }
    Ok(Some(h))
}

fn read_env_secret(var: Option<&str>, prompt: &str) -> Result<String, String> {
    if let Some(name) = var {
        let val = env::var(name).unwrap_or_default();
        if val.is_empty() {
            return Err(format!("환경변수 {name}가 비어 있습니다"));
        }
        return Ok(val);
    }
    Err(format!(
        "{prompt}: --passphrase-env 옵션으로 환경변수를 지정하세요"
    ))
}

fn read_scatter(var: Option<&str>) -> Result<Option<String>, String> {
    match var {
        None => Ok(None),
        Some(name) => {
            let val = env::var(name).unwrap_or_default();
            if val.is_empty() {
                return Err(format!("환경변수 {name}가 비어 있습니다"));
            }
            Ok(Some(val))
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("오류: {msg}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<(), String> {
    match cli.command {
        Commands::Send {
            text,
            infile,
            script,
            hand,
            lock,
            passphrase_env,
            to,
            alg,
            cover,
            wav,
            ecc,
            out,
            scatter_env,
        } => {
            let raw_text = if let Some(path) = infile {
                fs::read_to_string(&path).map_err(|e| format!("입력 파일을 읽을 수 없습니다: {e}"))?
            } else if let Some(t) = text {
                t
            } else {
                let mut buf = String::new();
                io::stdin()
                    .read_to_string(&mut buf)
                    .map_err(|e| format!("표준입력 읽기 실패: {e}"))?;
                buf
            };
            let input_text = raw_text.trim();
            let hand_layer = build_hand(&hand, false)?;
            let is_otp = hand_layer.as_ref().is_some_and(|h| h.method == "otp");

            let lock_layer = match lock.as_deref() {
                None => None,
                Some("passphrase") => Some(pipeline::LockLayer {
                    passphrase: Some(read_env_secret(passphrase_env.as_deref(), "암호문 열쇠")?),
                    alg,
                    ..Default::default()
                }),
                Some("pubkey") => {
                    let pub_path = to
                        .as_deref()
                        .ok_or_else(|| "--to 공개키 파일이 필요합니다".to_string())?;
                    let pub_text = fs::read_to_string(pub_path)
                        .map_err(|e| format!("공개키 파일을 읽을 수 없습니다: {e}"))?;
                    Some(pipeline::LockLayer {
                        public_key: Some(modern::key_from_text(&pub_text, "public")?),
                        alg,
                        ..Default::default()
                    })
                }
                _ => unreachable!(),
            };

            let output = if cover.is_some() {
                "image".to_string()
            } else if wav {
                "wav".to_string()
            } else {
                script.format
            };
            if (output == "image" || output == "wav") && out.is_none() {
                return Err("--out 결과 파일 경로가 필요합니다".to_string());
            }

            let opts = pipeline::SendOptions {
                hand: hand_layer,
                lock: lock_layer,
                output: output.clone(),
                cover,
                out_path: out,
                scatter_key: read_scatter(scatter_env.as_deref())?,
                call_sign: script.call_sign,
                recipient: script.recipient,
                subject: script.subject,
                repeat: script.repeat,
                ecc,
            };

            let res = pipeline::send(input_text, opts)?;
            if let Some(sheet) = &res.sheet {
                if let Some(sheet_path) = &hand.sheet {
                    fs::write(sheet_path, sheet)
                        .map_err(|e| format!("해독표 저장 실패: {e}"))?;
                    eprintln!("해독표를 {sheet_path}에 저장했습니다. 받는 사람만 가져야 합니다.");
                    if is_otp {
                        eprintln!(
                            "일회용 난수표는 한 번만 쓰고 버리세요. 두 번 쓰면 암호가 무너집니다."
                        );
                    }
                } else {
                    eprintln!("(해독표가 필요하면 --sheet 파일을 주세요)");
                }
            }
            if output == "image" {
                eprintln!(
                    "{}에 숨겼습니다. JPEG로 바꾸거나 메신저가 다시 압축하면 사라집니다.",
                    res.file_path.as_deref().unwrap_or("")
                );
            } else if output == "wav" {
                eprintln!(
                    "{} ({:.1}초)를 만들었습니다.",
                    res.file_path.as_deref().unwrap_or(""),
                    res.seconds.unwrap_or(0.0)
                );
            }
            if let Some(text_out) = res.text_out {
                print!("{text_out}");
            }
            Ok(())
        }
        Commands::Receive {
            infile,
            no_verify,
            hand,
            lock,
            passphrase_env,
            key,
            image,
            wav,
            scatter_env,
        } => {
            let text_in = if image.is_none() && wav.is_none() {
                if let Some(path) = infile {
                    Some(
                        fs::read_to_string(&path)
                            .map_err(|e| format!("입력 파일을 읽을 수 없습니다: {e}"))?,
                    )
                } else {
                    let mut buf = String::new();
                    io::stdin()
                        .read_to_string(&mut buf)
                        .map_err(|e| format!("표준입력 읽기 실패: {e}"))?;
                    Some(buf)
                }
            } else {
                None
            };

            let hand_layer = build_hand(&hand, true)?;
            let lock_layer = match lock.as_deref() {
                None => None,
                Some("passphrase") => Some(pipeline::LockLayer {
                    passphrase: Some(read_env_secret(passphrase_env.as_deref(), "암호문 열쇠")?),
                    ..Default::default()
                }),
                Some("pubkey") => {
                    let key_path = key
                        .as_deref()
                        .ok_or_else(|| "--key 개인키 파일이 필요합니다".to_string())?;
                    let key_text = fs::read_to_string(key_path)
                        .map_err(|e| format!("개인키 파일을 읽을 수 없습니다: {e}"))?;
                    Some(pipeline::LockLayer {
                        private_key: Some(modern::key_from_text(&key_text, "private")?),
                        ..Default::default()
                    })
                }
                _ => unreachable!(),
            };

            let out = pipeline::receive(pipeline::ReceiveOptions {
                text_in,
                image,
                wav,
                hand: hand_layer,
                lock: lock_layer,
                scatter_key: read_scatter(scatter_env.as_deref())?,
                verify: !no_verify,
            })?;
            println!("{out}");
            Ok(())
        }
        Commands::Keygen { name, force } => {
            let (priv_key, pub_key) = modern::generate_keypair();
            let priv_path = format!("{name}.key");
            let pub_path = format!("{name}.pub");
            if Path::new(&priv_path).exists() && !force {
                return Err(format!("{priv_path}가 이미 있습니다 (--force로 덮어쓰기)"));
            }
            fs::write(&priv_path, modern::key_to_text(&priv_key, "private"))
                .map_err(|e| format!("개인키 저장 실패: {e}"))?;
            fs::write(&pub_path, modern::key_to_text(&pub_key, "public"))
                .map_err(|e| format!("공개키 저장 실패: {e}"))?;
            println!(
                "개인키: {priv_path} (남에게 주지 마세요)\n공개키: {pub_path} (보내는 사람에게 주세요)"
            );
            Ok(())
        }
        Commands::Dummy {
            groups,
            no_indicator,
            script,
        } => {
            let msg = broadcast::dummy(groups, script.call_sign, !no_indicator)?;
            let rendered = broadcast::render(
                &msg,
                &script.format,
                &script.recipient,
                &script.subject,
                script.repeat,
            )?;
            print!("{rendered}");
            Ok(())
        }
        Commands::Keystream { seed, refs, n } => {
            let resolved = if !refs.is_empty() {
                chain::seed_from_refs(&refs)
            } else {
                seed.ok_or_else(|| "--seed 또는 --ref가 필요합니다".to_string())?
            };
            println!("{}", chain::keystream(&resolved, n)?);
            Ok(())
        }
        Commands::Table {
            encoding,
            codebook_key,
        } => {
            let enc = make_encoder(&encoding, &codebook_key)?;
            println!("{}", enc.describe().join("\n"));
            Ok(())
        }
        Commands::Capacity { image } => {
            println!("{} 바이트", stego::capacity(&image)?);
            Ok(())
        }
    }
}
