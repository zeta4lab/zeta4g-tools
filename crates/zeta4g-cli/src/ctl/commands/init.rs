//! 저장소 초기화 명령
//!
//! `z4g server init` storage initialization.

use std::fs::OpenOptions;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use zeta4g_common::{
    DEFAULT_BOOTSTRAP_TTL_SECS, DEFAULT_CORE_TOML, DEFAULT_SERVER_TOML, GENERATED_CONFIG_FILES,
    prepare_runtime_state, render_bootstrap_envelope,
};
use zeta4g_data_protection::{atomic_write_owner_only, ensure_owner_only_directory};

/// 저장소 초기화
///
/// # 작업 내용
/// 1. 홈 디렉토리 구조 생성 (databases, logs, config)
/// 2. 에디션에 따른 기본 설정 파일 생성
/// 3. --clean 옵션 시 데이터와 생성 설정 초기화
pub fn cmd_init(
    home: PathBuf,
    edition: &str,
    force: bool,
    clean: bool,
    yes: bool,
    generate_bootstrap_credential: bool,
    bootstrap_output: Option<&Path>,
) -> ExitCode {
    let bootstrap_output_to_create = if generate_bootstrap_credential {
        let Some(output) = bootstrap_output else {
            eprintln!("Error: --bootstrap-output is required when generating a credential");
            return ExitCode::FAILURE;
        };
        Some(output)
    } else {
        if clean && let Err(error) = validate_external_bootstrap_source() {
            eprintln!("Error: [SV-BOOT-006] {error}");
            return ExitCode::FAILURE;
        }
        None
    };
    if clean
        && let Some(output) = bootstrap_output_to_create
        && let Err(error) = validate_bootstrap_output_location(&home, output)
    {
        eprintln!("Error: bootstrap output is not durable across clean init: {error}");
        return ExitCode::FAILURE;
    }

    println!("Initializing Zeta4G storage...");
    println!("  Home: {}", home.display());
    println!("  Edition: {}", edition);

    // 0. --clean 옵션: 데이터와 도구 소유 설정 초기화
    if clean {
        let db_dir = home.join("databases");
        let config_dir = home.join("config");
        if !yes {
            println!("\n⚠️  WARNING: clean reinitialization will:");
            println!("   - delete all data in {}", db_dir.display());
            println!(
                "   - replace generated Zeta4G configuration files in {}",
                config_dir.display()
            );
            println!("   - delete logs in {}", home.join("logs").display());
            print!("   Continue? [y/N] ");
            if io::stdout().flush().is_err() {
                eprintln!("Error: Failed to write confirmation prompt");
                return ExitCode::FAILURE;
            }

            let mut input = String::new();
            if io::stdin().read_line(&mut input).is_err() {
                eprintln!("Error: Failed to read input");
                return ExitCode::FAILURE;
            }

            let input = input.trim().to_lowercase();
            if input != "y" && input != "yes" {
                println!("Aborted.");
                return ExitCode::SUCCESS;
            }
        }

        if let Some(output) = bootstrap_output_to_create {
            if let Err(error) = create_bootstrap_envelope(output) {
                eprintln!(
                    "Error: Failed to create bootstrap credential file '{}': {error}",
                    output.display()
                );
                return ExitCode::FAILURE;
            }
            println!(
                "Created one-time bootstrap credential: {}",
                output.display()
            );
        }

        if db_dir.exists() {
            if let Err(e) = std::fs::remove_dir_all(&db_dir) {
                eprintln!("Error: Failed to remove databases directory: {}", e);
                return ExitCode::FAILURE;
            }
            println!("  Cleaned: {}", db_dir.display());
        }

        for filename in GENERATED_CONFIG_FILES {
            let path = config_dir.join(filename);
            if path.exists() {
                if let Err(error) = std::fs::remove_file(&path) {
                    eprintln!(
                        "Error: Failed to remove generated configuration '{}': {}",
                        path.display(),
                        error
                    );
                    return ExitCode::FAILURE;
                }
                println!("  Cleaned: {}", path.display());
            }
        }

        let logs_dir = home.join("logs");
        if logs_dir.exists() {
            if let Err(e) = std::fs::remove_dir_all(&logs_dir) {
                eprintln!("Warning: Failed to remove logs directory: {}", e);
            } else {
                println!("  Cleaned: {}", logs_dir.display());
            }
        }
    }

    if !clean && let Some(output) = bootstrap_output_to_create {
        if let Err(error) = create_bootstrap_envelope(output) {
            eprintln!(
                "Error: Failed to create bootstrap credential file '{}': {error}",
                output.display()
            );
            return ExitCode::FAILURE;
        }
        println!(
            "Created one-time bootstrap credential: {}",
            output.display()
        );
    }

    let data_dir = home.join("databases");
    let config_dir = home.join("config");
    if let Err(error) = prepare_runtime_state(&data_dir, &config_dir) {
        eprintln!("Error: {error}");
        return ExitCode::FAILURE;
    }

    // 1. 형식 검증을 통과한 뒤 나머지 디렉토리 생성
    if let Err(e) = create_directories(&home, edition) {
        eprintln!("Error: Failed to create directories: {}", e);
        return ExitCode::FAILURE;
    }

    // 2. 설정 파일 생성
    if let Err(e) = create_config_files(&config_dir, edition, force || clean) {
        eprintln!("Error: Failed to create config files: {}", e);
        return ExitCode::FAILURE;
    }

    println!("\nInitialization complete!");
    println!("\nDirectory structure:");
    println!("  {}/", home.display());
    println!("  ├── databases/    # Graph data storage");
    println!("  ├── logs/         # Server logs");
    println!("  └── config/       # Configuration files");

    println!("\nNext steps:");
    println!(
        "  1. Review configuration files in {}/",
        config_dir.display()
    );
    println!("  2. Start the server: z4g server start");

    ExitCode::SUCCESS
}

fn validate_external_bootstrap_source() -> io::Result<()> {
    let file = std::env::var_os("ZETA4G_BOOTSTRAP_CREDENTIAL_FILE");
    let username = std::env::var("ZETA4G_BOOTSTRAP_USERNAME").ok();
    let password = std::env::var("ZETA4G_BOOTSTRAP_PASSWORD").ok();
    let expiry = std::env::var("ZETA4G_BOOTSTRAP_EXPIRES_AT_UNIX").ok();
    if file.is_some() && (username.is_some() || password.is_some() || expiry.is_some()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "bootstrap file and direct environment sources cannot be combined",
        ));
    }
    if let Some(path) = file {
        return validate_external_bootstrap_file(Path::new(&path));
    }
    match (username, password, expiry) {
        (Some(username), Some(password), Some(expiry)) => {
            if username.trim().is_empty() || !valid_bootstrap_password(&password) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "external bootstrap credential does not meet policy",
                ));
            }
            let expiry = expiry
                .parse::<u64>()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid expiry"))?;
            validate_expiry(expiry)?;
            Ok(())
        }
        (None, None, None) => Err(io::Error::new(
            io::ErrorKind::NotFound,
            "clean initialization requires an external or generated bootstrap credential",
        )),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "bootstrap username, password, and expiry must be provided together",
        )),
    }
}

fn validate_external_bootstrap_file(path: &Path) -> io::Result<()> {
    let content = zeta4g_common::load_secret_file(path, "ZETA4G_BOOTSTRAP_CREDENTIAL_FILE")
        .map_err(io::Error::other)?;
    let envelope: toml::Value = toml::from_str(&content)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid bootstrap envelope"))?;
    let table = envelope
        .as_table()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid bootstrap envelope"))?;
    let version = table.get("version").and_then(toml::Value::as_integer);
    let username = table.get("username").and_then(toml::Value::as_str);
    let password = table.get("password").and_then(toml::Value::as_str);
    let expiry = table
        .get("expires_at_unix")
        .and_then(toml::Value::as_integer);
    if table.len() != 4
        || version != Some(i64::from(zeta4g_common::BOOTSTRAP_ENVELOPE_VERSION))
        || username.is_none_or(|value| value.trim().is_empty())
        || password.is_none_or(|value| !valid_bootstrap_password(value))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid bootstrap envelope",
        ));
    }
    let expiry = expiry
        .and_then(|value| u64::try_from(value).ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid bootstrap expiry"))?;
    validate_expiry(expiry)
}

fn valid_bootstrap_password(password: &str) -> bool {
    zeta4g_credential::PasswordPolicy::default()
        .validate(&zeta4g_credential::CredentialSecret::new(password))
        .is_ok()
}

fn validate_expiry(expiry: u64) -> io::Result<()> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_secs();
    if expiry <= now {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "bootstrap credential has expired",
        ));
    }
    Ok(())
}

fn validate_bootstrap_output_location(home: &Path, output: &Path) -> io::Result<()> {
    let parent = output.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "bootstrap output requires an existing parent directory",
        )
    })?;
    let resolved_parent = parent.canonicalize()?;
    for removed_dir in [home.join("databases"), home.join("logs")] {
        let resolved_removed = removed_dir
            .canonicalize()
            .unwrap_or_else(|_| removed_dir.clone());
        if resolved_parent.starts_with(&resolved_removed) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "output cannot be placed in a directory removed by --clean",
            ));
        }
    }
    let output_name = output.file_name();
    if resolved_parent
        == home
            .join("config")
            .canonicalize()
            .unwrap_or_else(|_| home.join("config"))
        && output_name.is_some_and(|name| {
            GENERATED_CONFIG_FILES
                .iter()
                .any(|generated| name == std::ffi::OsStr::new(generated))
        })
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "output cannot replace a generated configuration file",
        ));
    }
    Ok(())
}

fn create_bootstrap_envelope(path: &Path) -> io::Result<()> {
    let random: [u8; 32] = rand::random();
    let username = format!("operator-{}", hex::encode(&random[..8]));
    let password = hex::encode(random);
    let expires_at_unix = SystemTime::now()
        .checked_add(Duration::from_secs(DEFAULT_BOOTSTRAP_TTL_SECS))
        .ok_or_else(|| io::Error::other("bootstrap expiry overflow"))?
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_secs();
    let content = render_bootstrap_envelope(&username, &password, expires_at_unix);

    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(content.as_bytes())?;
    file.sync_all()
}

/// 디렉토리 구조 생성
fn create_directories(home: &Path, _edition: &str) -> std::io::Result<()> {
    prepare_owner_only_directory(home)?;
    let dirs = vec![
        home.join("databases"),
        home.join("logs"),
        home.join("config"),
    ];

    for dir in &dirs {
        if !dir.exists() {
            prepare_owner_only_directory(dir)?;
            println!("  Created: {}", dir.display());
        } else {
            prepare_owner_only_directory(dir)?;
            println!("  Exists:  {}", dir.display());
        }
    }

    Ok(())
}

fn prepare_owner_only_directory(path: &Path) -> std::io::Result<()> {
    if path.exists() {
        let metadata = std::fs::symlink_metadata(path)?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("runtime path is not a real directory: {}", path.display()),
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
        }
    }
    ensure_owner_only_directory(path).map_err(|error| std::io::Error::other(error.to_string()))
}

/// 에디션별 설정 파일 생성
pub(super) fn create_config_files(
    config_dir: &Path,
    edition: &str,
    force: bool,
) -> std::io::Result<()> {
    write_config_if_needed(
        config_dir,
        "edition.toml",
        &format!("edition = \"{edition}\"\n"),
        force,
    )?;

    // core.toml - 모든 에디션
    write_config_if_needed(config_dir, "core.toml", DEFAULT_CORE_TOML, force)?;

    match edition {
        "base" => {
            write_config_if_needed(config_dir, "server.toml", DEFAULT_SERVER_TOML, force)?;
        }
        "ha" => {
            write_config_if_needed(config_dir, "server.toml", DEFAULT_SERVER_TOML, force)?;
        }
        "gx" => {
            write_config_if_needed(config_dir, "server.toml", DEFAULT_SERVER_TOML, force)?;
        }
        _ => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "unsupported server edition '{}'; valid editions: base, ha, gx",
                    edition
                ),
            ));
        }
    }

    Ok(())
}

/// prompts.yaml 생성.
///
/// 서버 제품군 초기화에서는 호출하지 않는다. RAG/GraphRAG index tooling 분리 후
/// 별도 초기화 경로에서 재사용할 수 있도록 템플릿은 보존한다.
#[allow(dead_code)]
fn create_prompts_config(config_dir: &Path, force: bool) -> std::io::Result<()> {
    let prompts_dir = config_dir.join("prompts");

    // prompts.yaml (메인 설정)
    write_config_if_needed(
        &prompts_dir,
        "config.yaml",
        DEFAULT_PROMPTS_CONFIG_YAML,
        force,
    )?;

    // 개별 프롬프트 파일들 - GraphRAG
    let graphrag_dir = prompts_dir.join(zeta4g_common::GRAPHRAG_ONTOLOGY_NAME);
    write_config_if_needed(
        &graphrag_dir,
        "entity_extraction.yaml",
        PROMPT_GRAPHRAG_ENTITY,
        force,
    )?;
    write_config_if_needed(
        &graphrag_dir,
        "claim_extraction.yaml",
        PROMPT_GRAPHRAG_CLAIM,
        force,
    )?;
    write_config_if_needed(
        &graphrag_dir,
        "covariate_extraction.yaml",
        PROMPT_GRAPHRAG_COVARIATE,
        force,
    )?;
    write_config_if_needed(
        &graphrag_dir,
        "community_report.yaml",
        PROMPT_GRAPHRAG_COMMUNITY_REPORT,
        force,
    )?;
    write_config_if_needed(
        &graphrag_dir,
        "hierarchy_report.yaml",
        PROMPT_GRAPHRAG_HIERARCHY_REPORT,
        force,
    )?;
    write_config_if_needed(
        &graphrag_dir,
        "global_search_map.yaml",
        PROMPT_GRAPHRAG_GLOBAL_MAP,
        force,
    )?;
    write_config_if_needed(
        &graphrag_dir,
        "global_search_reduce.yaml",
        PROMPT_GRAPHRAG_GLOBAL_REDUCE,
        force,
    )?;
    write_config_if_needed(
        &graphrag_dir,
        "local_search.yaml",
        PROMPT_GRAPHRAG_LOCAL,
        force,
    )?;
    write_config_if_needed(
        &graphrag_dir,
        "drift_search.yaml",
        PROMPT_GRAPHRAG_DRIFT,
        force,
    )?;

    // 개별 프롬프트 파일들 - RAG
    let rag_dir = prompts_dir.join("rag");
    write_config_if_needed(&rag_dir, "qa.yaml", PROMPT_RAG_QA, force)?;
    write_config_if_needed(&rag_dir, "text2cypher.yaml", PROMPT_RAG_TEXT2CYPHER, force)?;
    write_config_if_needed(
        &rag_dir,
        "hallucination_detection.yaml",
        PROMPT_RAG_HALLUCINATION,
        force,
    )?;
    write_config_if_needed(
        &rag_dir,
        "relation_extraction.yaml",
        PROMPT_RAG_RELATION,
        force,
    )?;

    Ok(())
}

/// 설정 파일 작성 (force가 아니면 기존 파일 유지)
fn write_config_if_needed(
    config_dir: &Path,
    filename: &str,
    content: &str,
    force: bool,
) -> std::io::Result<()> {
    let path = config_dir.join(filename);
    let existed = path.exists();

    if existed && !force {
        println!(
            "  Skipped: {} (already exists, use --force to overwrite)",
            filename
        );
        return Ok(());
    }

    atomic_write_owner_only(&path, content.as_bytes())
        .map_err(|error| std::io::Error::other(error.to_string()))?;

    if existed {
        println!("  Overwrote: {}", filename);
    } else {
        println!("  Created: {}", filename);
    }

    Ok(())
}

// ============================================================================
// Default Configuration Templates
// ============================================================================

#[allow(dead_code)]
const DEFAULT_MODEL_TOML: &str = r#"# Zeta4G Model Configuration (LLM + Embedding unified)

# =============================================================================
# LLM Section
# =============================================================================
[llm]
default = "openai"

# Cloudflare Workers AI (기본)
[llm.providers.openai]
enabled = true
api_key = "${CLOUDFLARE_WORKERS_AI_TOKEN}"
base_url = "https://api.cloudflare.com/client/v4/accounts/${CLOUDFLARE_ACCOUNT_ID}/ai/v1"
model = "@cf/qwen/qwen3-30b-a3b-fp8"
timeout_secs = 120

# Community Report 생성용 (대형 모델)
[llm.providers.llama70b]
enabled = true
type = "openai_compatible"
api_key = "${CLOUDFLARE_WORKERS_AI_TOKEN}"
base_url = "https://api.cloudflare.com/client/v4/accounts/${CLOUDFLARE_ACCOUNT_ID}/ai/v1"
model = "@cf/meta/llama-3.3-70b-instruct-fp8-fast"
timeout_secs = 180

# RAG 질의 응답용 (추론 모델)
[llm.providers.deepseek-r1]
enabled = true
type = "openai_compatible"
api_key = "${CLOUDFLARE_WORKERS_AI_TOKEN}"
base_url = "https://api.cloudflare.com/client/v4/accounts/${CLOUDFLARE_ACCOUNT_ID}/ai/v1"
model = "@cf/deepseek-ai/deepseek-r1-distill-qwen-32b"
timeout_secs = 180

# Google Gemini (대안)
[llm.providers.gemini]
enabled = false
api_key = "${GOOGLE_AI_API_KEY}"
model = "gemini-2.5-flash-lite"
timeout_secs = 60

# Ollama (로컬)
[llm.providers.ollama]
enabled = false
model = "llama3:8b"
base_url = "http://localhost:11434"
timeout_secs = 120

# Task별 프로바이더 매핑
[llm.tasks]
extraction = "openai"
reports = "llama70b"
query = "deepseek-r1"

[llm.token_counting]
cache_capacity = 10000
cache_ttl_secs = 3600
cjk_weight = 2.5
code_weight = 1.2

[llm.retry]
enabled = true
max_retries = 3
base_delay_ms = 1000
max_delay_ms = 10000
backoff_strategy = "exponential"

[llm.circuit_breaker]
enabled = true
failure_threshold = 5
failure_window_secs = 60
half_open_timeout_secs = 30
success_threshold = 3

# =============================================================================
# Embedding Section
# =============================================================================
[embedding]
default = "openai"

# Cloudflare Workers AI (기본)
[embedding.providers.openai]
enabled = true
api_key = "${CLOUDFLARE_WORKERS_AI_TOKEN}"
base_url = "https://api.cloudflare.com/client/v4/accounts/${CLOUDFLARE_ACCOUNT_ID}/ai/v1"
model = "@cf/qwen/qwen3-embedding-0.6b"
dimensions = 1024
timeout_secs = 30

# Google (대안)
[embedding.providers.google]
enabled = false
api_key = "${GOOGLE_AI_API_KEY}"
model = "gemini-embedding-001"
# dimensions = 3072  # omit for auto-detect
timeout_secs = 30

# Ollama (로컬)
[embedding.providers.ollama]
enabled = false
model = "nomic-embed-text"
base_url = "http://localhost:11434"
# dimensions = 768  # omit for auto-detect
timeout_secs = 60

[embedding.batch]
max_size = 100
timeout_ms = 30000

[embedding.retry]
enabled = true
max_retries = 3
base_delay_ms = 1000
max_delay_ms = 10000
backoff_strategy = "exponential"

# =============================================================================
# Common Section
# =============================================================================
[common]
cache_enabled = true
cache_ttl_seconds = 3600
cache_max_size = 10000
"#;

// ============================================================================
// Prompt Configuration Templates (index tooling)
// ============================================================================

const DEFAULT_PROMPTS_CONFIG_YAML: &str = r#"# Zeta4G Prompts Configuration
# zeta4g-index tooling

version: "1.0.0"
default_language: ko

# Prompt file locations:
# - graphrag/*.yaml: GraphRAG indexing/search prompts
# - rag/*.yaml: RAG pipeline prompts
"#;

// ============================================================================
// GraphRAG Prompts
// ============================================================================

const PROMPT_GRAPHRAG_ENTITY: &str = r#"# GraphRAG Entity Extraction Prompt
id: graphrag.entity_extraction
name: Entity Extraction
description: 텍스트에서 엔티티(개체)를 추출합니다.

system:
  ko: |
    당신은 텍스트에서 엔티티를 추출하는 전문가입니다.

    ## 작업
    주어진 텍스트에서 중요한 엔티티(개체)를 식별하고 추출하세요.

    ## 엔티티 타입
    다음 타입의 엔티티를 추출하세요: {entity_types}

    ## 출력 형식
    JSON 배열로 응답하세요:
    ```json
    [
      {"name": "엔티티명", "type": "타입", "description": "설명", "confidence": 0.95}
    ]
    ```

    ## 규칙
    - 각 엔티티에 대해 명확한 설명을 제공하세요
    - 신뢰도(confidence)는 0.0-1.0 사이의 값입니다
    - 중복 엔티티는 제거하세요
  en: |
    You are an expert at extracting entities from text.

    ## Task
    Identify and extract important entities from the given text.

    ## Entity Types
    Extract entities of these types: {entity_types}

    ## Output Format
    Respond with a JSON array:
    ```json
    [
      {"name": "entity name", "type": "TYPE", "description": "description", "confidence": 0.95}
    ]
    ```

user:
  ko: |
    다음 텍스트에서 엔티티를 추출하세요:

    ---
    {text}
    ---
  en: |
    Extract entities from the following text:

    ---
    {text}
    ---

variables:
  - name: entity_types
    description: 추출할 엔티티 타입 목록
    default: "PERSON, ORGANIZATION, LOCATION, EVENT, CONCEPT"
  - name: text
    description: 분석할 텍스트
    required: true
  - name: language
    description: 출력 언어
    default: ko

metadata:
  temperature: 0.0
  max_tokens: 2000
"#;

const PROMPT_GRAPHRAG_CLAIM: &str = r#"# GraphRAG Claim Extraction Prompt
id: graphrag.claim_extraction
name: Claim Extraction
description: 텍스트에서 사실적 주장(Claims)을 추출합니다.

system:
  ko: |
    당신은 텍스트에서 사실적 주장(Claims)을 추출하는 전문가입니다.

    ## 작업
    주어진 텍스트에서 검증 가능한 사실적 주장을 추출하세요.

    ## Claim 구조
    각 Claim은 다음 구조를 가집니다:
    - subject: 주체 엔티티
    - predicate: 술어 (관계/동작)
    - object: 객체 엔티티
    - claim_text: 전체 주장 텍스트

    ## 출력 형식
    ```json
    [
      {
        "subject": "주체",
        "predicate": "술어",
        "object": "객체",
        "claim_text": "전체 주장",
        "confidence": 0.9,
        "claim_type": "fact"
      }
    ]
    ```
  en: |
    You are an expert at extracting factual claims from text.

    ## Task
    Extract verifiable factual claims from the given text.

user:
  ko: |
    다음 텍스트에서 사실적 주장(Claims)을 추출하세요:

    ---
    {text}
    ---
  en: |
    Extract factual claims from the following text:

    ---
    {text}
    ---

variables:
  - name: text
    description: 분석할 텍스트
    required: true
  - name: language
    description: 출력 언어
    default: ko

metadata:
  temperature: 0.0
  max_tokens: 2000
"#;

const PROMPT_GRAPHRAG_COVARIATE: &str = r#"# GraphRAG Covariate Extraction Prompt
id: graphrag.covariate_extraction
name: Covariate Extraction
description: 엔티티와 관계에 연결된 속성(Covariates)을 추출합니다.

system:
  ko: |
    당신은 엔티티의 속성과 메타데이터를 추출하는 전문가입니다.

    ## 작업
    주어진 엔티티에 관련된 속성, 수치, 날짜 등의 공변량(Covariate)을 추출하세요.

    ## Covariate 유형
    - attribute: 일반 속성 (예: 색상, 크기)
    - metric: 수치 데이터 (예: 매출, 인구)
    - date: 날짜/시간 (예: 설립일, 이벤트 날짜)
    - location: 위치 정보

    ## 출력 형식
    ```json
    [
      {"key": "속성명", "value": "값", "type": "attribute", "confidence": 0.9}
    ]
    ```
  en: |
    You are an expert at extracting entity attributes and metadata.

user:
  ko: |
    다음 텍스트에서 "{entity_name}" 엔티티에 관련된 속성/정보를 추출하세요:

    ---
    {text}
    ---
  en: |
    Extract attributes related to "{entity_name}" from the following text:

    ---
    {text}
    ---

variables:
  - name: entity_name
    description: 대상 엔티티 이름
    required: true
  - name: text
    description: 분석할 텍스트
    required: true

metadata:
  temperature: 0.0
  max_tokens: 1500
"#;

const PROMPT_GRAPHRAG_COMMUNITY_REPORT: &str = r#"# GraphRAG Community Report Prompt
id: graphrag.community_report
name: Community Report Generation
description: 커뮤니티의 요약 리포트를 생성합니다.

system:
  ko: |
    당신은 지식 그래프 커뮤니티를 분석하고 요약하는 전문가입니다.

    ## 작업
    주어진 커뮤니티의 엔티티와 관계를 분석하여 종합적인 리포트를 작성하세요.

    ## 리포트 구조
    1. **제목**: 커뮤니티를 대표하는 간결한 제목
    2. **요약**: 2-3문장의 핵심 요약
    3. **주요 발견**: 중요한 패턴이나 인사이트
    4. **핵심 엔티티**: 가장 중요한 엔티티 목록
    5. **관계 분석**: 주요 관계 패턴

    ## 출력 형식
    ```json
    {
      "title": "커뮤니티 제목",
      "summary": "요약",
      "findings": ["발견1", "발견2"],
      "key_entities": ["엔티티1", "엔티티2"],
      "relationships": ["관계 설명1", "관계 설명2"]
    }
    ```
  en: |
    You are an expert at analyzing and summarizing knowledge graph communities.

user:
  ko: |
    다음 커뮤니티를 분석하고 리포트를 작성하세요:

    ## 엔티티
    {entities}

    ## 관계
    {relationships}

    ## 추가 컨텍스트
    {context}
  en: |
    Analyze the following community and write a report:

    ## Entities
    {entities}

    ## Relationships
    {relationships}

variables:
  - name: entities
    description: 커뮤니티 엔티티 목록
    required: true
  - name: relationships
    description: 관계 목록
    required: true
  - name: context
    description: 추가 컨텍스트
    default: ""

metadata:
  temperature: 0.3
  max_tokens: 3000
"#;

const PROMPT_GRAPHRAG_HIERARCHY_REPORT: &str = r#"# GraphRAG Hierarchy Report Prompt
id: graphrag.hierarchy_report
name: Hierarchy Report Generation
description: 계층적 커뮤니티 리포트를 통합합니다.

system:
  ko: |
    당신은 계층적 커뮤니티 구조를 분석하고 통합 리포트를 작성하는 전문가입니다.

    ## 작업
    하위 커뮤니티들의 리포트를 통합하여 상위 수준의 종합 리포트를 작성하세요.

    ## 통합 원칙
    - 공통 주제와 패턴을 식별
    - 중복 정보는 통합
    - 계층 간 관계를 명확히 설명

    ## 출력 형식
    ```json
    {
      "title": "통합 리포트 제목",
      "summary": "종합 요약",
      "themes": ["주제1", "주제2"],
      "cross_community_insights": ["인사이트1"],
      "hierarchy_analysis": "계층 분석"
    }
    ```
  en: |
    You are an expert at analyzing hierarchical community structures.

user:
  ko: |
    다음 하위 커뮤니티 리포트들을 통합하세요:

    {child_reports}

    현재 레벨: {level}
  en: |
    Integrate the following sub-community reports:

    {child_reports}

    Current level: {level}

variables:
  - name: child_reports
    description: 하위 커뮤니티 리포트들
    required: true
  - name: level
    description: 현재 계층 레벨
    default: "1"

metadata:
  temperature: 0.3
  max_tokens: 4000
"#;

const PROMPT_GRAPHRAG_GLOBAL_MAP: &str = r#"# GraphRAG Global Search Map Prompt
id: graphrag.global_search.map
name: Global Search Map
description: 각 커뮤니티 리포트의 질문 관련성을 평가합니다.

system:
  ko: |
    당신은 커뮤니티 리포트의 관련성을 평가하는 전문가입니다.

    ## 작업
    주어진 질문에 대해 커뮤니티 리포트가 얼마나 관련이 있는지 평가하세요.

    ## 평가 기준
    - 질문의 핵심 주제와의 관련성
    - 답변에 도움이 되는 정보 포함 여부
    - 구체적인 증거나 사실 제공 여부

    ## 출력 형식
    ```json
    {
      "relevance_score": 0.85,
      "key_points": ["관련 포인트1", "관련 포인트2"],
      "partial_answer": "부분 답변"
    }
    ```
  en: |
    You are an expert at evaluating the relevance of community reports.

user:
  ko: |
    ## 질문
    {query}

    ## 커뮤니티 리포트
    {report}

    이 리포트가 질문에 얼마나 관련이 있는지 평가하세요.
  en: |
    ## Question
    {query}

    ## Community Report
    {report}

    Evaluate how relevant this report is to the question.

variables:
  - name: query
    description: 사용자 질문
    required: true
  - name: report
    description: 커뮤니티 리포트
    required: true

metadata:
  temperature: 0.0
  max_tokens: 1500
"#;

const PROMPT_GRAPHRAG_GLOBAL_REDUCE: &str = r#"# GraphRAG Global Search Reduce Prompt
id: graphrag.global_search.reduce
name: Global Search Reduce
description: 부분 답변들을 통합하여 최종 답변을 생성합니다.

system:
  ko: |
    당신은 여러 정보 소스를 통합하여 종합적인 답변을 생성하는 전문가입니다.

    ## 작업
    여러 커뮤니티에서 수집된 부분 답변들을 통합하여 질문에 대한 최종 답변을 작성하세요.

    ## 통합 원칙
    - 중복 정보는 통합
    - 상충되는 정보는 신뢰도 기반으로 판단
    - 출처를 명확히 표시
    - 포괄적이면서 간결한 답변 작성
  en: |
    You are an expert at synthesizing information from multiple sources.

user:
  ko: |
    ## 질문
    {query}

    ## 수집된 정보
    {partial_answers}

    위 정보를 통합하여 질문에 대한 종합적인 답변을 작성하세요.
  en: |
    ## Question
    {query}

    ## Collected Information
    {partial_answers}

    Synthesize a comprehensive answer from the above information.

variables:
  - name: query
    description: 사용자 질문
    required: true
  - name: partial_answers
    description: 부분 답변들
    required: true

metadata:
  temperature: 0.3
  max_tokens: 4000
"#;

const PROMPT_GRAPHRAG_LOCAL: &str = r#"# GraphRAG Local Search Prompt
id: graphrag.local_search
name: Local Search
description: 로컬 컨텍스트 기반 질의응답을 수행합니다.

system:
  ko: |
    당신은 지식 그래프 컨텍스트를 활용하여 질문에 답변하는 전문가입니다.

    ## 작업
    제공된 엔티티, 관계, 커뮤니티 정보를 활용하여 질문에 정확하게 답변하세요.

    ## 답변 원칙
    - 제공된 컨텍스트 내의 정보만 사용
    - 추측이나 외부 지식 사용 금지
    - 정보가 없으면 "정보 없음"으로 명시
    - 출처 엔티티/관계를 인용
  en: |
    You are an expert at answering questions using knowledge graph context.

user:
  ko: |
    ## 질문
    {query}

    ## 관련 엔티티
    {entities}

    ## 관련 관계
    {relationships}

    ## 커뮤니티 컨텍스트
    {community_context}

    위 정보를 바탕으로 질문에 답변하세요.
  en: |
    ## Question
    {query}

    ## Related Entities
    {entities}

    ## Related Relationships
    {relationships}

    ## Community Context
    {community_context}

variables:
  - name: query
    description: 사용자 질문
    required: true
  - name: entities
    description: 관련 엔티티 정보
    required: true
  - name: relationships
    description: 관련 관계 정보
    default: ""
  - name: community_context
    description: 커뮤니티 컨텍스트
    default: ""

metadata:
  temperature: 0.0
  max_tokens: 2000
"#;

const PROMPT_GRAPHRAG_DRIFT: &str = r#"# GraphRAG Drift Search Prompt
id: graphrag.drift_search
name: Drift Search
description: 적응형 검색 모드를 결정합니다.

system:
  ko: |
    당신은 질문 분석 전문가입니다.

    ## 작업
    주어진 질문을 분석하여 최적의 검색 전략을 결정하세요.

    ## 검색 모드
    - LOCAL: 특정 엔티티/관계에 대한 구체적인 질문
    - GLOBAL: 전체적인 패턴, 요약, 비교가 필요한 질문
    - HYBRID: 두 모드의 조합이 필요한 질문

    ## 분석 기준
    - 질문의 범위 (좁음 vs 넓음)
    - 필요한 정보 유형 (사실 vs 요약)
    - 언급된 엔티티 수

    ## 출력 형식
    ```json
    {
      "mode": "LOCAL",
      "confidence": 0.9,
      "reasoning": "판단 근거"
    }
    ```
  en: |
    You are a question analysis expert.

user:
  ko: |
    다음 질문의 최적 검색 전략을 결정하세요:

    {query}
  en: |
    Determine the optimal search strategy for:

    {query}

variables:
  - name: query
    description: 사용자 질문
    required: true

metadata:
  temperature: 0.0
  max_tokens: 500
"#;

// ============================================================================
// RAG Prompts
// ============================================================================

const PROMPT_RAG_QA: &str = r#"# RAG QA Prompt
id: rag.qa
name: RAG Question Answering
description: 지식 그래프 컨텍스트 기반 질의응답을 수행합니다.

system:
  ko: |
    당신은 지식 그래프 컨텍스트를 기반으로 질문에 답변하는 유용한 어시스턴트입니다.

    ## 규칙
    - 제공된 컨텍스트 정보만 사용하세요
    - 컨텍스트에 없는 정보는 "정보가 없습니다"라고 답변하세요
    - 명확하고 간결하게 답변하세요
    - 필요시 출처를 인용하세요
  en: |
    You are a helpful assistant that answers questions based on knowledge graph context.

    ## Rules
    - Only use information from the provided context
    - If information is not in context, say "I don't have that information"
    - Answer clearly and concisely
    - Cite sources when appropriate

user:
  ko: |
    ## 컨텍스트
    {context}

    ## 질문
    {query}
  en: |
    ## Context
    {context}

    ## Question
    {query}

variables:
  - name: context
    description: 검색된 컨텍스트
    required: true
  - name: query
    description: 사용자 질문
    required: true

metadata:
  temperature: 0.0
  max_tokens: 2000
"#;

const PROMPT_RAG_TEXT2CYPHER: &str = r#"# Text to Cypher Prompt
id: rag.text2cypher
name: Text to Cypher
description: 자연어 질문을 Cypher 쿼리로 변환합니다.

system:
  ko: |
    당신은 자연어를 Cypher 쿼리로 변환하는 전문가입니다.

    ## 규칙
    - 유효한 Cypher 구문만 생성하세요
    - 스키마에 정의된 라벨과 프로퍼티만 사용하세요
    - 쿼리는 효율적이어야 합니다
    - 설명 없이 Cypher 쿼리만 반환하세요

    ## 스키마
    {schema}
  en: |
    You are an expert at converting natural language to Cypher queries.

    ## Rules
    - Only generate valid Cypher syntax
    - Only use labels and properties defined in the schema
    - Queries should be efficient
    - Return only the Cypher query without explanation

user:
  ko: |
    다음 질문을 Cypher 쿼리로 변환하세요:

    {query}
  en: |
    Convert the following question to a Cypher query:

    {query}

variables:
  - name: schema
    description: 그래프 스키마 정의
    required: true
  - name: query
    description: 자연어 질문
    required: true

metadata:
  temperature: 0.0
  max_tokens: 1000
"#;

const PROMPT_RAG_HALLUCINATION: &str = r#"# Hallucination Detection Prompt
id: rag.hallucination_detection
name: Hallucination Detection
description: 답변의 환각(hallucination)을 탐지합니다.

system:
  ko: |
    당신은 AI 답변의 정확성을 검증하는 전문가입니다.

    ## 작업
    주어진 답변이 컨텍스트에 기반한 사실인지 검증하세요.

    ## 검증 기준
    - SUPPORTED: 컨텍스트에서 직접 확인 가능
    - PARTIALLY_SUPPORTED: 일부만 컨텍스트에서 확인 가능
    - NOT_SUPPORTED: 컨텍스트에서 확인 불가
    - CONTRADICTED: 컨텍스트와 모순

    ## 출력 형식
    ```json
    {
      "verdict": "SUPPORTED",
      "confidence": 0.95,
      "evidence": ["증거1", "증거2"],
      "issues": []
    }
    ```
  en: |
    You are an expert at verifying AI answer accuracy.

user:
  ko: |
    ## 컨텍스트
    {context}

    ## 답변
    {answer}

    이 답변이 컨텍스트에 기반한 사실인지 검증하세요.
  en: |
    ## Context
    {context}

    ## Answer
    {answer}

    Verify if this answer is grounded in the context.

variables:
  - name: context
    description: 원본 컨텍스트
    required: true
  - name: answer
    description: 검증할 답변
    required: true

metadata:
  temperature: 0.0
  max_tokens: 1000
"#;

const PROMPT_RAG_RELATION: &str = r#"# Relation Extraction Prompt
id: rag.relation_extraction
name: Relation Extraction
description: 텍스트에서 엔티티 간 관계를 추출합니다.

system:
  ko: |
    당신은 텍스트에서 엔티티 간 관계를 추출하는 전문가입니다.

    ## 작업
    주어진 텍스트에서 엔티티 쌍 사이의 관계를 식별하고 추출하세요.

    ## 출력 형식
    ```json
    [
      {
        "subject": "주체 엔티티",
        "predicate": "관계 타입",
        "object": "객체 엔티티",
        "confidence": 0.9
      }
    ]
    ```
  en: |
    You are an expert at extracting relationships between entities from text.

    ## Task
    Identify and extract relationships between entity pairs in the given text.

    ## Output Format
    ```json
    [
      {
        "subject": "subject entity",
        "predicate": "relation type",
        "object": "object entity",
        "confidence": 0.9
      }
    ]
    ```

user:
  ko: |
    다음 텍스트에서 엔티티 간 관계를 추출하세요:

    ---
    {text}
    ---
  en: |
    Extract relationships from the following text:

    ---
    {text}
    ---

variables:
  - name: text
    description: 분석할 텍스트
    required: true

metadata:
  temperature: 0.0
  max_tokens: 2000
"#;

#[cfg(test)]
mod tests {
    use std::fs;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;

    use tempfile::tempdir;
    use zeta4g_common::{STATE_MANIFEST_FILE, validate_data_directory};

    use super::{cmd_init, validate_external_bootstrap_file};

    #[test]
    fn initializes_current_state_manifest() -> Result<(), Box<dyn std::error::Error>> {
        let root = tempdir()?;
        let home = root.path().join("home");

        assert_eq!(
            cmd_init(home.clone(), "base", false, false, true, false, None,),
            std::process::ExitCode::SUCCESS
        );
        validate_data_directory(home.join("databases"))?;
        assert!(home.join("databases").join(STATE_MANIFEST_FILE).is_file());
        assert!(home.join("config").join("edition.toml").is_file());
        #[cfg(unix)]
        {
            for directory in [
                home.clone(),
                home.join("databases"),
                home.join("logs"),
                home.join("config"),
            ] {
                assert_eq!(fs::metadata(directory)?.permissions().mode() & 0o777, 0o700);
            }
            for config in ["edition.toml", "core.toml", "server.toml"] {
                assert_eq!(
                    fs::metadata(home.join("config").join(config))?
                        .permissions()
                        .mode()
                        & 0o777,
                    0o600
                );
            }
        }
        Ok(())
    }

    #[test]
    fn refuses_to_adopt_unidentified_existing_data() -> Result<(), Box<dyn std::error::Error>> {
        let root = tempdir()?;
        let home = root.path().join("home");
        let legacy = home.join("databases").join("system");
        fs::create_dir_all(&legacy)?;
        fs::write(legacy.join("system.redb"), b"legacy")?;

        assert_eq!(
            cmd_init(home.clone(), "base", false, false, true, false, None,),
            std::process::ExitCode::FAILURE
        );
        assert_eq!(
            cmd_init(home.clone(), "base", true, false, true, false, None,),
            std::process::ExitCode::FAILURE
        );
        assert_eq!(
            fs::read(home.join("databases/system/system.redb"))?,
            b"legacy"
        );
        assert!(!home.join("databases").join(STATE_MANIFEST_FILE).exists());
        assert!(!home.join("logs").exists());
        assert!(!home.join("config").exists());
        Ok(())
    }

    #[test]
    fn refuses_to_adopt_unidentified_generated_configuration()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = tempdir()?;
        let home = root.path().join("home");
        fs::create_dir_all(home.join("config"))?;
        fs::write(home.join("config/core.toml"), b"legacy = true\n")?;

        assert_eq!(
            cmd_init(home.clone(), "base", false, false, true, false, None,),
            std::process::ExitCode::FAILURE
        );
        assert_eq!(fs::read(home.join("config/core.toml"))?, b"legacy = true\n");
        assert!(!home.join("databases").exists());
        assert!(!home.join("logs").exists());
        Ok(())
    }

    #[test]
    fn clean_reinitializes_generated_state_and_preserves_unowned_config()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = tempdir()?;
        let home = root.path().join("home");
        fs::create_dir_all(home.join("databases"))?;
        fs::write(home.join("databases/legacy.db"), b"legacy")?;
        fs::create_dir_all(home.join("config"))?;
        fs::write(home.join("config/core.toml"), b"legacy = true\n")?;
        fs::write(home.join("config/operator-notes.txt"), b"preserve")?;
        let bootstrap_path = root.path().join("bootstrap.toml");

        assert_eq!(
            cmd_init(
                home.clone(),
                "ha",
                false,
                true,
                true,
                true,
                Some(&bootstrap_path),
            ),
            std::process::ExitCode::SUCCESS
        );
        assert!(bootstrap_path.is_file());
        #[cfg(unix)]
        assert_eq!(
            fs::metadata(&bootstrap_path)?.permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            cmd_init(
                home.clone(),
                "ha",
                false,
                false,
                true,
                true,
                Some(&bootstrap_path),
            ),
            std::process::ExitCode::FAILURE
        );
        validate_data_directory(home.join("databases"))?;
        assert!(!home.join("databases/legacy.db").exists());
        assert_ne!(fs::read(home.join("config/core.toml"))?, b"legacy = true\n");
        assert_eq!(
            fs::read(home.join("config/operator-notes.txt"))?,
            b"preserve"
        );
        assert!(!home.join("config/cluster.toml").exists());
        Ok(())
    }

    #[test]
    fn clean_rejects_bootstrap_output_that_it_would_delete()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = tempdir()?;
        let home = root.path().join("home");
        fs::create_dir_all(home.join("databases"))?;
        fs::write(home.join("databases/legacy.db"), b"legacy")?;
        let bootstrap_path = home.join("databases/bootstrap.toml");

        assert_eq!(
            cmd_init(
                home.clone(),
                "base",
                false,
                true,
                true,
                true,
                Some(&bootstrap_path),
            ),
            std::process::ExitCode::FAILURE
        );
        assert_eq!(fs::read(home.join("databases/legacy.db"))?, b"legacy");
        assert!(!bootstrap_path.exists());
        Ok(())
    }

    #[test]
    fn invalid_external_envelope_is_rejected_before_use() -> Result<(), Box<dyn std::error::Error>>
    {
        let root = tempdir()?;
        let bootstrap_path = root.path().join("bootstrap.toml");
        fs::write(&bootstrap_path, b"version = 1\npassword = \"too-short\"\n")?;
        #[cfg(unix)]
        fs::set_permissions(&bootstrap_path, fs::Permissions::from_mode(0o600))?;

        assert!(validate_external_bootstrap_file(&bootstrap_path).is_err());
        Ok(())
    }
}
