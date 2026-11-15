//! CLI 정의
//!
//! zeta4g-admin의 명령줄 인터페이스를 정의합니다.

use std::path::PathBuf;

use clap::{Args as ClapArgs, Subcommand, ValueEnum};
use zeta4g_authorization::Permission;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdminCommandDescriptor {
    pub action: &'static str,
    pub rpc_method: &'static str,
    pub permission: Permission,
}

/// Zeta4G 데이터베이스 관리 도구
#[derive(ClapArgs, Debug)]
#[command(version = env!("CARGO_PKG_VERSION"))]
#[command(author = "Zeta4G Team")]
#[command(about = "Database Administration Tool", long_about = None)]
#[command(propagate_version = true)]
pub struct Args {
    /// gRPC 서버 주소
    #[arg(
        short = 'a',
        long,
        env = "ZETA4G_GRPC_ADDRESS",
        default_value = "127.0.0.1:9046"
    )]
    pub address: String,

    /// 연결 타임아웃 (밀리초)
    #[arg(long, env = "ZETA4G_CONNECT_TIMEOUT", default_value_t = 5_000)]
    pub connect_timeout: u64,

    /// 요청 타임아웃 (밀리초, 기본값: 300000 = 5분, 최솟값 권장: 1000)
    /// 대용량 backup/restore 시 더 큰 값 필요 (예: --request-timeout 600000)
    #[arg(long, env = "ZETA4G_REQUEST_TIMEOUT", default_value_t = 300_000)]
    pub request_timeout: u64,

    #[command(subcommand)]
    pub command: Command,
}

/// 임포트/익스포트 포맷
#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum IoFormat {
    /// CSV 포맷
    Csv,
    /// JSON 포맷
    Json,
    /// NDJSON (Newline Delimited JSON)
    Ndjson,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// 인증·암호화된 데이터베이스 백업 생성
    Backup {
        /// 데이터베이스 이름
        #[arg(short, long, default_value = "zeta4g")]
        database: String,

        /// 출력 파일 경로
        #[arg(short, long)]
        output: PathBuf,
    },

    /// 인증·암호화된 데이터베이스 백업 복원
    Restore {
        /// 데이터베이스 이름
        #[arg(short, long, default_value = "zeta4g")]
        database: String,

        /// 입력 파일 경로
        #[arg(short, long)]
        input: PathBuf,
    },

    /// 초기 비밀번호 설정
    #[command(name = "set-initial-password")]
    SetInitialPassword {
        /// 사용자 이름
        #[arg(short, long)]
        username: String,

        /// 비밀번호 (대화형 프롬프트 사용 권장)
        #[arg(short, long, conflicts_with = "password_env")]
        password: Option<String>,

        /// 환경 변수에서 비밀번호 읽기
        #[arg(long, env = "ZETA4G_PASSWORD", hide_env_values = true)]
        password_env: Option<String>,

        /// 첫 로그인 시 변경 요구
        #[arg(long)]
        require_change: bool,
    },

    /// 설정 조회
    #[command(name = "show-config")]
    ShowConfig,

    /// 버전 조회
    Version,

    /// 데이터베이스 목록
    #[command(name = "databases")]
    ListDatabases,

    /// 데이터베이스 생성
    #[command(name = "create-database")]
    CreateDatabase {
        /// 데이터베이스 이름
        #[arg(short, long)]
        name: String,

        /// 바인딩할 온톨로지 ID
        #[arg(long)]
        ontology: Option<String>,
    },

    /// 데이터베이스 삭제
    #[command(name = "drop-database")]
    DropDatabase {
        /// 데이터베이스 이름
        #[arg(short, long)]
        name: String,

        /// 강제 삭제
        #[arg(short, long)]
        force: bool,
    },

    /// 풀텍스트 인덱스 삭제
    #[command(name = "drop-fulltext-index")]
    DropFulltextIndex {
        /// 데이터베이스 이름
        #[arg(short, long, default_value = "zeta4g")]
        database: String,

        /// 인덱스 이름
        #[arg(short = 'n', long)]
        name: String,
    },

    /// 데이터베이스 상태
    #[command(name = "database-status")]
    DatabaseStatus {
        /// 데이터베이스 이름
        #[arg(short, long, default_value = "zeta4g")]
        name: String,
    },

    /// 데이터베이스 시작 (online 상태로 전환)
    #[command(name = "start-database")]
    StartDatabase {
        /// 데이터베이스 이름
        #[arg(short, long)]
        name: String,
    },

    /// 데이터베이스 종료 (offline 상태로 전환)
    #[command(name = "stop-database")]
    StopDatabase {
        /// 데이터베이스 이름
        #[arg(short, long)]
        name: String,
    },

    /// 시스템 상태
    Status {
        /// 서비스별 상세 상태 출력
        #[arg(short, long)]
        verbose: bool,
    },

    /// 사용자 목록
    #[command(name = "users")]
    ListUsers,

    /// 사용자 생성
    #[command(name = "create-user")]
    CreateUser {
        /// 사용자 이름
        #[arg(short, long)]
        username: String,

        /// 비밀번호 (대화형 프롬프트 사용 권장)
        #[arg(short, long, conflicts_with = "password_env")]
        password: Option<String>,

        /// 환경 변수에서 비밀번호 읽기
        #[arg(long, env = "ZETA4G_PASSWORD", hide_env_values = true)]
        password_env: Option<String>,

        /// 역할 (admin, editor, reader)
        #[arg(short, long, default_value = "reader")]
        role: String,
    },

    /// 사용자 삭제
    #[command(name = "delete-user")]
    DeleteUser {
        /// 사용자 이름
        #[arg(short, long)]
        username: String,
    },

    /// 사용자 역할 변경
    #[command(name = "change-role")]
    ChangeRole {
        /// 사용자 이름
        #[arg(short, long)]
        username: String,

        /// 새 역할
        #[arg(short, long)]
        role: String,
    },

    /// Persisted service API key lifecycle
    #[command(name = "api-key")]
    ApiKey {
        #[command(subcommand)]
        command: ApiKeyCommand,
    },

    /// Authenticated credential session lifecycle
    #[command(name = "session")]
    CredentialSession {
        #[command(subcommand)]
        command: CredentialSessionCommand,
    },

    /// Credential signing key lifecycle
    #[command(name = "signing-key")]
    SigningKey {
        #[command(subcommand)]
        command: SigningKeyCommand,
    },

    /// Durable audit journal operations
    #[command(name = "audit")]
    Audit {
        #[command(subcommand)]
        command: AuditCommand,
    },

    /// 노드 데이터 임포트 (CSV, JSON, NDJSON)
    Import {
        /// 입력 파일 경로
        #[arg(short, long)]
        input: PathBuf,

        /// 임포트 포맷
        #[arg(short, long, value_enum, default_value = "csv")]
        format: IoFormat,

        /// 데이터 타입
        #[arg(short = 't', long, default_value = "nodes", value_parser = ["nodes"])]
        data_type: String,

        /// 생성할 노드 라벨
        #[arg(short, long)]
        label: Option<String>,

        /// 전송 청크 크기 (KiB)
        #[arg(long, default_value = "1024")]
        chunk_size_kib: usize,

        /// CSV 구분자
        #[arg(long, default_value = ",")]
        delimiter: char,

        /// 상세 출력
        #[arg(long)]
        verbose: bool,
    },

    /// 노드 또는 엣지 데이터 익스포트 (CSV, JSON, NDJSON)
    Export {
        /// 출력 파일 경로
        #[arg(short, long)]
        output: PathBuf,

        /// 익스포트 포맷
        #[arg(short, long, value_enum, default_value = "csv")]
        format: IoFormat,

        /// 데이터 타입
        #[arg(short = 't', long, default_value = "nodes", value_parser = ["nodes", "edges"])]
        data_type: String,

        /// 노드 라벨 또는 엣지 타입 필터
        #[arg(short, long)]
        label: Option<String>,

        /// CSV 구분자
        #[arg(long, default_value = ",")]
        delimiter: char,

        /// 상세 출력
        #[arg(long)]
        verbose: bool,
    },
}

#[derive(Subcommand, Debug)]
pub enum ApiKeyCommand {
    /// List API key metadata (never secret material)
    List,
    /// Create an API key and print its secret once
    Create {
        #[arg(long)]
        name: String,
        #[arg(long)]
        role: String,
        #[arg(long, default_value = "http", value_parser = ["http"])]
        audience: String,
        #[arg(long = "scope", default_value = "api", value_parser = ["api", "administration"])]
        scopes: Vec<String>,
        #[arg(long, default_value_t = 2_592_000)]
        expires_in_seconds: u64,
    },
    /// Rotate an API key and print the successor secret once
    Rotate {
        #[arg(long)]
        id: String,
        #[arg(long, default_value_t = 3_600)]
        overlap_seconds: u64,
        #[arg(long, default_value_t = 2_592_000)]
        expires_in_seconds: u64,
    },
    /// Revoke an API key immediately
    Revoke {
        #[arg(long)]
        id: String,
    },
}

#[derive(Subcommand, Debug)]
pub enum CredentialSessionCommand {
    /// List durable credential sessions
    List,
    /// Revoke a durable credential session
    Revoke {
        #[arg(long)]
        id: String,
    },
}

#[derive(Subcommand, Debug)]
pub enum SigningKeyCommand {
    /// List public signing-key lifecycle metadata
    List,
    /// Mark a key compromised and revoke every dependent session
    Compromise {
        #[arg(long)]
        version: u64,
    },
}

#[derive(Subcommand, Debug)]
pub enum AuditCommand {
    /// Show journal sizes, heads, and node epoch
    Status,
    /// Verify both consensus and node-local chains
    Verify,
    /// Write an authenticated encrypted audit bundle
    Export {
        #[arg(short, long)]
        output: PathBuf,
        #[arg(long, default_value = "")]
        export_id: String,
    },
    /// Verify a protected export without contacting a server
    VerifyExport {
        #[arg(short, long)]
        input: PathBuf,
        /// Repeat VERSION:KEY_ID:FILE for every key version referenced by the export
        #[arg(long = "key", required = true)]
        keys: Vec<String>,
    },
}

impl Command {
    pub const fn authorization_descriptor(&self) -> AdminCommandDescriptor {
        match self {
            Self::Backup { .. } => {
                descriptor("cli.admin.backup", "Backup", Permission::BackupManage)
            }
            Self::Restore { .. } => {
                descriptor("cli.admin.restore", "Restore", Permission::BackupManage)
            }
            Self::SetInitialPassword { .. } => descriptor(
                "cli.admin.set-initial-password",
                "SetInitialPassword",
                Permission::UserAlter,
            ),
            Self::ShowConfig => descriptor(
                "cli.admin.show-config",
                "GetConfig",
                Permission::ServerConfigRead,
            ),
            Self::Version => descriptor(
                "cli.admin.version",
                "GetVersion",
                Permission::ServerStatusRead,
            ),
            Self::ListDatabases => descriptor(
                "cli.admin.databases",
                "ListDatabases",
                Permission::ServerStatusRead,
            ),
            Self::CreateDatabase { .. } => descriptor(
                "cli.admin.create-database",
                "CreateDatabase",
                Permission::DatabaseCreate,
            ),
            Self::DropDatabase { .. } => descriptor(
                "cli.admin.drop-database",
                "DropDatabase",
                Permission::DatabaseDrop,
            ),
            Self::DropFulltextIndex { .. } => descriptor(
                "cli.admin.drop-fulltext-index",
                "DropFulltextIndex",
                Permission::FulltextWrite,
            ),
            Self::DatabaseStatus { .. } => descriptor(
                "cli.admin.database-status",
                "GetDatabaseStatus",
                Permission::ServerStatusRead,
            ),
            Self::StartDatabase { .. } => descriptor(
                "cli.admin.start-database",
                "StartDatabase",
                Permission::DatabaseStartStop,
            ),
            Self::StopDatabase { .. } => descriptor(
                "cli.admin.stop-database",
                "StopDatabase",
                Permission::DatabaseStartStop,
            ),
            Self::Status { .. } => descriptor(
                "cli.admin.status",
                "GetSystemStatus",
                Permission::ServerStatusRead,
            ),
            Self::ListUsers => {
                descriptor("cli.admin.users", "ListUsers", Permission::PrivilegeRead)
            }
            Self::CreateUser { .. } => descriptor(
                "cli.admin.create-user",
                "CreateUser",
                Permission::UserCreate,
            ),
            Self::DeleteUser { .. } => {
                descriptor("cli.admin.delete-user", "DeleteUser", Permission::UserDrop)
            }
            Self::ChangeRole { .. } => descriptor(
                "cli.admin.change-role",
                "ChangeUserRole",
                Permission::RoleAssign,
            ),
            Self::ApiKey { command } => match command {
                ApiKeyCommand::List => descriptor(
                    "cli.admin.api-key.list",
                    "ListApiKeys",
                    Permission::PrivilegeRead,
                ),
                ApiKeyCommand::Create { .. } => descriptor(
                    "cli.admin.api-key.create",
                    "CreateApiKey",
                    Permission::PrivilegeAssign,
                ),
                ApiKeyCommand::Rotate { .. } => descriptor(
                    "cli.admin.api-key.rotate",
                    "RotateApiKey",
                    Permission::PrivilegeAssign,
                ),
                ApiKeyCommand::Revoke { .. } => descriptor(
                    "cli.admin.api-key.revoke",
                    "RevokeApiKey",
                    Permission::PrivilegeRevoke,
                ),
            },
            Self::CredentialSession { command } => match command {
                CredentialSessionCommand::List => descriptor(
                    "cli.admin.session.list",
                    "ListCredentialSessions",
                    Permission::PrivilegeRead,
                ),
                CredentialSessionCommand::Revoke { .. } => descriptor(
                    "cli.admin.session.revoke",
                    "RevokeCredentialSession",
                    Permission::UserAlter,
                ),
            },
            Self::SigningKey { command } => match command {
                SigningKeyCommand::List => descriptor(
                    "cli.admin.signing-key.list",
                    "ListSigningKeys",
                    Permission::PrivilegeRead,
                ),
                SigningKeyCommand::Compromise { .. } => descriptor(
                    "cli.admin.signing-key.compromise",
                    "CompromiseSigningKey",
                    Permission::PrivilegeRevoke,
                ),
            },
            Self::Audit { command } => match command {
                AuditCommand::Status => descriptor(
                    "cli.admin.audit.status",
                    "GetAuditStatus",
                    Permission::AuditRead,
                ),
                AuditCommand::Verify => descriptor(
                    "cli.admin.audit.verify",
                    "VerifyAudit",
                    Permission::AuditVerify,
                ),
                AuditCommand::Export { .. } => descriptor(
                    "cli.admin.audit.export",
                    "ExportAudit",
                    Permission::AuditExport,
                ),
                AuditCommand::VerifyExport { .. } => descriptor(
                    "cli.admin.audit.verify-export",
                    "VerifyAudit",
                    Permission::AuditVerify,
                ),
            },
            Self::Import { .. } => descriptor("cli.admin.import", "Import", Permission::DataWrite),
            Self::Export { .. } => descriptor("cli.admin.export", "Export", Permission::DataRead),
        }
    }
}

const fn descriptor(
    action: &'static str,
    rpc_method: &'static str,
    permission: Permission,
) -> AdminCommandDescriptor {
    AdminCommandDescriptor {
        action,
        rpc_method,
        permission,
    }
}
