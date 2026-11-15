//! CLI 정의
//!
//! `z4g server` and `z4g cluster` command arguments.

use std::path::PathBuf;

use clap::{Args as ClapArgs, Subcommand};
use zeta4g_common::RuntimeProfile;

use super::commands::stop::{DEFAULT_START_TIMEOUT, DEFAULT_STOP_TIMEOUT};
/// Zeta4G 서버 컨트롤러
#[derive(ClapArgs, Debug)]
#[command(author = "Zeta4G Team")]
#[command(about = "Zeta4G Server Controller", long_about = None)]
pub struct Args {
    /// 홈 디렉토리
    #[arg(long, env = "ZETA4G_HOME")]
    pub home: Option<PathBuf>,

    /// Verbose 모드 (-v, -vv, -vvv)
    #[arg(short = 'v', long, action = clap::ArgAction::Count)]
    pub verbose: u8,

    /// Quiet 모드 (에러만 출력)
    #[arg(short = 'q', long)]
    pub quiet: bool,

    #[command(subcommand)]
    pub command: CtlCommand,
}

#[derive(Subcommand, Debug)]
pub enum CtlCommand {
    /// 백그라운드 데몬으로 서버 시작
    Start {
        /// 서버 에디션. 미지정 시 config/edition.toml, ZETA4G_EDITION 순서로 해석
        #[arg(long, value_parser = ["base", "ha", "gx"])]
        edition: Option<String>,

        /// 실행할 zeta4gd의 명시적 경로
        #[arg(long, env = "ZETA4G_SERVER_PATH")]
        server_path: Option<PathBuf>,

        /// 바인드 호스트
        #[arg(long)]
        host: Option<String>,

        /// HTTP 포트
        #[arg(long = "http-port")]
        http_port: Option<u16>,

        /// Bolt 포트
        #[arg(long)]
        bolt_port: Option<u16>,

        /// gRPC 관리 포트
        #[arg(long)]
        grpc_port: Option<u16>,

        /// 시작 타임아웃 (초)
        #[arg(long, default_value_t = DEFAULT_START_TIMEOUT)]
        timeout: u64,

        /// 기존 서버 또는 포트 사용 프로세스 종료 후 시작
        #[arg(short, long)]
        replace: bool,

        /// 서버 시간대 (local=시스템 시간, utc)
        #[arg(long, value_parser = ["utc", "local"])]
        timezone: Option<String>,

        /// 인증 비활성화 (개발/테스트용)
        #[arg(long)]
        no_auth: bool,

        /// Runtime security profile
        #[arg(long, env = "ZETA4G_RUNTIME_PROFILE")]
        profile: Option<RuntimeProfile>,
    },

    /// 서버 종료
    Stop {
        /// 강제 종료 (SIGKILL)
        #[arg(short, long)]
        force: bool,

        /// Graceful 종료 타임아웃 (초)
        #[arg(long, default_value_t = DEFAULT_STOP_TIMEOUT)]
        timeout: u64,
    },

    /// 서버 재시작
    Restart {
        /// 서버 에디션. 미지정 시 config/edition.toml, ZETA4G_EDITION 순서로 해석
        #[arg(long, value_parser = ["base", "ha", "gx"])]
        edition: Option<String>,

        /// 실행할 zeta4gd의 명시적 경로
        #[arg(long, env = "ZETA4G_SERVER_PATH")]
        server_path: Option<PathBuf>,

        /// 바인드 호스트
        #[arg(long)]
        host: Option<String>,

        /// HTTP 포트
        #[arg(long = "http-port")]
        http_port: Option<u16>,

        /// Bolt 포트
        #[arg(long)]
        bolt_port: Option<u16>,

        /// gRPC 관리 포트
        #[arg(long)]
        grpc_port: Option<u16>,

        /// 강제 종료
        #[arg(short, long)]
        force: bool,

        /// 서버 시간대 (local=시스템 시간, utc)
        #[arg(long, value_parser = ["utc", "local"])]
        timezone: Option<String>,

        /// 인증 비활성화 (개발/테스트용)
        #[arg(long)]
        no_auth: bool,

        /// Runtime security profile
        #[arg(long, env = "ZETA4G_RUNTIME_PROFILE")]
        profile: Option<RuntimeProfile>,
    },

    /// 서버 상태 확인
    Status,

    /// 로그 보기
    Logs {
        /// 실시간 로그 (tail -f)
        #[arg(short, long)]
        follow: bool,

        /// 마지막 N줄
        #[arg(short = 'n', long, default_value_t = 50)]
        lines: usize,
    },

    /// 포그라운드로 서버 실행 (개발용)
    Console {
        /// 서버 에디션. 미지정 시 config/edition.toml, ZETA4G_EDITION 순서로 해석
        #[arg(long, value_parser = ["base", "ha", "gx"])]
        edition: Option<String>,

        /// 실행할 zeta4gd의 명시적 경로
        #[arg(long, env = "ZETA4G_SERVER_PATH")]
        server_path: Option<PathBuf>,

        /// 바인드 호스트
        #[arg(long)]
        host: Option<String>,

        /// HTTP 포트
        #[arg(long = "http-port")]
        http_port: Option<u16>,

        /// Bolt 포트
        #[arg(long)]
        bolt_port: Option<u16>,

        /// gRPC 관리 포트
        #[arg(long)]
        grpc_port: Option<u16>,

        /// 기존 서버 또는 포트 사용 프로세스 종료 후 시작
        #[arg(short, long)]
        replace: bool,

        /// 서버 시간대 (local=시스템 시간, utc)
        #[arg(long, value_parser = ["utc", "local"])]
        timezone: Option<String>,

        /// 인증 비활성화 (개발/테스트용)
        #[arg(long)]
        no_auth: bool,

        /// Runtime security profile
        #[arg(long, env = "ZETA4G_RUNTIME_PROFILE")]
        profile: Option<RuntimeProfile>,
    },

    /// 설정 관리
    #[command(subcommand)]
    Config(ConfigCommand),

    /// 서버 설정, 리소스, 프로세스와 포트 상태를 종합 진단
    Doctor {
        /// 진단 자료를 함께 수집할 출력 디렉토리
        #[arg(short, long)]
        output: Option<PathBuf>,
    },

    /// systemd 서비스 관리 (Linux)
    #[command(subcommand)]
    Service(ServiceCommand),

    /// 저장소 초기화
    Init {
        /// 에디션 (base, ha, gx)
        #[arg(long, value_parser = ["base", "ha", "gx"])]
        edition: String,

        /// 기존 설정 파일 덮어쓰기
        #[arg(short, long)]
        force: bool,

        /// 데이터와 생성 설정을 현재 형식으로 다시 초기화
        #[arg(long)]
        clean: bool,

        /// 확인 프롬프트 생략 (--clean과 함께 사용)
        #[arg(short = 'y', long)]
        yes: bool,

        /// Generate a one-time bootstrap credential envelope
        #[arg(long)]
        generate_bootstrap_credential: bool,

        /// New mode-0600 file for the generated credential
        #[arg(long, requires = "generate_bootstrap_credential")]
        bootstrap_output: Option<PathBuf>,
    },
}

/// 클러스터 관리 명령
#[derive(Subcommand, Debug)]
pub enum ClusterCommand {
    /// 클러스터 설정 파일 생성
    Init {
        /// 노드 수
        #[arg(short, long, default_value_t = 3)]
        nodes: usize,

        /// 클러스터 이름
        #[arg(long, default_value = "my-cluster")]
        name: String,

        /// 에디션 (ha, gx)
        #[arg(long, default_value = "ha", value_parser = ["ha", "gx"])]
        edition: String,

        /// 기본 디렉토리
        #[arg(long, default_value = "/tmp/zeta4g-cluster")]
        base_dir: PathBuf,

        /// 출력 파일
        #[arg(short, long, default_value = "nodes.toml")]
        output: PathBuf,

        /// 기존 파일 덮어쓰기
        #[arg(short, long)]
        force: bool,
    },

    /// 정상 노드는 보존하고 중지된 클러스터 노드만 시작
    ///
    /// STOPPED와 STALE_PID 노드만 시작한다. UNRESPONSIVE 또는 CONFLICT가 있으면
    /// 기존 프로세스를 자동 종료하지 않고 어떤 노드도 변경하기 전에 실패한다.
    Start {
        /// 설정 파일 경로
        #[arg(short, long, default_value = "nodes.toml")]
        config: PathBuf,

        /// 실행할 zeta4gd의 명시적 경로
        #[arg(long, env = "ZETA4G_SERVER_PATH")]
        server_path: Option<PathBuf>,

        /// 인증 비활성화
        #[arg(long)]
        no_auth: bool,

        /// Runtime security profile
        #[arg(long, env = "ZETA4G_RUNTIME_PROFILE")]
        profile: Option<RuntimeProfile>,

        /// 시작 타임아웃 (초)
        #[arg(long)]
        timeout: Option<u64>,

        /// 순차 시작 (기본: 병렬)
        #[arg(long)]
        sequential: bool,

        /// 리더 선출 대기 비활성화
        #[arg(long)]
        no_wait_leader: bool,
    },

    /// 클러스터 노드 종료
    Stop {
        /// 설정 파일 경로
        #[arg(short, long, default_value = "nodes.toml")]
        config: PathBuf,

        /// 강제 종료 (SIGKILL)
        #[arg(short, long)]
        force: bool,

        /// 종료 타임아웃 (초)
        #[arg(long)]
        timeout: Option<u64>,
    },

    /// 클러스터 노드 재시작
    Restart {
        /// 설정 파일 경로
        #[arg(short, long, default_value = "nodes.toml")]
        config: PathBuf,

        /// 실행할 zeta4gd의 명시적 경로
        #[arg(long, env = "ZETA4G_SERVER_PATH")]
        server_path: Option<PathBuf>,

        /// 인증 비활성화
        #[arg(long)]
        no_auth: bool,

        /// Runtime security profile
        #[arg(long, env = "ZETA4G_RUNTIME_PROFILE")]
        profile: Option<RuntimeProfile>,

        /// 롤링 재시작 (한 번에 하나씩)
        #[arg(long)]
        rolling: bool,

        /// 강제 종료
        #[arg(short, long)]
        force: bool,
    },

    /// PID 소유권, protocol readiness와 Raft 합의를 포함한 클러스터 상태 확인
    ///
    /// RUNNING, STOPPED, STALE_PID, UNRESPONSIVE와 CONFLICT를 node별로 보고한다.
    Status {
        /// 설정 파일 경로
        #[arg(short, long, default_value = "nodes.toml")]
        config: PathBuf,

        /// JSON 형식 출력
        #[arg(long)]
        json: bool,

        /// 상세 출력
        #[arg(short, long)]
        verbose: bool,
    },

    // =========================================================================
    // gRPC 기반 클러스터 관리 명령 (서버에 연결하여 조회/조작)
    // =========================================================================
    /// 클러스터 상태 조회 (gRPC)
    Info {
        /// gRPC 서버 주소
        #[arg(
            short = 'a',
            long,
            env = "ZETA4G_GRPC_ADDRESS",
            default_value = "127.0.0.1:9046"
        )]
        address: String,

        /// 상세 정보 출력
        #[arg(long)]
        detailed: bool,

        /// JSON 형식 출력
        #[arg(long)]
        json: bool,
    },

    /// 노드 목록 조회 (gRPC)
    Nodes {
        /// gRPC 서버 주소
        #[arg(
            short = 'a',
            long,
            env = "ZETA4G_GRPC_ADDRESS",
            default_value = "127.0.0.1:9046"
        )]
        address: String,

        /// JSON 형식 출력
        #[arg(long)]
        json: bool,
    },

    /// canonical Raft membership 조회 (gRPC)
    Membership {
        /// gRPC 서버 주소
        #[arg(
            short = 'a',
            long,
            env = "ZETA4G_GRPC_ADDRESS",
            default_value = "127.0.0.1:9046"
        )]
        address: String,

        /// JSON 형식 출력
        #[arg(long)]
        json: bool,
    },

    /// durable membership 변경 결과 조회 (gRPC)
    #[command(name = "membership-change")]
    MembershipChange {
        /// gRPC 서버 주소
        #[arg(
            short = 'a',
            long,
            env = "ZETA4G_GRPC_ADDRESS",
            default_value = "127.0.0.1:9046"
        )]
        address: String,

        /// 조회할 변경 ID
        #[arg(long)]
        change_id: String,

        /// JSON 형식 출력
        #[arg(long)]
        json: bool,
    },

    /// non-voting learner 추가 (gRPC)
    #[command(name = "add-learner")]
    AddLearner {
        /// gRPC 서버 주소
        #[arg(
            short = 'a',
            long,
            env = "ZETA4G_GRPC_ADDRESS",
            default_value = "127.0.0.1:9046"
        )]
        address: String,

        /// 노드 ID
        #[arg(long)]
        node_id: String,

        /// Raft 통신 주소 (host:port)
        #[arg(long)]
        raft_address: String,

        /// 클러스터 내부 gRPC 주소 (host:port)
        #[arg(long)]
        grpc_address: String,

        /// 재시도 시 동일하게 사용하는 요청 키
        #[arg(long)]
        idempotency_key: String,

        /// controller/운영자가 추적하는 변경 ID
        #[arg(long)]
        change_id: String,
    },

    /// caught-up learner를 voter로 승격 (gRPC)
    #[command(name = "promote-learner")]
    PromoteLearner {
        /// gRPC 서버 주소
        #[arg(
            short = 'a',
            long,
            env = "ZETA4G_GRPC_ADDRESS",
            default_value = "127.0.0.1:9046"
        )]
        address: String,

        /// 노드 ID
        #[arg(long)]
        node_id: String,

        /// 재시도 시 동일하게 사용하는 요청 키
        #[arg(long)]
        idempotency_key: String,

        /// controller/운영자가 추적하는 변경 ID
        #[arg(long)]
        change_id: String,
    },

    /// leadership을 caught-up voter로 이전 (gRPC)
    #[command(name = "transfer-leader")]
    TransferLeader {
        /// gRPC 서버 주소
        #[arg(
            short = 'a',
            long,
            env = "ZETA4G_GRPC_ADDRESS",
            default_value = "127.0.0.1:9046"
        )]
        address: String,

        /// 대상 voter ID
        #[arg(long)]
        node_id: String,

        /// 재시도 시 동일하게 사용하는 요청 키
        #[arg(long)]
        idempotency_key: String,

        /// controller/운영자가 추적하는 변경 ID
        #[arg(long)]
        change_id: String,
    },

    /// leader가 아닌 멤버를 안전하게 제거 (gRPC)
    #[command(name = "remove-member")]
    RemoveMember {
        /// gRPC 서버 주소
        #[arg(
            short = 'a',
            long,
            env = "ZETA4G_GRPC_ADDRESS",
            default_value = "127.0.0.1:9046"
        )]
        address: String,

        /// 제거할 node ID
        #[arg(long)]
        node_id: String,

        /// 재시도 시 동일하게 사용하는 요청 키
        #[arg(long)]
        idempotency_key: String,

        /// controller/운영자가 추적하는 변경 ID
        #[arg(long)]
        change_id: String,
    },

    /// 샤드 리밸런싱 (gRPC)
    Rebalance {
        /// gRPC 서버 주소
        #[arg(
            short = 'a',
            long,
            env = "ZETA4G_GRPC_ADDRESS",
            default_value = "127.0.0.1:9046"
        )]
        address: String,

        /// 리밸런싱 전략 (even, weighted, range)
        #[arg(long, default_value = "even")]
        strategy: String,

        /// 드라이런 모드 (실제 변경 없이 계획만 출력)
        #[arg(long)]
        dry_run: bool,

        /// 최대 동시 이동 샤드 수
        #[arg(long, default_value = "2")]
        max_concurrent: u32,

        /// JSON 형식 출력
        #[arg(long)]
        json: bool,
    },

    /// 클러스터 헬스 체크 (gRPC)
    Health {
        /// gRPC 서버 주소
        #[arg(
            short = 'a',
            long,
            env = "ZETA4G_GRPC_ADDRESS",
            default_value = "127.0.0.1:9046"
        )]
        address: String,

        /// JSON 형식 출력
        #[arg(long)]
        json: bool,
    },

    /// Raft 합의 상태 조회 (gRPC)
    Raft {
        /// gRPC 서버 주소
        #[arg(
            short = 'a',
            long,
            env = "ZETA4G_GRPC_ADDRESS",
            default_value = "127.0.0.1:9046"
        )]
        address: String,

        /// JSON 형식 출력
        #[arg(long)]
        json: bool,
    },
}

/// 설정 관리 명령
#[derive(Subcommand, Debug)]
pub enum ConfigCommand {
    /// 설정 디렉토리 검사
    Check {
        /// 설정 디렉토리 경로
        #[arg(short, long)]
        config: Option<PathBuf>,
    },
    /// 현재 설정 출력
    Show,
    /// 기본 설정 파일 생성
    Init {
        /// 서버 에디션. 미지정 시 기존 config/edition.toml 또는 환경변수에서 해석
        #[arg(long, value_parser = ["base", "ha", "gx"])]
        edition: Option<String>,

        /// 기존 설정 파일 덮어쓰기
        #[arg(short, long)]
        force: bool,
    },
}

/// systemd 서비스 명령
#[derive(Subcommand, Debug)]
pub enum ServiceCommand {
    /// systemd 서비스 파일 설치
    Install {
        /// 서비스 이름
        #[arg(long, default_value = "zeta4g")]
        name: String,
        /// 실행 사용자
        #[arg(long)]
        user: Option<String>,
        /// 실행할 zeta4gd의 명시적 경로
        #[arg(long, env = "ZETA4G_SERVER_PATH")]
        server_path: Option<PathBuf>,
    },
    /// systemd 서비스 파일 제거
    Uninstall {
        /// 서비스 이름
        #[arg(long, default_value = "zeta4g")]
        name: String,
    },
    /// systemd 서비스 상태
    Status {
        /// 서비스 이름
        #[arg(long, default_value = "zeta4g")]
        name: String,
    },
}
