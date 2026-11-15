//! CLI 정의
//!
//! zeta4g-onto의 명령줄 인터페이스를 정의합니다.

use clap::{Args as ClapArgs, Subcommand};

/// Zeta4G 온톨로지 관리 도구 (Base+ Edition)
#[derive(ClapArgs, Debug)]
#[command(author = "Zeta4G Team")]
#[command(about = "Ontology Management Tool (Base+ Edition)", long_about = None)]
#[command(version)]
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

    /// 요청 타임아웃 (밀리초)
    #[arg(long, env = "ZETA4G_REQUEST_TIMEOUT", default_value_t = 300_000)]
    pub request_timeout: u64,

    /// JSON 형식 출력
    #[arg(long)]
    pub json: bool,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// 온톨로지 시스템 상태 조회
    Status,

    /// 온톨로지 목록 조회
    List,

    /// 온톨로지 생성
    Create {
        /// 온톨로지 ID
        id: String,

        /// 설명
        #[arg(short, long)]
        description: Option<String>,
    },

    /// 온톨로지 조회
    Get {
        /// 온톨로지 ID
        id: String,
    },

    /// 온톨로지 삭제
    Delete {
        /// 온톨로지 ID
        id: String,

        /// 강제 삭제 (확인 없이)
        #[arg(short, long)]
        force: bool,
    },

    /// LLM용 스키마 조회
    Schema {
        /// 온톨로지 ID
        id: String,

        /// 출력 형식 (prompt/json/cypher)
        #[arg(
            short,
            long,
            default_value = "prompt",
            value_parser = ["prompt", "json", "cypher"]
        )]
        format: String,
    },

    /// 스키마 → Cypher 변환
    Schema2cypher {
        /// 온톨로지 ID
        id: String,
    },

    /// 데이터 검증
    Validate {
        /// 온톨로지 ID
        id: String,

        /// 검증할 데이터 파일 (JSON)
        #[arg(short, long)]
        file: String,
    },

    /// Cypher 검증
    ValidateCypher {
        /// 온톨로지 ID
        id: String,

        /// Cypher 쿼리
        cypher: String,
    },

    /// 별칭 해석
    Resolve {
        /// 온톨로지 ID
        id: String,

        /// 해석할 용어들
        #[arg(short, long, num_args = 1.., required = true)]
        terms: Vec<String>,
    },

    /// 추론 실행
    Infer {
        /// 온톨로지 ID
        id: String,

        /// 추론할 데이터 파일 (JSON)
        #[arg(short, long)]
        file: Option<String>,

        /// 추론 타입 (subclass, property, domain, range)
        #[arg(
            short,
            long,
            num_args = 1..,
            value_parser = ["subclass", "property", "domain", "range"]
        )]
        types: Vec<String>,
    },

    /// RDF/OWL 가져오기
    Import {
        /// 가져올 파일
        file: String,

        /// 파일 형식 (turtle/ntriples/rdf_xml/json_ld)
        #[arg(
            short,
            long,
            default_value = "turtle",
            value_parser = ["turtle", "ntriples", "rdf-xml", "json-ld"]
        )]
        format: String,

        /// 생성할 온톨로지 ID
        #[arg(long)]
        id: Option<String>,
    },

    /// 온톨로지 내보내기
    Export {
        /// 온톨로지 ID
        id: String,

        /// 출력 파일
        #[arg(short, long)]
        output: Option<String>,

        /// 출력 형식 (turtle/ntriples/rdf_xml/json_ld)
        #[arg(
            short,
            long,
            default_value = "turtle",
            value_parser = ["turtle", "ntriples", "rdf-xml", "json-ld"]
        )]
        format: String,
    },

    /// 그래프 → Cypher 변환
    Graph2cypher {
        /// 그래프 데이터 파일 (JSON)
        file: String,
    },

    /// Cypher → 그래프 변환
    Cypher2graph {
        /// Cypher 쿼리 또는 파일
        input: String,
    },

    /// 온톨로지 비교
    Diff {
        /// 기본 온톨로지 ID
        base: String,

        /// 비교할 온톨로지 ID
        other: String,
    },

    /// 온톨로지 병합
    Merge {
        /// 기본 온톨로지 ID
        base: String,

        /// 병합할 온톨로지 ID
        other: String,

        /// 결과 온톨로지 ID
        #[arg(long)]
        result_name: String,

        /// 병합 전략
        #[arg(
            long,
            default_value = "prefer-base",
            value_parser = ["prefer-base", "prefer-other", "fail-on-conflict", "deep-merge"]
        )]
        strategy: String,
    },

    /// 스키마 진화 명령
    Evolve {
        #[command(subcommand)]
        action: EvolveAction,
    },
}

#[derive(Subcommand, Debug)]
pub enum EvolveAction {
    /// 라벨 분할
    SplitLabels {
        /// 분류 설정 파일 (JSON)
        #[arg(short, long)]
        config: String,

        /// 드라이런 모드
        #[arg(long)]
        dry_run: bool,
    },

    /// 라벨 병합
    MergeLabels {
        /// 병합 설정 파일 (JSON)
        #[arg(short, long)]
        config: String,

        /// 드라이런 모드
        #[arg(long)]
        dry_run: bool,
    },

    /// 관계 분할
    SplitRelations {
        /// 분류 설정 파일 (JSON)
        #[arg(short, long)]
        config: String,

        /// 드라이런 모드
        #[arg(long)]
        dry_run: bool,
    },

    /// 프로퍼티 추가
    AddProperty {
        /// 설정 파일 (JSON)
        #[arg(short, long)]
        config: String,

        /// 드라이런 모드
        #[arg(long)]
        dry_run: bool,
    },

    /// 미리보기 (드라이런)
    Preview {
        /// 진화 설정 파일 (JSON)
        #[arg(short, long)]
        config: String,
    },
}
