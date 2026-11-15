//! 온톨로지 공유 타입
//!
//! zeta4g-graph와 zeta4g-cypher 간에 공유되는 온톨로지 관련 타입을 정의합니다.

use serde::{Deserialize, Serialize};

/// 카디널리티 명세
///
/// 관계의 최소/최대 개수를 정의합니다.
///
/// # 예제
///
/// ```rust
/// use zeta4g_common::CardinalitySpec;
///
/// // 0..1 (선택적 단일 관계)
/// let optional = CardinalitySpec::zero_or_one();
/// assert_eq!(optional.min, 0);
/// assert_eq!(optional.max, Some(1));
///
/// // 1..* (필수 다중 관계)
/// let required_many = CardinalitySpec::one_or_many();
/// assert_eq!(required_many.min, 1);
/// assert_eq!(required_many.max, None);
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CardinalitySpec {
    /// 최소 개수
    pub min: u32,
    /// 최대 개수 (None = 무제한)
    pub max: Option<u32>,
}

impl CardinalitySpec {
    /// 새 카디널리티 생성
    pub fn new(min: u32, max: Option<u32>) -> Self {
        Self { min, max }
    }

    /// 0..1 (ZeroOrOne) - 선택적 단일
    pub fn zero_or_one() -> Self {
        Self {
            min: 0,
            max: Some(1),
        }
    }

    /// 1..1 (ExactlyOne) - 필수 단일
    pub fn exactly_one() -> Self {
        Self {
            min: 1,
            max: Some(1),
        }
    }

    /// 0..* (ZeroOrMany) - 선택적 다중
    pub fn zero_or_many() -> Self {
        Self { min: 0, max: None }
    }

    /// 1..* (OneOrMany) - 필수 다중
    pub fn one_or_many() -> Self {
        Self { min: 1, max: None }
    }

    /// n..m (Range) - 범위 지정
    pub fn range(min: u32, max: u32) -> Self {
        Self {
            min,
            max: Some(max),
        }
    }

    /// n..* (AtLeast) - 최소 n개
    pub fn at_least(min: u32) -> Self {
        Self { min, max: None }
    }

    /// 카디널리티가 선택적인지 (min == 0)
    pub fn is_optional(&self) -> bool {
        self.min == 0
    }

    /// 카디널리티가 필수인지 (min > 0)
    pub fn is_required(&self) -> bool {
        self.min > 0
    }

    /// 카디널리티가 단일인지 (max == 1)
    pub fn is_singular(&self) -> bool {
        self.max == Some(1)
    }

    /// 카디널리티가 다중인지 (max > 1 또는 무제한)
    pub fn is_multiple(&self) -> bool {
        match self.max {
            None => true,
            Some(max) => max > 1,
        }
    }
}

impl Default for CardinalitySpec {
    fn default() -> Self {
        Self::zero_or_many()
    }
}

impl std::fmt::Display for CardinalitySpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.max {
            Some(max) => write!(f, "{}..{}", self.min, max),
            None => write!(f, "{}..*", self.min),
        }
    }
}

/// 온톨로지 프로퍼티 정보
///
/// 클래스나 관계의 프로퍼티 스키마를 정의합니다.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OntologyPropertyInfo {
    /// 프로퍼티 이름
    pub name: String,
    /// 데이터 타입 (String, Integer, Float, Boolean, DateTime 등)
    pub data_type: String,
    /// NULL 허용 여부
    pub nullable: bool,
    /// 유니크 제약
    pub unique: bool,
    /// 인덱스 생성 여부
    pub indexed: bool,
    /// 기본값 (문자열로 표현)
    pub default: Option<String>,
}

impl OntologyPropertyInfo {
    /// 새 프로퍼티 정보 생성
    pub fn new(name: impl Into<String>, data_type: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            data_type: data_type.into(),
            nullable: true,
            unique: false,
            indexed: false,
            default: None,
        }
    }

    /// NOT NULL 설정
    pub fn not_null(mut self) -> Self {
        self.nullable = false;
        self
    }

    /// UNIQUE 설정
    pub fn unique(mut self) -> Self {
        self.unique = true;
        self
    }

    /// INDEX 설정
    pub fn indexed(mut self) -> Self {
        self.indexed = true;
        self
    }

    /// 기본값 설정
    pub fn with_default(mut self, default: impl Into<String>) -> Self {
        self.default = Some(default.into());
        self
    }
}

impl std::fmt::Display for OntologyPropertyInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.name, self.data_type)?;
        if !self.nullable {
            write!(f, " NOT NULL")?;
        }
        if self.unique {
            write!(f, " UNIQUE")?;
        }
        if self.indexed {
            write!(f, " INDEXED")?;
        }
        if let Some(ref default) = self.default {
            write!(f, " DEFAULT {}", default)?;
        }
        Ok(())
    }
}
