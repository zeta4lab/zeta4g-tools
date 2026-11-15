//! Shell Completion 생성
//!
//! CLI 도구들의 shell completion 스크립트를 생성합니다.
//!
//! ## 지원 셸
//!
//! - Bash
//! - Zsh
//! - Fish
//! - PowerShell
//! - Elvish
//!
//! ## 사용법
//!
//! ```bash
//! # Bash
//! z4g completion bash > /etc/bash_completion.d/z4g
//!
//! # Zsh
//! z4g completion zsh > ~/.zfunc/_z4g
//!
//! # Fish
//! z4g completion fish > ~/.config/fish/completions/z4g.fish
//!
//! # PowerShell
//! z4g completion powershell >> $PROFILE
//! ```

use std::io::Write;

use clap::{Command, ValueEnum};
use clap_complete::{Shell, generate};

/// 지원하는 셸 타입
#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum ShellType {
    /// Bash shell
    Bash,
    /// Zsh shell
    Zsh,
    /// Fish shell
    Fish,
    /// PowerShell
    Powershell,
    /// Elvish shell
    Elvish,
}

impl From<ShellType> for Shell {
    fn from(shell: ShellType) -> Self {
        match shell {
            ShellType::Bash => Shell::Bash,
            ShellType::Zsh => Shell::Zsh,
            ShellType::Fish => Shell::Fish,
            ShellType::Powershell => Shell::PowerShell,
            ShellType::Elvish => Shell::Elvish,
        }
    }
}

/// Shell completion 스크립트 생성
///
/// # Arguments
/// * `cmd` - clap Command
/// * `shell` - 대상 셸 타입
/// * `bin_name` - 바이너리 이름
/// * `buf` - 출력 버퍼
pub fn generate_completion<W: Write>(
    cmd: &mut Command,
    shell: ShellType,
    bin_name: &str,
    buf: &mut W,
) {
    generate(Shell::from(shell), cmd, bin_name, buf);
}

/// Shell completion 스크립트를 문자열로 반환
pub fn generate_completion_string(cmd: &mut Command, shell: ShellType, bin_name: &str) -> String {
    let mut buf = Vec::new();
    generate_completion(cmd, shell, bin_name, &mut buf);
    String::from_utf8(buf).unwrap_or_default()
}

/// 셸별 설치 안내 메시지
pub fn installation_hint(shell: ShellType, bin_name: &str) -> String {
    match shell {
        ShellType::Bash => format!(
            r#"# Bash completion 설치 방법:
# 시스템 전역 설치 (root 권한 필요):
sudo {bin_name} completion bash > /etc/bash_completion.d/{bin_name}

# 사용자별 설치:
mkdir -p ~/.local/share/bash-completion/completions
{bin_name} completion bash > ~/.local/share/bash-completion/completions/{bin_name}

# 현재 셸에서 즉시 활성화:
source <({bin_name} completion bash)"#
        ),
        ShellType::Zsh => format!(
            r#"# Zsh completion 설치 방법:
# 1. completion 디렉토리가 fpath에 있는지 확인
# 2. 다음 명령 실행:
mkdir -p ~/.zfunc
{bin_name} completion zsh > ~/.zfunc/_{bin_name}

# ~/.zshrc에 추가:
fpath=(~/.zfunc $fpath)
autoload -Uz compinit && compinit

# Oh-My-Zsh 사용 시:
{bin_name} completion zsh > $ZSH/completions/_{bin_name}"#
        ),
        ShellType::Fish => format!(
            r#"# Fish completion 설치 방법:
mkdir -p ~/.config/fish/completions
{bin_name} completion fish > ~/.config/fish/completions/{bin_name}.fish"#
        ),
        ShellType::Powershell => format!(
            r#"# PowerShell completion 설치 방법:
# PowerShell 프로필에 추가:
{bin_name} completion powershell >> $PROFILE

# 또는 현재 세션에서만 사용:
{bin_name} completion powershell | Out-String | Invoke-Expression"#
        ),
        ShellType::Elvish => format!(
            r#"# Elvish completion 설치 방법:
mkdir -p ~/.elvish/lib/completions
{bin_name} completion elvish > ~/.elvish/lib/completions/{bin_name}.elv

# ~/.elvish/rc.elv에 추가:
use completions/{bin_name}"#
        ),
    }
}
