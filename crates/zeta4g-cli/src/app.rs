//! Unified `z4g` command tree and dispatcher.

use std::process::ExitCode;

use clap::{Args, CommandFactory, Parser, Subcommand};

use crate::completion::{ShellType, generate_completion_string, installation_hint};

#[derive(Parser, Debug)]
#[command(
    name = "z4g",
    version,
    about = "Unified Zeta4G client and server controller"
)]
pub struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Manage one local Zeta4G server process.
    Server(crate::ctl::Args),
    /// Manage a local HA/GX cluster configuration and its processes.
    Cluster(ClusterArgs),
    /// Execute Cypher or open an interactive Bolt shell.
    Shell(crate::shell::Args),
    /// Administer logical databases and users over gRPC.
    Admin(crate::admin::Args),
    /// Manage the owner-only authenticated client session.
    Auth(crate::auth::Args),
    /// Manage ontology state over gRPC.
    Ontology(crate::onto::Args),
    /// Search canonical derived indexes.
    #[command(subcommand)]
    Search(SearchCommand),
    /// Run and inspect distributed computing jobs when the target supports them.
    Compute(crate::compute::Args),
    /// Generate shell completion for the unified command tree.
    Completion {
        #[arg(value_enum)]
        shell: ShellType,
        #[arg(long)]
        install: bool,
    },
    /// Print detailed version information.
    Version {
        #[arg(long)]
        json: bool,
    },
}

#[derive(Args, Debug)]
struct ClusterArgs {
    /// Cluster configuration command.
    #[command(subcommand)]
    command: crate::ctl::ClusterCommand,
}

#[derive(Subcommand, Debug)]
enum SearchCommand {
    /// Search a derived vector index using an already embedded vector.
    Vector(crate::vector::Args),
    /// Search the active Fulltext generation using BM25.
    Fulltext(crate::fulltext::Args),
}

pub fn run() -> ExitCode {
    execute(Cli::parse())
}

/// Return every public leaf command path from the clap command tree.
///
/// The generated command tree is the source of truth; callers must not keep a
/// second hand-written command list in sync with it.
pub fn leaf_command_paths() -> Vec<Vec<String>> {
    fn collect(command: &clap::Command, parent: &[String], leaves: &mut Vec<Vec<String>>) {
        let children = command
            .get_subcommands()
            .filter(|child| child.get_name() != "help")
            .collect::<Vec<_>>();

        if children.is_empty() {
            if !parent.is_empty() {
                leaves.push(parent.to_vec());
            }
            return;
        }

        for child in children {
            let mut path = parent.to_vec();
            path.push(child.get_name().to_owned());
            collect(child, &path, leaves);
        }
    }

    let mut command = Cli::command();
    command.build();
    let mut leaves = Vec::new();
    collect(&command, &[], &mut leaves);
    leaves.sort();
    leaves
}

fn execute(cli: Cli) -> ExitCode {
    match cli.command {
        Command::Server(args) => crate::ctl::execute(args),
        Command::Cluster(args) => args.command.execute(),
        Command::Shell(args) => {
            match crate::shell::run_with_args(args, env!("CARGO_PKG_VERSION")) {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("Error: {error}");
                    ExitCode::FAILURE
                }
            }
        }
        Command::Admin(args) => crate::admin::execute(args),
        Command::Auth(args) => crate::auth::execute(args),
        Command::Ontology(args) => crate::onto::execute(args),
        Command::Search(SearchCommand::Vector(args)) => crate::vector::execute(args),
        Command::Search(SearchCommand::Fulltext(args)) => crate::fulltext::execute(args),
        Command::Compute(args) => crate::compute::execute(args),
        Command::Completion { shell, install } => {
            let mut command = Cli::command();
            if install {
                println!("{}", installation_hint(shell, "z4g"));
            } else {
                print!("{}", generate_completion_string(&mut command, shell, "z4g"));
            }
            ExitCode::SUCCESS
        }
        Command::Version { json } => crate::ctl::commands::cmd_version(json),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use clap::{CommandFactory, Parser, error::ErrorKind};

    use super::{Cli, leaf_command_paths};

    #[test]
    fn every_leaf_command_has_working_help() {
        let paths = leaf_command_paths();
        assert!(!paths.is_empty(), "z4g command tree must contain leaves");

        for path in paths {
            let mut argv = vec!["z4g".to_owned()];
            argv.extend(path.iter().cloned());
            argv.push("--help".to_owned());
            let error = Cli::try_parse_from(argv).err();
            assert_eq!(
                error.as_ref().map(clap::Error::kind),
                Some(ErrorKind::DisplayHelp),
                "z4g {} must render help",
                path.join(" ")
            );
        }
    }

    #[test]
    fn command_tree_has_no_compatibility_aliases() {
        fn collect(command: &clap::Command, aliases: &mut Vec<String>) {
            for child in command.get_subcommands() {
                for alias in child.get_all_aliases() {
                    aliases.push(format!("{} -> {alias}", child.get_name()));
                }
                collect(child, aliases);
            }
        }

        let mut command = Cli::command();
        command.build();
        let mut aliases = Vec::new();
        collect(&command, &mut aliases);
        assert!(
            aliases.is_empty(),
            "compatibility command aliases are forbidden: {}",
            aliases.join(", ")
        );
    }

    #[test]
    fn every_leaf_has_exactly_one_e2e_case() -> Result<(), String> {
        let manifest = include_str!("../../../scripts/e2e/z4g-command-cases.tsv");
        let scenario_manifest = include_str!("../../../scripts/e2e/z4g-scenarios.tsv");
        let mut scenarios = BTreeMap::new();
        for (line_number, line) in scenario_manifest.lines().enumerate() {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let columns = line.split('\t').collect::<Vec<_>>();
            let [name, success, failure, formats, oracle, isolation] = columns.as_slice() else {
                return Err(format!(
                    "invalid scenario manifest line {}: {line}",
                    line_number + 1
                ));
            };
            assert!(!success.is_empty(), "{name} has no success case");
            assert!(!failure.is_empty(), "{name} has no failure case");
            assert!(!formats.is_empty(), "{name} has no output format coverage");
            for format in formats.split('/') {
                assert!(
                    matches!(
                        format,
                        "text" | "json" | "csv" | "plain" | "files" | "terminal"
                    ),
                    "{name} has unknown output format {format}"
                );
            }
            assert!(!oracle.is_empty(), "{name} has no state oracle");
            assert!(!isolation.is_empty(), "{name} has no isolation contract");
            assert!(
                scenarios.insert((*name).to_owned(), ()).is_none(),
                "duplicate scenario metadata: {name}"
            );
        }
        let mut cases = BTreeMap::new();
        for (line_number, line) in manifest.lines().enumerate() {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let columns = line.split('\t').collect::<Vec<_>>();
            let [path, environment, scenario] = columns.as_slice() else {
                return Err(format!(
                    "invalid command case manifest line {}: {line}",
                    line_number + 1
                ));
            };
            assert!(!environment.is_empty(), "{path} has no environment");
            assert!(!scenario.is_empty(), "{path} has no scenario");
            assert!(
                scenarios.contains_key(*scenario),
                "{path} references unknown scenario {scenario}"
            );
            assert!(
                cases
                    .insert(
                        (*path).to_owned(),
                        ((*environment).to_owned(), (*scenario).to_owned())
                    )
                    .is_none(),
                "duplicate command case: {path}"
            );
        }

        let actual = leaf_command_paths()
            .into_iter()
            .map(|path| path.join(" "))
            .collect::<Vec<_>>();
        let expected = cases.keys().cloned().collect::<Vec<_>>();
        assert_eq!(actual, expected, "command case manifest drift");
        Ok(())
    }
}
