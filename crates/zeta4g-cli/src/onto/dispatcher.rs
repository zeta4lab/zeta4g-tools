//! Ontology 명령 디스패처 (gRPC 클라이언트 기반)

use std::process::ExitCode;

use tokio::runtime::Runtime;
use zeta4g_cli_grpc::{GrpcClientConfig, OntologyClient, SchemaEvolveClient};

use super::cli::{Args, Command, EvolveAction};
use super::helpers::{
    parse_classification_rule, parse_evolve_edges_from_json, parse_evolve_nodes_from_json,
    parse_graph_from_json, parse_relation_targets, parse_single_evolution_from_json,
    print_evolution_response, required_config_string, required_config_string_array, with_retry,
};

impl Command {
    /// 명령 실행
    pub fn execute(&self, args: &Args) -> ExitCode {
        // Tokio 런타임 생성
        let rt = match Runtime::new() {
            Ok(rt) => rt,
            Err(e) => {
                eprintln!("Error: Failed to create async runtime: {}", e);
                return ExitCode::FAILURE;
            }
        };

        // gRPC 클라이언트 설정
        let config = GrpcClientConfig::new(&args.address)
            .with_connect_timeout(args.connect_timeout)
            .with_request_timeout(args.request_timeout);

        rt.block_on(self.execute_async(config, args))
    }

    /// 비동기 명령 실행
    async fn execute_async(&self, config: GrpcClientConfig, args: &Args) -> ExitCode {
        match self {
            Command::Status => Self::cmd_status(&config, args.json).await,
            Command::List => Self::cmd_list(&config, args.json).await,
            Command::Create { id, description } => {
                Self::cmd_create(&config, id, description.as_deref(), args.json).await
            }
            Command::Get { id } => Self::cmd_get(&config, id, args.json).await,
            Command::Delete { id, force } => Self::cmd_delete(&config, id, *force).await,
            Command::Schema { id, format } => {
                Self::cmd_schema(&config, id, format, args.json).await
            }
            Command::Schema2cypher { id } => Self::cmd_schema2cypher(&config, id, args.json).await,
            Command::Validate { id, file } => {
                Self::cmd_validate(&config, id, file, args.json).await
            }
            Command::ValidateCypher { id, cypher } => {
                Self::cmd_validate_cypher(&config, id, cypher, args.json).await
            }
            Command::Resolve { id, terms } => {
                Self::cmd_resolve(&config, id, terms.clone(), args.json).await
            }
            Command::Infer { id, file, types } => {
                Self::cmd_infer(&config, id, file.as_deref(), types.clone(), args.json).await
            }
            Command::Import { file, format, id } => {
                Self::cmd_import(&config, file, format, id.as_deref(), args.json).await
            }
            Command::Export { id, output, format } => {
                Self::cmd_export(&config, id, output.as_deref(), format).await
            }
            Command::Graph2cypher { file } => {
                Self::cmd_graph2cypher(&config, file, args.json).await
            }
            Command::Cypher2graph { input } => {
                Self::cmd_cypher2graph(&config, input, args.json).await
            }
            Command::Diff { base, other } => Self::cmd_diff(&config, base, other, args.json).await,
            Command::Merge {
                base,
                other,
                result_name,
                strategy,
            } => Self::cmd_merge(&config, base, other, result_name, strategy, args.json).await,
            Command::Evolve { action } => match action {
                EvolveAction::SplitLabels {
                    config: cfg,
                    dry_run,
                } => Self::cmd_evolve_split_labels(&config, cfg, *dry_run, args.json).await,
                EvolveAction::MergeLabels {
                    config: cfg,
                    dry_run,
                } => Self::cmd_evolve_merge_labels(&config, cfg, *dry_run, args.json).await,
                EvolveAction::SplitRelations {
                    config: cfg,
                    dry_run,
                } => Self::cmd_evolve_split_relations(&config, cfg, *dry_run, args.json).await,
                EvolveAction::AddProperty {
                    config: cfg,
                    dry_run,
                } => Self::cmd_evolve_add_property(&config, cfg, *dry_run, args.json).await,
                EvolveAction::Preview { config: cfg } => {
                    Self::cmd_evolve_preview(&config, cfg, args.json).await
                }
            },
        }
    }

    // =========================================================================
    // Ontology Commands
    // =========================================================================

    async fn cmd_status(config: &GrpcClientConfig, json: bool) -> ExitCode {
        match OntologyClient::connect(config).await {
            Ok(mut client) => match client.get_status().await {
                Ok(status) => {
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "status": status.status,
                                "ontology_count": status.ontology_count,
                                "features": status.features,
                                "formats": status.formats,
                            }))
                            .unwrap_or_else(|_| "{}".to_string())
                        );
                    } else {
                        println!("=== Ontology System Status ===");
                        println!("Status: {}", status.status);
                        println!("Ontologies: {}", status.ontology_count);
                        if !status.features.is_empty() {
                            println!("Features: {}", status.features.join(", "));
                        }
                        if !status.formats.is_empty() {
                            println!("Formats: {}", status.formats.join(", "));
                        }
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("Error: {}", e);
                    ExitCode::FAILURE
                }
            },
            Err(e) => {
                eprintln!("Error: Failed to connect to server: {}", e);
                eprintln!(
                    "Hint: Make sure the server is running at {}",
                    config.address
                );
                ExitCode::FAILURE
            }
        }
    }

    async fn cmd_list(config: &GrpcClientConfig, json: bool) -> ExitCode {
        match OntologyClient::connect(config).await {
            Ok(mut client) => match client.list_ontologies().await {
                Ok(response) => {
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "ontologies": response.ontologies.iter().map(|o| serde_json::json!({
                                    "id": o.name,
                                    "name": o.name,
                                    "description": o.description,
                                    "class_count": o.class_count,
                                    "relation_count": o.relation_count,
                                    "created_at": o.created_at,
                                })).collect::<Vec<_>>()
                            }))
                            .unwrap_or_else(|_| "{}".to_string())
                        );
                    } else if response.ontologies.is_empty() {
                        println!("No ontologies found.");
                    } else {
                        println!(
                            "{:<20} {:<40} {:<8} {:<8}",
                            "NAME", "DESCRIPTION", "CLASSES", "RELS"
                        );
                        println!("{}", "-".repeat(78));
                        for onto in &response.ontologies {
                            let name = onto.name.chars().take(18).collect::<String>();
                            let desc = onto.description.as_deref().unwrap_or("-");
                            let desc_display = desc.chars().take(38).collect::<String>();
                            println!(
                                "{:<20} {:<40} {:<8} {:<8}",
                                name, desc_display, onto.class_count, onto.relation_count
                            );
                        }
                        println!();
                        println!("Total: {} ontologies", response.ontologies.len());
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("Error: {}", e);
                    ExitCode::FAILURE
                }
            },
            Err(e) => {
                eprintln!("Error: Failed to connect to server: {}", e);
                ExitCode::FAILURE
            }
        }
    }

    async fn cmd_create(
        config: &GrpcClientConfig,
        id: &str,
        description: Option<&str>,
        json: bool,
    ) -> ExitCode {
        if !json {
            println!("Creating ontology '{}'...", id);
        }

        match OntologyClient::connect(config).await {
            Ok(mut client) => {
                match client
                    .create_ontology(id, None, description, None, vec![], vec![])
                    .await
                {
                    Ok(response) => {
                        if json {
                            println!(
                                "{}",
                                serde_json::to_string_pretty(&serde_json::json!({
                                    "success": response.success,
                                    "message": response.message,
                                    "id": response.name,
                                }))
                                .unwrap_or_else(|_| "{}".to_string())
                            );
                        } else {
                            println!("Ontology '{}' created successfully.", id);
                        }
                        ExitCode::SUCCESS
                    }
                    Err(e) => {
                        eprintln!("Error: {}", e);
                        ExitCode::FAILURE
                    }
                }
            }
            Err(e) => {
                eprintln!("Error: Failed to connect to server: {}", e);
                ExitCode::FAILURE
            }
        }
    }

    async fn cmd_get(config: &GrpcClientConfig, id: &str, json: bool) -> ExitCode {
        match OntologyClient::connect(config).await {
            Ok(mut client) => match client.get_ontology(id).await {
                Ok(response) => {
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "id": response.name,
                                "name": response.name,
                                "description": response.description,
                                "version": response.version,
                                "classes": response.classes.iter().map(|c| serde_json::json!({
                                    "name": c.name,
                                    "description": c.description,
                                    "parent": c.parent,
                                    "properties": c.properties.iter().map(|p| serde_json::json!({
                                        "name": p.name,
                                        "data_type": p.data_type,
                                        "required": p.required,
                                    })).collect::<Vec<_>>(),
                                })).collect::<Vec<_>>(),
                                "relations": response.relations.iter().map(|r| serde_json::json!({
                                    "name": r.name,
                                    "source_class": r.source_class,
                                    "target_class": r.target_class,
                                })).collect::<Vec<_>>(),
                            }))
                            .unwrap_or_else(|_| "{}".to_string())
                        );
                    } else {
                        println!("=== Ontology: {} ===", response.name);
                        println!("Name: {}", response.name);
                        if let Some(ref desc) = response.description {
                            println!("Description: {}", desc);
                        }
                        println!("Version: {}", response.version);
                        println!();

                        if !response.classes.is_empty() {
                            println!("Classes ({}):", response.classes.len());
                            for c in &response.classes {
                                let parent = c
                                    .parent
                                    .as_ref()
                                    .map(|p| format!(" (extends: {})", p))
                                    .unwrap_or_default();
                                println!("  - {}{}", c.name, parent);
                                for p in &c.properties {
                                    let required = if p.required { " [required]" } else { "" };
                                    println!("      - {}: {}{}", p.name, p.data_type, required);
                                }
                            }
                            println!();
                        }

                        if !response.relations.is_empty() {
                            println!("Relations ({}):", response.relations.len());
                            for r in &response.relations {
                                println!(
                                    "  - {} ({} -> {})",
                                    r.name, r.source_class, r.target_class
                                );
                            }
                        }
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("Error: {}", e);
                    ExitCode::FAILURE
                }
            },
            Err(e) => {
                eprintln!("Error: Failed to connect to server: {}", e);
                ExitCode::FAILURE
            }
        }
    }

    async fn cmd_delete(config: &GrpcClientConfig, id: &str, force: bool) -> ExitCode {
        if !force {
            println!("Are you sure you want to delete ontology '{}'? [y/N]", id);
            let mut input = String::new();
            if std::io::stdin().read_line(&mut input).is_err() {
                eprintln!("Error: Failed to read input");
                return ExitCode::FAILURE;
            }
            if !input.trim().eq_ignore_ascii_case("y") {
                println!("Cancelled.");
                return ExitCode::SUCCESS;
            }
        }

        println!("Deleting ontology '{}'...", id);

        match OntologyClient::connect(config).await {
            Ok(mut client) => match client.delete_ontology(id).await {
                Ok(response) => {
                    if response.success {
                        println!("Ontology '{}' deleted successfully.", id);
                        ExitCode::SUCCESS
                    } else {
                        eprintln!("Error: {}", response.message);
                        ExitCode::FAILURE
                    }
                }
                Err(e) => {
                    eprintln!("Error: {}", e);
                    ExitCode::FAILURE
                }
            },
            Err(e) => {
                eprintln!("Error: Failed to connect to server: {}", e);
                ExitCode::FAILURE
            }
        }
    }

    async fn cmd_schema(config: &GrpcClientConfig, id: &str, format: &str, json: bool) -> ExitCode {
        match OntologyClient::connect(config).await {
            Ok(mut client) => match client.get_schema(id, format).await {
                Ok(response) => {
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "format": response.format,
                                "schema": response.schema,
                            }))
                            .unwrap_or_else(|_| "{}".to_string())
                        );
                    } else {
                        println!("{}", response.schema);
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("Error: {}", e);
                    ExitCode::FAILURE
                }
            },
            Err(e) => {
                eprintln!("Error: Failed to connect to server: {}", e);
                ExitCode::FAILURE
            }
        }
    }

    async fn cmd_schema2cypher(config: &GrpcClientConfig, id: &str, json: bool) -> ExitCode {
        match OntologyClient::connect(config).await {
            Ok(mut client) => match client.schema2cypher(id, "all", 5).await {
                Ok(response) => {
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "cypher": response.cypher,
                                "output_type": response.output_type,
                                "constraint_count": response.constraint_count,
                                "index_count": response.index_count,
                            }))
                            .unwrap_or_else(|_| "{}".to_string())
                        );
                    } else {
                        println!("{}", response.cypher);
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("Error: {}", e);
                    ExitCode::FAILURE
                }
            },
            Err(e) => {
                eprintln!("Error: Failed to connect to server: {}", e);
                ExitCode::FAILURE
            }
        }
    }

    async fn cmd_validate(config: &GrpcClientConfig, id: &str, file: &str, json: bool) -> ExitCode {
        let (nodes, edges) = match std::fs::read_to_string(file) {
            Ok(content) => {
                let data: serde_json::Value = match serde_json::from_str(&content) {
                    Ok(v) => v,
                    Err(e) => {
                        eprintln!("Error: Failed to parse JSON: {}", e);
                        return ExitCode::FAILURE;
                    }
                };
                // Parse nodes and edges from JSON
                match parse_graph_from_json(&data) {
                    Ok(graph) => graph,
                    Err(error) => {
                        eprintln!("Error: invalid graph JSON: {error}");
                        return ExitCode::FAILURE;
                    }
                }
            }
            Err(e) => {
                eprintln!("Error: Failed to read file: {}", e);
                return ExitCode::FAILURE;
            }
        };

        match OntologyClient::connect(config).await {
            Ok(mut client) => match client.validate(id, nodes, edges).await {
                Ok(response) => {
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "valid": response.valid,
                                "nodes_validated": response.nodes_validated,
                                "edges_validated": response.edges_validated,
                                "error_count": response.error_count,
                                "warning_count": response.warning_count,
                                "errors": response.errors.iter().map(|e| serde_json::json!({
                                    "target": e.target,
                                    "constraint_type": e.constraint_type,
                                    "message": e.message,
                                })).collect::<Vec<_>>(),
                                "warnings": response.warnings.iter().map(|w| serde_json::json!({
                                    "target": w.target,
                                    "message": w.message,
                                })).collect::<Vec<_>>(),
                            }))
                            .unwrap_or_else(|_| "{}".to_string())
                        );
                    } else {
                        if response.valid {
                            println!("Validation passed.");
                        } else {
                            println!("Validation failed.");
                        }
                        println!("Nodes validated: {}", response.nodes_validated);
                        println!("Edges validated: {}", response.edges_validated);
                        if !response.errors.is_empty() {
                            println!();
                            println!("Errors ({}):", response.errors.len());
                            for err in &response.errors {
                                println!(
                                    "  - [{}] {}: {}",
                                    err.constraint_type, err.target, err.message
                                );
                            }
                        }
                        if !response.warnings.is_empty() {
                            println!();
                            println!("Warnings ({}):", response.warnings.len());
                            for warn in &response.warnings {
                                println!("  - {}: {}", warn.target, warn.message);
                            }
                        }
                    }
                    if response.valid {
                        ExitCode::SUCCESS
                    } else {
                        ExitCode::FAILURE
                    }
                }
                Err(e) => {
                    eprintln!("Error: {}", e);
                    ExitCode::FAILURE
                }
            },
            Err(e) => {
                eprintln!("Error: Failed to connect to server: {}", e);
                ExitCode::FAILURE
            }
        }
    }

    async fn cmd_validate_cypher(
        config: &GrpcClientConfig,
        id: &str,
        cypher: &str,
        json: bool,
    ) -> ExitCode {
        match OntologyClient::connect(config).await {
            Ok(mut client) => match client.validate_cypher(id, cypher).await {
                Ok(response) => {
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "valid": response.valid,
                                "errors": response.errors.iter().map(|e| serde_json::json!({
                                    "error_type": e.error_type,
                                    "message": e.message,
                                })).collect::<Vec<_>>(),
                                "suggestions": response.suggestions,
                            }))
                            .unwrap_or_else(|_| "{}".to_string())
                        );
                    } else {
                        if response.valid {
                            println!("Cypher validation passed.");
                        } else {
                            println!("Cypher validation failed.");
                            for err in &response.errors {
                                println!("  - [{}] {}", err.error_type, err.message);
                            }
                        }
                        if !response.suggestions.is_empty() {
                            println!();
                            println!("Suggestions:");
                            for sug in &response.suggestions {
                                println!("  - {}", sug);
                            }
                        }
                    }
                    if response.valid {
                        ExitCode::SUCCESS
                    } else {
                        ExitCode::FAILURE
                    }
                }
                Err(e) => {
                    eprintln!("Error: {}", e);
                    ExitCode::FAILURE
                }
            },
            Err(e) => {
                eprintln!("Error: Failed to connect to server: {}", e);
                ExitCode::FAILURE
            }
        }
    }

    async fn cmd_resolve(
        config: &GrpcClientConfig,
        id: &str,
        terms: Vec<String>,
        json: bool,
    ) -> ExitCode {
        match OntologyClient::connect(config).await {
            Ok(mut client) => match client.resolve(id, terms).await {
                Ok(response) => {
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "resolutions": response.resolutions.iter().map(|r| serde_json::json!({
                                    "term": r.term,
                                    "resolved_to": r.resolved_to,
                                    "resolution_type": r.resolution_type,
                                    "suggestions": r.suggestions,
                                })).collect::<Vec<_>>(),
                            }))
                            .unwrap_or_else(|_| "{}".to_string())
                        );
                    } else {
                        println!("Resolutions:");
                        for r in &response.resolutions {
                            let resolved = r.resolved_to.as_deref().unwrap_or("(unknown)");
                            println!("  {} -> {} [{}]", r.term, resolved, r.resolution_type);
                        }
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("Error: {}", e);
                    ExitCode::FAILURE
                }
            },
            Err(e) => {
                eprintln!("Error: Failed to connect to server: {}", e);
                ExitCode::FAILURE
            }
        }
    }

    async fn cmd_infer(
        config: &GrpcClientConfig,
        id: &str,
        file: Option<&str>,
        types: Vec<String>,
        json: bool,
    ) -> ExitCode {
        // Parse node_labels from file if provided
        let node_labels: Vec<String> = if let Some(file_path) = file {
            match std::fs::read_to_string(file_path) {
                Ok(content) => {
                    let data: serde_json::Value = match serde_json::from_str(&content) {
                        Ok(v) => v,
                        Err(e) => {
                            eprintln!("Error: Failed to parse JSON: {}", e);
                            return ExitCode::FAILURE;
                        }
                    };
                    match required_config_string_array(&data, "node_labels") {
                        Ok(labels) if !labels.is_empty() => labels,
                        Ok(_) => {
                            eprintln!("Error: node_labels cannot be empty");
                            return ExitCode::FAILURE;
                        }
                        Err(error) => {
                            eprintln!("Error: invalid inference input: {error}");
                            return ExitCode::FAILURE;
                        }
                    }
                }
                Err(e) => {
                    eprintln!("Error: Failed to read file: {}", e);
                    return ExitCode::FAILURE;
                }
            }
        } else {
            types.clone()
        };

        match OntologyClient::connect(config).await {
            Ok(mut client) => match client.infer(id, node_labels, types).await {
                Ok(response) => {
                    if json {
                        let inferred: std::collections::HashMap<_, _> = response
                            .inferred_labels
                            .iter()
                            .map(|(k, v)| (k.clone(), &v.labels))
                            .collect();
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "enabled": response.enabled,
                                "materialized_rules": response.materialized_rules,
                                "on_demand_rules": response.on_demand_rules,
                                "inferred_labels": inferred,
                            }))
                            .unwrap_or_else(|_| "{}".to_string())
                        );
                    } else {
                        println!("Inference enabled: {}", response.enabled);
                        println!("Materialized rules: {}", response.materialized_rules);
                        println!("On-demand rules: {}", response.on_demand_rules);
                        if !response.inferred_labels.is_empty() {
                            println!();
                            println!("Inferred labels:");
                            for (label, inferred) in &response.inferred_labels {
                                println!("  {} -> {:?}", label, inferred.labels);
                            }
                        }
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("Error: {}", e);
                    ExitCode::FAILURE
                }
            },
            Err(e) => {
                eprintln!("Error: Failed to connect to server: {}", e);
                ExitCode::FAILURE
            }
        }
    }

    async fn cmd_import(
        config: &GrpcClientConfig,
        file: &str,
        format: &str,
        id: Option<&str>,
        json: bool,
    ) -> ExitCode {
        let content = match std::fs::read_to_string(file) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("Error: Failed to read file: {}", e);
                return ExitCode::FAILURE;
            }
        };

        if !json {
            println!("Importing ontology from '{}'...", file);
        }

        // Create import stream
        let chunk = zeta4g_cli_grpc::ontology::ImportChunk {
            format: format.to_string(),
            data: content.into_bytes(),
            is_last: true,
            options: Some(zeta4g_cli_grpc::ontology::ImportOptions {
                ontology_name: id.map(str::to_owned),
                ..Default::default()
            }),
        };
        let chunks = futures::stream::once(async { chunk });

        match OntologyClient::connect(config).await {
            Ok(mut client) => match client.import_ontology(chunks).await {
                Ok(response) => {
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "success": response.success,
                                "id": response.name,
                                "triples_parsed": response.triples_parsed,
                                "classes_imported": response.classes_imported,
                                "properties_imported": response.properties_imported,
                                "relations_imported": response.relations_imported,
                                "duration_ms": response.duration_ms,
                            }))
                            .unwrap_or_else(|_| "{}".to_string())
                        );
                    } else {
                        println!("Import completed.");
                        println!("Ontology ID: {}", response.name);
                        println!(
                            "Imported: {} classes, {} properties, {} relations",
                            response.classes_imported,
                            response.properties_imported,
                            response.relations_imported
                        );
                        if !response.warnings.is_empty() {
                            println!();
                            println!("Warnings:");
                            for warn in &response.warnings {
                                println!("  - {}", warn);
                            }
                        }
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("Error: {}", e);
                    ExitCode::FAILURE
                }
            },
            Err(e) => {
                eprintln!("Error: Failed to connect to server: {}", e);
                ExitCode::FAILURE
            }
        }
    }

    async fn cmd_export(
        config: &GrpcClientConfig,
        id: &str,
        output: Option<&str>,
        format: &str,
    ) -> ExitCode {
        match OntologyClient::connect(config).await {
            Ok(mut client) => match client.export_ontology(id, format).await {
                Ok(mut stream) => {
                    let mut data = Vec::new();
                    let mut completed = false;
                    while let Some(chunk_result) = futures::StreamExt::next(&mut stream).await {
                        match chunk_result {
                            Ok(chunk) => {
                                if completed {
                                    eprintln!("Error: export stream sent data after final chunk");
                                    return ExitCode::FAILURE;
                                }
                                data.extend_from_slice(&chunk.data);
                                completed = chunk.is_last;
                            }
                            Err(e) => {
                                eprintln!("Error: {}", e);
                                return ExitCode::FAILURE;
                            }
                        }
                    }
                    if !completed {
                        eprintln!("Error: export stream ended without a final chunk");
                        return ExitCode::FAILURE;
                    }

                    let content = match String::from_utf8(data) {
                        Ok(c) => c,
                        Err(e) => {
                            eprintln!("Error: Invalid UTF-8 in export: {}", e);
                            return ExitCode::FAILURE;
                        }
                    };

                    if let Some(output_path) = output {
                        match write_atomic(std::path::Path::new(output_path), content.as_bytes()) {
                            Ok(_) => {
                                println!("Exported to '{}'", output_path);
                            }
                            Err(e) => {
                                eprintln!("Error: Failed to write file: {}", e);
                                return ExitCode::FAILURE;
                            }
                        }
                    } else {
                        println!("{}", content);
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("Error: {}", e);
                    ExitCode::FAILURE
                }
            },
            Err(e) => {
                eprintln!("Error: Failed to connect to server: {}", e);
                ExitCode::FAILURE
            }
        }
    }

    async fn cmd_graph2cypher(config: &GrpcClientConfig, file: &str, json: bool) -> ExitCode {
        let content = match std::fs::read_to_string(file) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("Error: Failed to read file: {}", e);
                return ExitCode::FAILURE;
            }
        };

        let data: serde_json::Value = match serde_json::from_str(&content) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("Error: Failed to parse JSON: {}", e);
                return ExitCode::FAILURE;
            }
        };

        let (nodes, edges) = match parse_graph_from_json(&data) {
            Ok(graph) => graph,
            Err(error) => {
                eprintln!("Error: invalid graph JSON: {error}");
                return ExitCode::FAILURE;
            }
        };

        match OntologyClient::connect(config).await {
            Ok(mut client) => match client.graph2cypher(nodes, edges).await {
                Ok(response) => {
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "cypher": response.cypher,
                                "node_count": response.node_count,
                                "edge_count": response.edge_count,
                                "statement_count": response.statement_count,
                            }))
                            .unwrap_or_else(|_| "{}".to_string())
                        );
                    } else {
                        println!("{}", response.cypher);
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("Error: {}", e);
                    ExitCode::FAILURE
                }
            },
            Err(e) => {
                eprintln!("Error: Failed to connect to server: {}", e);
                ExitCode::FAILURE
            }
        }
    }

    async fn cmd_cypher2graph(config: &GrpcClientConfig, input: &str, json: bool) -> ExitCode {
        let cypher = if std::path::Path::new(input).exists() {
            match std::fs::read_to_string(input) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("Error: Failed to read file: {}", e);
                    return ExitCode::FAILURE;
                }
            }
        } else {
            input.to_string()
        };

        match OntologyClient::connect(config).await {
            Ok(mut client) => match client.cypher2graph(&cypher).await {
                Ok(response) => {
                    if json {
                        let nodes = response
                            .nodes
                            .iter()
                            .map(|node| {
                                decode_json_properties(&node.properties).map(|properties| {
                                    serde_json::json!({
                                        "id": node.id,
                                        "labels": node.labels,
                                        "properties": properties,
                                    })
                                })
                            })
                            .collect::<Result<Vec<_>, _>>();
                        let edges = response
                            .edges
                            .iter()
                            .map(|edge| {
                                decode_json_properties(&edge.properties).map(|properties| {
                                    serde_json::json!({
                                        "id": edge.id,
                                        "source": edge.source,
                                        "target": edge.target,
                                        "edge_type": edge.edge_type,
                                        "properties": properties,
                                    })
                                })
                            })
                            .collect::<Result<Vec<_>, _>>();
                        let (nodes, edges) = match (nodes, edges) {
                            (Ok(nodes), Ok(edges)) => (nodes, edges),
                            (Err(error), _) | (_, Err(error)) => {
                                eprintln!(
                                    "Error: invalid property JSON returned by server: {error}"
                                );
                                return ExitCode::FAILURE;
                            }
                        };
                        let output = serde_json::json!({
                            "nodes": nodes,
                            "edges": edges,
                            "stats": response.stats.as_ref().map(|stats| serde_json::json!({
                                "statements_parsed": stats.statements_parsed,
                                "nodes_parsed": stats.nodes_parsed,
                                "edges_parsed": stats.edges_parsed,
                                "statements_skipped": stats.statements_skipped,
                            })),
                            "warnings": response.warnings,
                        });
                        match serde_json::to_string_pretty(&output) {
                            Ok(output) => println!("{output}"),
                            Err(error) => {
                                eprintln!("Error: failed to serialize output: {error}");
                                return ExitCode::FAILURE;
                            }
                        }
                    } else {
                        println!("Nodes ({}):", response.nodes.len());
                        for n in &response.nodes {
                            println!("  [{}] {} {:?}", n.id, n.labels.join(":"), n.properties);
                        }
                        println!();
                        println!("Edges ({}):", response.edges.len());
                        for e in &response.edges {
                            println!("  ({}) -[{}]-> ({})", e.source, e.edge_type, e.target);
                        }
                        if !response.warnings.is_empty() {
                            println!();
                            println!("Warnings:");
                            for warning in &response.warnings {
                                println!("  - {warning}");
                            }
                        }
                    }
                    if response
                        .stats
                        .as_ref()
                        .is_some_and(|stats| stats.statements_skipped > 0)
                    {
                        ExitCode::FAILURE
                    } else {
                        ExitCode::SUCCESS
                    }
                }
                Err(e) => {
                    eprintln!("Error: {}", e);
                    ExitCode::FAILURE
                }
            },
            Err(e) => {
                eprintln!("Error: Failed to connect to server: {}", e);
                ExitCode::FAILURE
            }
        }
    }

    async fn cmd_diff(config: &GrpcClientConfig, base: &str, other: &str, json: bool) -> ExitCode {
        match OntologyClient::connect(config).await {
            Ok(mut client) => match client.diff_ontologies(base, other).await {
                Ok(response) => {
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "added_classes": response.added_classes.iter().map(|c| &c.name).collect::<Vec<_>>(),
                                "removed_classes": response.removed_classes.iter().map(|c| &c.name).collect::<Vec<_>>(),
                                "modified_classes": response.modified_classes.iter().map(|c| &c.name).collect::<Vec<_>>(),
                                "added_relations": response.added_relations.iter().map(|r| &r.name).collect::<Vec<_>>(),
                                "removed_relations": response.removed_relations.iter().map(|r| &r.name).collect::<Vec<_>>(),
                                "modified_relations": response.modified_relations.iter().map(|r| &r.name).collect::<Vec<_>>(),
                                "total_changes": response.total_changes,
                            }))
                            .unwrap_or_else(|_| "{}".to_string())
                        );
                    } else {
                        println!("=== Ontology Diff: {} vs {} ===", base, other);
                        println!("Total changes: {}", response.total_changes);
                        if !response.added_classes.is_empty() {
                            println!();
                            println!("Added classes:");
                            for c in &response.added_classes {
                                println!("  + {}", c.name);
                            }
                        }
                        if !response.removed_classes.is_empty() {
                            println!();
                            println!("Removed classes:");
                            for c in &response.removed_classes {
                                println!("  - {}", c.name);
                            }
                        }
                        if !response.modified_classes.is_empty() {
                            println!();
                            println!("Modified classes:");
                            for c in &response.modified_classes {
                                let details = c.details.as_deref().unwrap_or("");
                                println!("  ~ {} {}", c.name, details);
                            }
                        }
                        if !response.added_relations.is_empty() {
                            println!();
                            println!("Added relations:");
                            for r in &response.added_relations {
                                println!("  + {}", r.name);
                            }
                        }
                        if !response.removed_relations.is_empty() {
                            println!();
                            println!("Removed relations:");
                            for r in &response.removed_relations {
                                println!("  - {}", r.name);
                            }
                        }
                        if !response.modified_relations.is_empty() {
                            println!();
                            println!("Modified relations:");
                            for r in &response.modified_relations {
                                let details = r.details.as_deref().unwrap_or("");
                                println!("  ~ {} {}", r.name, details);
                            }
                        }
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("Error: {}", e);
                    ExitCode::FAILURE
                }
            },
            Err(e) => {
                eprintln!("Error: Failed to connect to server: {}", e);
                ExitCode::FAILURE
            }
        }
    }

    async fn cmd_merge(
        config: &GrpcClientConfig,
        base: &str,
        other: &str,
        result_name: &str,
        strategy: &str,
        json: bool,
    ) -> ExitCode {
        match OntologyClient::connect(config).await {
            Ok(mut client) => match client
                .merge_ontologies(base, other, result_name, strategy)
                .await
            {
                Ok(response) => {
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "result_name": response.result_name,
                                "conflict_count": response.conflict_count,
                                "stats": response.stats.as_ref().map(|s| serde_json::json!({
                                    "classes_from_base": s.classes_from_base,
                                    "classes_from_other": s.classes_from_other,
                                    "classes_merged": s.classes_merged,
                                    "relations_from_base": s.relations_from_base,
                                    "relations_from_other": s.relations_from_other,
                                    "relations_merged": s.relations_merged,
                                })),
                            }))
                            .unwrap_or_else(|_| "{}".to_string())
                        );
                    } else {
                        println!("Ontologies merged successfully.");
                        println!("Result ontology: {}", response.result_name);
                        if let Some(stats) = response.stats {
                            println!(
                                "Merged: {} classes, {} relations",
                                stats.classes_merged, stats.relations_merged
                            );
                        }
                        if response.conflict_count > 0 {
                            println!("Conflicts: {}", response.conflict_count);
                        }
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("Error: {}", e);
                    ExitCode::FAILURE
                }
            },
            Err(e) => {
                eprintln!("Error: Failed to connect to server: {}", e);
                ExitCode::FAILURE
            }
        }
    }

    // =========================================================================
    // Schema Evolution Commands
    // =========================================================================

    async fn cmd_evolve_split_labels(
        config: &GrpcClientConfig,
        config_file: &str,
        dry_run: bool,
        json: bool,
    ) -> ExitCode {
        let content = match std::fs::read_to_string(config_file) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("Error: Failed to read config file: {}", e);
                return ExitCode::FAILURE;
            }
        };

        let cfg: serde_json::Value = match serde_json::from_str(&content) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("Error: Failed to parse config JSON: {}", e);
                return ExitCode::FAILURE;
            }
        };

        let source_label = match required_config_string(&cfg, "source_label") {
            Ok(value) => value,
            Err(error) => return config_error(error),
        };
        let target_labels = match required_config_string_array(&cfg, "target_labels") {
            Ok(values) if !values.is_empty() => values,
            Ok(_) => return config_error("configuration.target_labels cannot be empty"),
            Err(error) => return config_error(error),
        };
        let classification = match parse_classification_rule(&cfg["classification"]) {
            Ok(rule) => rule,
            Err(error) => return config_error(error),
        };
        let nodes = match parse_evolve_nodes_from_json(&cfg) {
            Ok(nodes) => nodes,
            Err(error) => return config_error(error),
        };

        if !json {
            println!("Splitting labels: {} -> {:?}", source_label, target_labels);
            if dry_run {
                println!("(dry-run mode)");
            }
        }

        let config = config.clone();
        let result = with_retry("split_labels", || {
            let config = config.clone();
            let source_label = source_label.clone();
            let target_labels = target_labels.clone();
            let classification = classification.clone();
            let nodes = nodes.clone();
            async move {
                let mut client = SchemaEvolveClient::connect(&config).await?;
                client
                    .split_labels(&source_label, target_labels, classification, nodes, dry_run)
                    .await
            }
        })
        .await;

        match result {
            Ok(response) => print_evolution_response(response, json),
            Err(e) => {
                eprintln!("Error: {}", e);
                ExitCode::FAILURE
            }
        }
    }

    async fn cmd_evolve_merge_labels(
        config: &GrpcClientConfig,
        config_file: &str,
        dry_run: bool,
        json: bool,
    ) -> ExitCode {
        let content = match std::fs::read_to_string(config_file) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("Error: Failed to read config file: {}", e);
                return ExitCode::FAILURE;
            }
        };

        let cfg: serde_json::Value = match serde_json::from_str(&content) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("Error: Failed to parse config JSON: {}", e);
                return ExitCode::FAILURE;
            }
        };

        let source_labels = match required_config_string_array(&cfg, "source_labels") {
            Ok(values) if !values.is_empty() => values,
            Ok(_) => return config_error("configuration.source_labels cannot be empty"),
            Err(error) => return config_error(error),
        };
        let target_label = match required_config_string(&cfg, "target_label") {
            Ok(value) => value,
            Err(error) => return config_error(error),
        };
        let nodes = match parse_evolve_nodes_from_json(&cfg) {
            Ok(nodes) => nodes,
            Err(error) => return config_error(error),
        };

        if !json {
            println!("Merging labels: {:?} -> {}", source_labels, target_label);
            if dry_run {
                println!("(dry-run mode)");
            }
        }

        let config = config.clone();
        let result = with_retry("merge_labels", || {
            let config = config.clone();
            let source_labels = source_labels.clone();
            let target_label = target_label.clone();
            let nodes = nodes.clone();
            async move {
                let mut client = SchemaEvolveClient::connect(&config).await?;
                client
                    .merge_labels(source_labels, &target_label, nodes, dry_run)
                    .await
            }
        })
        .await;

        match result {
            Ok(response) => print_evolution_response(response, json),
            Err(e) => {
                eprintln!("Error: {}", e);
                ExitCode::FAILURE
            }
        }
    }

    async fn cmd_evolve_split_relations(
        config: &GrpcClientConfig,
        config_file: &str,
        dry_run: bool,
        json: bool,
    ) -> ExitCode {
        let content = match std::fs::read_to_string(config_file) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("Error: Failed to read config file: {}", e);
                return ExitCode::FAILURE;
            }
        };

        let cfg: serde_json::Value = match serde_json::from_str(&content) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("Error: Failed to parse config JSON: {}", e);
                return ExitCode::FAILURE;
            }
        };

        let Some(source_rel) = cfg["source_rel"].as_str().map(str::to_owned) else {
            eprintln!("Error: 'source_rel' field is required");
            return ExitCode::FAILURE;
        };
        let target_rels = match parse_relation_targets(&cfg["target_rels"], &cfg["classification"])
        {
            Ok(targets) if !targets.is_empty() => targets,
            Ok(_) => return config_error("configuration.target_rels cannot be empty"),
            Err(error) => return config_error(error),
        };

        let edges = match parse_evolve_edges_from_json(&cfg) {
            Ok(edges) => edges,
            Err(error) => return config_error(error),
        };

        if !json {
            println!(
                "Splitting relations: {} -> {} targets",
                source_rel,
                target_rels.len()
            );
            if dry_run {
                println!("(dry-run mode)");
            }
        }

        let config = config.clone();
        let result = with_retry("split_relations", || {
            let config = config.clone();
            let source_rel = source_rel.clone();
            let target_rels = target_rels.clone();
            let edges = edges.clone();
            async move {
                let mut client = SchemaEvolveClient::connect(&config).await?;
                client
                    .split_relations(&source_rel, target_rels, edges, dry_run)
                    .await
            }
        })
        .await;

        match result {
            Ok(response) => print_evolution_response(response, json),
            Err(e) => {
                eprintln!("Error: {}", e);
                ExitCode::FAILURE
            }
        }
    }

    async fn cmd_evolve_add_property(
        config: &GrpcClientConfig,
        config_file: &str,
        dry_run: bool,
        json: bool,
    ) -> ExitCode {
        let content = match std::fs::read_to_string(config_file) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("Error: Failed to read config file: {}", e);
                return ExitCode::FAILURE;
            }
        };

        let cfg: serde_json::Value = match serde_json::from_str(&content) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("Error: Failed to parse config JSON: {}", e);
                return ExitCode::FAILURE;
            }
        };

        let label = match cfg.get("label") {
            Some(value) => match value.as_str() {
                Some(value) if !value.is_empty() => Some(value),
                _ => return config_error("configuration.label must be a non-empty string"),
            },
            None => None,
        };
        let property_name = match required_config_string(&cfg, "property_name") {
            Ok(value) => value,
            Err(error) => return config_error(error),
        };
        let data_type = match required_config_string(&cfg, "data_type") {
            Ok(value) => value,
            Err(error) => return config_error(error),
        };
        let required = match cfg.get("required") {
            Some(value) => match value.as_bool() {
                Some(value) => value,
                None => return config_error("configuration.required must be a boolean"),
            },
            None => false,
        };
        let default_value = cfg.get("default_value").map(serde_json::Value::to_string);
        let nodes = match parse_evolve_nodes_from_json(&cfg) {
            Ok(nodes) => nodes,
            Err(error) => return config_error(error),
        };

        if !json {
            let label_str = label.unwrap_or("all nodes");
            println!(
                "Adding property '{}' ({}) to '{}'",
                property_name, data_type, label_str
            );
            if dry_run {
                println!("(dry-run mode)");
            }
        }

        let config = config.clone();
        let result = with_retry("add_property", || {
            let config = config.clone();
            let property_name = property_name.clone();
            let data_type = data_type.clone();
            let nodes = nodes.clone();
            let default_value = default_value.clone();
            async move {
                let mut client = SchemaEvolveClient::connect(&config).await?;
                client
                    .add_property(
                        label,
                        &property_name,
                        &data_type,
                        required,
                        default_value.as_deref(),
                        nodes,
                        dry_run,
                    )
                    .await
            }
        })
        .await;

        match result {
            Ok(response) => print_evolution_response(response, json),
            Err(e) => {
                eprintln!("Error: {}", e);
                ExitCode::FAILURE
            }
        }
    }

    async fn cmd_evolve_preview(
        config: &GrpcClientConfig,
        config_file: &str,
        json: bool,
    ) -> ExitCode {
        let content = match std::fs::read_to_string(config_file) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("Error: Failed to read config file: {}", e);
                return ExitCode::FAILURE;
            }
        };

        let cfg: serde_json::Value = match serde_json::from_str(&content) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("Error: Failed to parse config JSON: {}", e);
                return ExitCode::FAILURE;
            }
        };

        let evolution = match parse_single_evolution_from_json(&cfg) {
            Ok(evolution) => evolution,
            Err(error) => return config_error(error),
        };
        let nodes = match parse_evolve_nodes_from_json(&cfg) {
            Ok(nodes) => nodes,
            Err(error) => return config_error(error),
        };
        let edges = match parse_evolve_edges_from_json(&cfg) {
            Ok(edges) => edges,
            Err(error) => return config_error(error),
        };
        if !json {
            println!("Previewing evolution...");
        }

        let config = config.clone();
        let result = with_retry("preview", || {
            let config = config.clone();
            let evolution = evolution.clone();
            let nodes = nodes.clone();
            let edges = edges.clone();
            async move {
                let mut client = SchemaEvolveClient::connect(&config).await?;
                client.preview(Some(evolution), nodes, edges).await
            }
        })
        .await;

        match result {
            Ok(response) => print_evolution_response(response, json),
            Err(e) => {
                eprintln!("Error: {}", e);
                ExitCode::FAILURE
            }
        }
    }

    /// 명령 이름
    pub fn name(&self) -> &'static str {
        match self {
            Command::Status => "status",
            Command::List => "list",
            Command::Create { .. } => "create",
            Command::Get { .. } => "get",
            Command::Delete { .. } => "delete",
            Command::Schema { .. } => "schema",
            Command::Schema2cypher { .. } => "schema2cypher",
            Command::Validate { .. } => "validate",
            Command::ValidateCypher { .. } => "validate-cypher",
            Command::Resolve { .. } => "resolve",
            Command::Infer { .. } => "infer",
            Command::Import { .. } => "import",
            Command::Export { .. } => "export",
            Command::Graph2cypher { .. } => "graph2cypher",
            Command::Cypher2graph { .. } => "cypher2graph",
            Command::Diff { .. } => "diff",
            Command::Merge { .. } => "merge",
            Command::Evolve { .. } => "evolve",
        }
    }
}

fn config_error(message: impl std::fmt::Display) -> ExitCode {
    eprintln!("Error: invalid evolution configuration: {message}");
    ExitCode::FAILURE
}

fn decode_json_properties(
    properties: &std::collections::HashMap<String, String>,
) -> Result<serde_json::Map<String, serde_json::Value>, serde_json::Error> {
    properties
        .iter()
        .map(|(key, value)| serde_json::from_str(value).map(|value| (key.clone(), value)))
        .collect()
}

fn write_atomic(path: &std::path::Path, data: &[u8]) -> Result<(), String> {
    use std::io::Write;

    let parent = path.parent().unwrap_or_else(|| std::path::Path::new("."));
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| format!("output path has no valid file name: {}", path.display()))?;
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|error| format!("system clock error: {error}"))?
        .as_nanos();
    let partial = parent.join(format!(".{name}.partial-{}-{nonce}", std::process::id()));
    let result = (|| {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&partial)
            .map_err(|error| format!("failed to create {}: {error}", partial.display()))?;
        file.write_all(data)
            .map_err(|error| format!("failed to write {}: {error}", partial.display()))?;
        file.sync_all()
            .map_err(|error| format!("failed to sync {}: {error}", partial.display()))?;
        drop(file);
        std::fs::rename(&partial, path).map_err(|error| {
            format!(
                "failed to publish {} as {}: {error}",
                partial.display(),
                path.display()
            )
        })
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&partial);
    }
    result
}
