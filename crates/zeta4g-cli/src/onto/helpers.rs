//! JSON 파싱 및 유틸리티 헬퍼
//!
//! 온톨로지 CLI에서 사용하는 JSON 파싱, 재시도 로직 등

use std::process::ExitCode;

use zeta4g_cli_grpc::client::GrpcClientError;

// =============================================================================
// Retry Helper
// =============================================================================

/// gRPC 요청 재시도 설정
pub const MAX_RETRIES: u32 = 3;
const BASE_DELAY_MS: u64 = 50;

/// 재시도 가능한 에러인지 판별
pub fn is_retryable_grpc_error(err: &GrpcClientError) -> bool {
    match err {
        GrpcClientError::ConnectionFailed(_) => true,
        GrpcClientError::ServerError(msg) => {
            // 동시성 관련 에러는 재시도
            msg.contains("conflict")
                || msg.contains("Conflict")
                || msg.contains("concurrent")
                || msg.contains("Concurrent")
                || msg.contains("timeout")
                || msg.contains("Timeout")
                || msg.contains("busy")
                || msg.contains("Busy")
                || msg.contains("UNAVAILABLE")
                || msg.contains("RESOURCE_EXHAUSTED")
        }
        GrpcClientError::UnsupportedCapability(_) | GrpcClientError::CapabilityUnavailable(_) => {
            false
        }
        _ => false,
    }
}

/// gRPC 요청을 재시도 로직과 함께 실행
pub async fn with_retry<T, F, Fut>(
    operation_name: &str,
    mut operation: F,
) -> Result<T, GrpcClientError>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<T, GrpcClientError>>,
{
    let mut last_retryable_error = None;
    for attempt in 0..=MAX_RETRIES {
        match operation().await {
            Ok(result) => return Ok(result),
            Err(e) => {
                if is_retryable_grpc_error(&e) && attempt < MAX_RETRIES {
                    let delay_ms = BASE_DELAY_MS * (1 << attempt); // 50, 100, 200, 400ms
                    log::debug!(
                        "Retrying gRPC request: operation={}, attempt={}/{}, delay={}ms, error={}",
                        operation_name,
                        attempt + 1,
                        MAX_RETRIES,
                        delay_ms,
                        e
                    );
                    last_retryable_error = Some(e);
                    tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
                    continue;
                }
                return Err(e);
            }
        }
    }
    match last_retryable_error {
        Some(error) => Err(error),
        None => Err(GrpcClientError::RequestFailed(format!(
            "{operation_name} did not execute"
        ))),
    }
}

// =============================================================================
// JSON Parsing Helpers
// =============================================================================

/// ontology NodeData 파싱 (validate, graph2cypher용)
pub fn parse_nodes_from_json(
    data: &serde_json::Value,
) -> Result<Vec<zeta4g_cli_grpc::ontology::NodeData>, String> {
    optional_array(data, "nodes")?
        .iter()
        .enumerate()
        .map(|(index, node)| {
            let context = format!("nodes[{index}]");
            let object = required_object(node, &context)?;
            Ok(zeta4g_cli_grpc::ontology::NodeData {
                id: object
                    .get("id")
                    .and_then(serde_json::Value::as_u64)
                    .ok_or_else(|| format!("{context}.id must be an unsigned integer"))?,
                labels: required_string_array(object.get("labels"), &format!("{context}.labels"))?,
                properties: optional_properties(object.get("properties"), &context)?,
            })
        })
        .collect()
}

/// ontology EdgeData 파싱 (validate, graph2cypher용)
pub fn parse_edges_from_json(
    data: &serde_json::Value,
) -> Result<Vec<zeta4g_cli_grpc::ontology::EdgeData>, String> {
    optional_array(data, "edges")?
        .iter()
        .enumerate()
        .map(|(index, edge)| {
            let context = format!("edges[{index}]");
            let object = required_object(edge, &context)?;
            Ok(zeta4g_cli_grpc::ontology::EdgeData {
                id: required_u64(object, "id", &context)?,
                edge_type: required_string(object, "edge_type", &context)?.to_owned(),
                source: required_u64(object, "source", &context)?,
                target: required_u64(object, "target", &context)?,
                properties: optional_properties(object.get("properties"), &context)?,
            })
        })
        .collect()
}

pub fn parse_graph_from_json(
    data: &serde_json::Value,
) -> Result<
    (
        Vec<zeta4g_cli_grpc::ontology::NodeData>,
        Vec<zeta4g_cli_grpc::ontology::EdgeData>,
    ),
    String,
> {
    let nodes = parse_nodes_from_json(data)?;
    let edges = parse_edges_from_json(data)?;
    if nodes.is_empty() && edges.is_empty() {
        return Err("graph must contain at least one node or edge".to_string());
    }
    Ok((nodes, edges))
}

/// schema_evolve NodeData 파싱 (evolve 명령용)
pub fn parse_evolve_nodes_from_json(
    data: &serde_json::Value,
) -> Result<Vec<zeta4g_cli_grpc::schema_evolve::NodeData>, String> {
    optional_array(data, "nodes")?
        .iter()
        .enumerate()
        .map(|(index, node)| {
            let context = format!("nodes[{index}]");
            let object = required_object(node, &context)?;
            Ok(zeta4g_cli_grpc::schema_evolve::NodeData {
                id: required_string(object, "id", &context)?.to_owned(),
                labels: required_string_array(object.get("labels"), &format!("{context}.labels"))?,
                properties: optional_properties(object.get("properties"), &context)?,
            })
        })
        .collect()
}

/// schema_evolve EdgeData 파싱 (evolve 명령용)
pub fn parse_evolve_edges_from_json(
    data: &serde_json::Value,
) -> Result<Vec<zeta4g_cli_grpc::schema_evolve::EdgeData>, String> {
    optional_array(data, "edges")?
        .iter()
        .enumerate()
        .map(|(index, edge)| {
            let context = format!("edges[{index}]");
            let object = required_object(edge, &context)?;
            Ok(zeta4g_cli_grpc::schema_evolve::EdgeData {
                id: required_string(object, "id", &context)?.to_owned(),
                source_id: required_string(object, "source_id", &context)?.to_owned(),
                target_id: required_string(object, "target_id", &context)?.to_owned(),
                rel_type: required_string(object, "rel_type", &context)?.to_owned(),
                properties: optional_properties(object.get("properties"), &context)?,
            })
        })
        .collect()
}

fn optional_array<'a>(
    data: &'a serde_json::Value,
    field: &str,
) -> Result<&'a [serde_json::Value], String> {
    match data.get(field) {
        Some(serde_json::Value::Array(values)) => Ok(values),
        Some(_) => Err(format!("'{field}' must be an array")),
        None => Ok(&[]),
    }
}

fn required_object<'a>(
    value: &'a serde_json::Value,
    context: &str,
) -> Result<&'a serde_json::Map<String, serde_json::Value>, String> {
    value
        .as_object()
        .ok_or_else(|| format!("{context} must be an object"))
}

fn required_string<'a>(
    object: &'a serde_json::Map<String, serde_json::Value>,
    field: &str,
    context: &str,
) -> Result<&'a str, String> {
    object
        .get(field)
        .and_then(serde_json::Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| format!("{context}.{field} must be a non-empty string"))
}

fn required_u64(
    object: &serde_json::Map<String, serde_json::Value>,
    field: &str,
    context: &str,
) -> Result<u64, String> {
    object
        .get(field)
        .and_then(serde_json::Value::as_u64)
        .ok_or_else(|| format!("{context}.{field} must be an unsigned integer"))
}

fn required_string_array(
    value: Option<&serde_json::Value>,
    context: &str,
) -> Result<Vec<String>, String> {
    let values = value
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| format!("{context} must be an array of strings"))?;
    values
        .iter()
        .enumerate()
        .map(|(index, value)| {
            value
                .as_str()
                .filter(|value| !value.is_empty())
                .map(str::to_owned)
                .ok_or_else(|| format!("{context}[{index}] must be a non-empty string"))
        })
        .collect()
}

fn optional_properties(
    value: Option<&serde_json::Value>,
    context: &str,
) -> Result<std::collections::HashMap<String, String>, String> {
    match value {
        Some(serde_json::Value::Object(properties)) => Ok(properties
            .iter()
            .map(|(key, value)| (key.clone(), value.to_string()))
            .collect()),
        Some(_) => Err(format!("{context}.properties must be an object")),
        None => Ok(std::collections::HashMap::new()),
    }
}

pub fn required_config_string(data: &serde_json::Value, field: &str) -> Result<String, String> {
    let object = required_object(data, "configuration")?;
    required_string(object, field, "configuration").map(str::to_owned)
}

pub fn required_config_string_array(
    data: &serde_json::Value,
    field: &str,
) -> Result<Vec<String>, String> {
    required_string_array(data.get(field), &format!("configuration.{field}"))
}

/// ClassificationRule 파싱
pub fn parse_classification_rule(
    data: &serde_json::Value,
) -> Result<Option<zeta4g_cli_grpc::schema_evolve::ClassificationRule>, String> {
    use zeta4g_cli_grpc::schema_evolve::classification_rule::Rule;
    use zeta4g_cli_grpc::schema_evolve::{ByPatternRule, ByPropertyRule, PatternMapping};

    if data.is_null() {
        return Ok(None);
    }

    let object = required_object(data, "classification")?;
    let rule_type = required_string(object, "type", "classification")?;
    let property = required_string(object, "property", "classification")?.to_owned();
    let default_label = match object.get("default_label") {
        Some(value) => Some(
            value
                .as_str()
                .filter(|value| !value.is_empty())
                .ok_or_else(|| {
                    "classification.default_label must be a non-empty string".to_string()
                })?
                .to_owned(),
        ),
        None => None,
    };

    let rule = match rule_type {
        "by_pattern" => {
            let patterns = object
                .get("patterns")
                .and_then(serde_json::Value::as_array)
                .ok_or_else(|| "classification.patterns must be an array".to_string())?
                .iter()
                .enumerate()
                .map(|(index, pattern)| {
                    let context = format!("classification.patterns[{index}]");
                    let pattern = required_object(pattern, &context)?;
                    Ok(PatternMapping {
                        pattern: required_string(pattern, "pattern", &context)?.to_owned(),
                        label: required_string(pattern, "label", &context)?.to_owned(),
                    })
                })
                .collect::<Result<Vec<_>, String>>()?;
            if patterns.is_empty() {
                return Err("classification.patterns cannot be empty".to_string());
            }
            Rule::ByPattern(ByPatternRule {
                property,
                patterns,
                default_label,
            })
        }
        "by_property" => {
            let mappings = object
                .get("mappings")
                .and_then(serde_json::Value::as_object)
                .ok_or_else(|| "classification.mappings must be an object".to_string())?
                .iter()
                .map(|(key, value)| {
                    value
                        .as_str()
                        .filter(|value| !value.is_empty())
                        .map(|value| (key.clone(), value.to_owned()))
                        .ok_or_else(|| {
                            format!("classification.mappings.{key} must be a non-empty string")
                        })
                })
                .collect::<Result<std::collections::HashMap<_, _>, _>>()?;
            if mappings.is_empty() {
                return Err("classification.mappings cannot be empty".to_string());
            }
            Rule::ByProperty(ByPropertyRule {
                property,
                mappings,
                default_label,
            })
        }
        value => return Err(format!("unsupported classification type '{value}'")),
    };

    Ok(Some(zeta4g_cli_grpc::schema_evolve::ClassificationRule {
        rule: Some(rule),
    }))
}

/// RelationTarget 파싱
pub fn parse_relation_targets(
    data: &serde_json::Value,
    classification: &serde_json::Value,
) -> Result<Vec<zeta4g_cli_grpc::schema_evolve::RelationTarget>, String> {
    use zeta4g_cli_grpc::schema_evolve::FilterCondition;
    use zeta4g_cli_grpc::schema_evolve::PropertyEquals;
    use zeta4g_cli_grpc::schema_evolve::filter_condition::Condition;

    // classification에서 property 및 mappings 추출
    let classification = required_object(classification, "classification")?;
    let classify_property = required_string(classification, "property", "classification")?;
    let mappings = classification
        .get("mappings")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| "classification.mappings must be an object".to_string())?;
    let targets = data
        .as_array()
        .ok_or_else(|| "target_rels must be an array".to_string())?;

    targets
        .iter()
        .enumerate()
        .map(|(index, target)| {
            let context = format!("target_rels[{index}]");
            let target = required_object(target, &context)?;
            let rel_type = required_string(target, "rel_type", &context)?.to_owned();
            let matching_key = mappings
                .iter()
                .find_map(|(key, value)| (value.as_str() == Some(&rel_type)).then(|| key.clone()))
                .ok_or_else(|| {
                    format!(
                        "{context}.rel_type '{rel_type}' has no matching classification mapping"
                    )
                })?;
            Ok(zeta4g_cli_grpc::schema_evolve::RelationTarget {
                rel_type,
                condition: Some(FilterCondition {
                    condition: Some(Condition::PropertyEquals(PropertyEquals {
                        property: classify_property.to_owned(),
                        value: serde_json::Value::String(matching_key).to_string(),
                    })),
                }),
            })
        })
        .collect()
}

/// 단일 SchemaEvolution 파싱
pub fn parse_single_evolution_from_json(
    data: &serde_json::Value,
) -> Result<zeta4g_cli_grpc::schema_evolve::SchemaEvolution, String> {
    use zeta4g_cli_grpc::schema_evolve::schema_evolution::Evolution;
    use zeta4g_cli_grpc::schema_evolve::{
        LabelMergeEvolution, LabelSplitEvolution, PropertyAddEvolution, RelationSplitEvolution,
    };

    let evolution_data = data
        .get("evolution")
        .ok_or_else(|| "'evolution' field is required".to_string())?;
    let evolution_data = required_object(evolution_data, "evolution")?;
    let evolution_type = required_string(evolution_data, "type", "evolution")?;

    let evolution = match evolution_type {
        "label_split" => Evolution::LabelSplit(LabelSplitEvolution {
            source_label: required_string(evolution_data, "source_label", "evolution")?.to_owned(),
            target_labels: required_string_array(
                evolution_data.get("target_labels"),
                "evolution.target_labels",
            )?,
            classification_rule: parse_classification_rule(
                evolution_data
                    .get("classification")
                    .unwrap_or(&serde_json::Value::Null),
            )?,
            remove_source: optional_bool(evolution_data, "remove_source", true, "evolution")?,
        }),
        "label_merge" => Evolution::LabelMerge(LabelMergeEvolution {
            source_labels: required_string_array(
                evolution_data.get("source_labels"),
                "evolution.source_labels",
            )?,
            target_label: required_string(evolution_data, "target_label", "evolution")?.to_owned(),
            remove_sources: optional_bool(evolution_data, "remove_sources", true, "evolution")?,
        }),
        "property_add" => Evolution::PropertyAdd(PropertyAddEvolution {
            label: optional_string(evolution_data, "label", "evolution")?,
            property_name: required_string(evolution_data, "property_name", "evolution")?
                .to_owned(),
            data_type: required_string(evolution_data, "data_type", "evolution")?.to_owned(),
            required: optional_bool(evolution_data, "required", false, "evolution")?,
            default_value: evolution_data
                .get("default_value")
                .map(serde_json::Value::to_string),
        }),
        "relation_split" => {
            let source_rel = required_string(evolution_data, "source_rel", "evolution")?.to_owned();
            let target_rels = parse_relation_targets(
                evolution_data
                    .get("target_rels")
                    .ok_or_else(|| "evolution.target_rels is required".to_string())?,
                evolution_data
                    .get("classification")
                    .ok_or_else(|| "evolution.classification is required".to_string())?,
            )?;
            Evolution::RelationSplit(RelationSplitEvolution {
                source_rel,
                target_rels,
            })
        }
        value => return Err(format!("unsupported evolution type '{value}'")),
    };

    Ok(zeta4g_cli_grpc::schema_evolve::SchemaEvolution {
        evolution: Some(evolution),
    })
}

fn optional_bool(
    object: &serde_json::Map<String, serde_json::Value>,
    field: &str,
    default: bool,
    context: &str,
) -> Result<bool, String> {
    match object.get(field) {
        Some(value) => value
            .as_bool()
            .ok_or_else(|| format!("{context}.{field} must be a boolean")),
        None => Ok(default),
    }
}

fn optional_string(
    object: &serde_json::Map<String, serde_json::Value>,
    field: &str,
    context: &str,
) -> Result<Option<String>, String> {
    match object.get(field) {
        Some(value) => value
            .as_str()
            .filter(|value| !value.is_empty())
            .map(|value| Some(value.to_owned()))
            .ok_or_else(|| format!("{context}.{field} must be a non-empty string")),
        None => Ok(None),
    }
}

/// EvolutionResponse 출력
pub fn print_evolution_response(
    response: zeta4g_cli_grpc::schema_evolve::EvolutionResponse,
    json: bool,
) -> ExitCode {
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "success": response.success,
                "operation": response.operation,
                "message": response.message,
                "stats": response.stats.as_ref().map(|s| serde_json::json!({
                    "nodes_migrated": s.nodes_migrated,
                    "edges_migrated": s.edges_migrated,
                    "nodes_skipped": s.nodes_skipped,
                    "edges_skipped": s.edges_skipped,
                    "error_count": s.error_count,
                    "duration_ms": s.duration_ms,
                })),
            }))
            .unwrap_or_else(|_| "{}".to_string())
        );
    } else {
        if response.success {
            println!("Evolution completed successfully.");
            if !response.operation.is_empty() {
                println!("Operation: {}", response.operation);
            }
        } else {
            let msg = response.message.as_deref().unwrap_or("Unknown error");
            println!("Evolution failed: {}", msg);
        }
        if let Some(stats) = response.stats {
            println!();
            println!("Statistics:");
            println!("  Nodes migrated: {}", stats.nodes_migrated);
            println!("  Edges migrated: {}", stats.edges_migrated);
            if stats.nodes_skipped > 0 || stats.edges_skipped > 0 {
                println!("  Nodes skipped: {}", stats.nodes_skipped);
                println!("  Edges skipped: {}", stats.edges_skipped);
            }
            if stats.error_count > 0 {
                println!("  Errors: {}", stats.error_count);
            }
            println!("  Duration: {} ms", stats.duration_ms);
        }
    }
    if response.success {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
