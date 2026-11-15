//! Vector search CLI execution.

use std::process::ExitCode;

use zeta4g_cli_grpc::{GrpcClientConfig, VectorClient};

use super::cli::Args;

pub async fn execute(args: Args) -> ExitCode {
    let config = GrpcClientConfig::new(&args.address)
        .with_connect_timeout(args.connect_timeout)
        .with_request_timeout(args.request_timeout);

    let mut client = match VectorClient::connect(&config).await {
        Ok(client) => client,
        Err(error) => {
            eprintln!("Error: failed to connect to {}: {error}", config.address);
            return ExitCode::FAILURE;
        }
    };

    let response = match client
        .search(
            &args.database,
            &args.index_name,
            args.vector,
            args.k,
            args.min_score,
        )
        .await
    {
        Ok(response) => response,
        Err(error) => {
            eprintln!("Error: {error}");
            return ExitCode::FAILURE;
        }
    };

    if args.json {
        let output = serde_json::json!({
            "database": args.database,
            "index_name": args.index_name,
            "results": response.results.iter().map(|result| serde_json::json!({
                "entity": entity_json(result.entity.as_ref()),
                "score": result.score,
                "metadata": result.metadata,
            })).collect::<Vec<_>>(),
            "duration_ms": response.duration_ms,
        });
        match serde_json::to_string_pretty(&output) {
            Ok(json) => println!("{json}"),
            Err(error) => {
                eprintln!("Error: failed to serialize response: {error}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        println!("Search results ({} ms):", response.duration_ms);
        for result in &response.results {
            println!(
                "{}\t{:.6}\t{:?}",
                entity_label(result.entity.as_ref()),
                result.score,
                result.metadata
            );
        }
    }

    ExitCode::SUCCESS
}

fn entity_json(entity: Option<&zeta4g_cli_grpc::vector::VectorEntity>) -> serde_json::Value {
    use zeta4g_cli_grpc::vector::vector_entity::Kind;

    match entity.and_then(|entity| entity.kind.as_ref()) {
        Some(Kind::CorpusChunk(chunk)) => serde_json::json!({
            "kind": "corpus_chunk",
            "document_id": chunk.document_id,
            "chunk_id": chunk.chunk_id,
        }),
        Some(Kind::GraphNode(node)) => serde_json::json!({
            "kind": "graph_node",
            "element_id": node.element_id,
        }),
        None => serde_json::Value::Null,
    }
}

fn entity_label(entity: Option<&zeta4g_cli_grpc::vector::VectorEntity>) -> String {
    use zeta4g_cli_grpc::vector::vector_entity::Kind;

    match entity.and_then(|entity| entity.kind.as_ref()) {
        Some(Kind::CorpusChunk(chunk)) => {
            format!("chunk:{}/{}", chunk.document_id, chunk.chunk_id)
        }
        Some(Kind::GraphNode(node)) => format!("node:{}", node.element_id),
        None => "unknown".to_string(),
    }
}
