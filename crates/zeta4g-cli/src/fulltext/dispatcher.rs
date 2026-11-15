//! Database-aware Fulltext search command.

use std::process::ExitCode;

use zeta4g_cli_grpc::{FulltextClient, GrpcClientConfig};

use super::cli::Args;

pub async fn execute(args: Args) -> ExitCode {
    if args.database.trim().is_empty()
        || args.index_name.trim().is_empty()
        || args.query.trim().is_empty()
        || args.limit == 0
        || args.min_score.is_some_and(|score| !score.is_finite())
    {
        eprintln!(
            "Error: database, index-name, and query are required; limit must be positive and min-score finite"
        );
        return ExitCode::FAILURE;
    }

    let config = GrpcClientConfig::new(&args.address)
        .with_connect_timeout(args.connect_timeout)
        .with_request_timeout(args.request_timeout);
    let mut client = match FulltextClient::connect(&config).await {
        Ok(client) => client,
        Err(error) => {
            eprintln!("Error: failed to connect to server: {error}");
            return ExitCode::FAILURE;
        }
    };
    let response = match client
        .search(
            &args.database,
            &args.index_name,
            &args.query,
            args.limit,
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
        let results = response
            .results
            .iter()
            .map(|result| {
                let entity = result.entity.as_ref();
                serde_json::json!({
                    "entity": entity.map(|entity| serde_json::json!({
                        "kind": "corpus_chunk",
                        "document_id": entity.document_id,
                        "chunk_id": entity.chunk_id,
                    })),
                    "score": result.score,
                    "content": result.content,
                    "metadata": result.metadata,
                })
            })
            .collect::<Vec<_>>();
        println!(
            "{}",
            serde_json::json!({
                "database": args.database,
                "index_name": args.index_name,
                "duration_ms": response.duration_ms,
                "results": results,
            })
        );
    } else {
        for result in &response.results {
            let identity = result
                .entity
                .as_ref()
                .map(|entity| format!("{}/{}", entity.document_id, entity.chunk_id))
                .unwrap_or_else(|| "<missing-entity>".to_string());
            println!("{identity}\t{:.4}\t{}", result.score, result.content);
        }
    }
    ExitCode::SUCCESS
}
