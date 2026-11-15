//! Release-server regression client; invoked by the Base E2E harness.
use std::error::Error;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use tonic::transport::Channel;
use zeta4g_cli_grpc::vector::{
    VectorQuery, VectorSearchRequest, vector_service_client::VectorServiceClient,
};
use zeta4g_ingest::{IngestServiceClient, proto::*};

type TestResult<T = ()> = Result<T, Box<dyn Error + Send + Sync>>;

fn open_request(index: &str, source: &str, key: &str) -> OpenIngestSessionRequest {
    OpenIngestSessionRequest {
        database: "zeta4g".into(),
        index_name: index.into(),
        source_id: source.into(),
        idempotency_key: key.into(),
        profile: IngestProfile::Rag as i32,
        mode: IngestMode::ReplaceSource as i32,
        ..Default::default()
    }
}
fn batch(
    session: &str,
    source: &str,
    generation: usize,
    count: usize,
    text: &str,
) -> PutIngestBatchRequest {
    let document_id = format!("doc-{source}-{generation}");
    let mut request = PutIngestBatchRequest {
        session_id: session.into(),
        batch_id: "batch".into(),
        checksum: format!("checksum-{generation}"),
        documents: vec![DocumentPayload {
            document_id: document_id.clone(),
            source_id: source.into(),
            uri: format!("test://{source}"),
            checksum: format!("doc-{generation}"),
            ..Default::default()
        }],
        ..Default::default()
    };
    for ordinal in 0..count {
        let chunk_id = format!("chunk-{source}-{generation}-{ordinal}");
        let content = format!("{text} generation-{generation} chunk-{ordinal}");
        request.chunks.push(ChunkPayload {
            chunk_id: chunk_id.clone(),
            document_id: document_id.clone(),
            ordinal: ordinal as u32,
            text: content.clone(),
            checksum: format!("{generation}-{ordinal}"),
            metadata_json: Some(format!("{{\"generation\":\"{generation}\"}}")),
        });
        request.fulltexts.push(FulltextPayload {
            chunk_id: chunk_id.clone(),
            text: content,
            ..Default::default()
        });
        request.vectors.push(VectorPayload {
            chunk_id,
            vector: vec![1.0, 0.0],
            dimension: 2,
            model_id: "e2e".into(),
            metadata_json: Some(format!("{{\"generation\":\"{generation}\"}}")),
        });
    }
    request
}
async fn open(
    client: &mut IngestServiceClient<Channel>,
    index: &str,
    source: &str,
    key: &str,
) -> TestResult<String> {
    Ok(client
        .open_ingest_session(open_request(index, source, key))
        .await?
        .into_inner()
        .session
        .ok_or("session absent")?
        .session_id)
}
async fn abort(client: &mut IngestServiceClient<Channel>, id: &str) -> TestResult {
    client
        .abort_ingest_session(AbortIngestSessionRequest {
            session_id: id.into(),
            reason: None,
        })
        .await?;
    Ok(())
}
async fn fill_budget(
    client: &mut IngestServiceClient<Channel>,
    phase: usize,
) -> TestResult<Vec<String>> {
    let payload = "memory ".repeat(64 * 1024);
    let mut sessions = Vec::new();
    for index in 0..128 {
        let source = format!("budget-{phase}-{index}");
        let id = match client
            .open_ingest_session(open_request("budget", &source, &source))
            .await
        {
            Ok(response) => {
                response
                    .into_inner()
                    .session
                    .ok_or("session absent")?
                    .session_id
            }
            Err(error)
                if error.code() == tonic::Code::Unavailable
                    && error.message().contains("staging capacity") =>
            {
                return Ok(sessions);
            }
            Err(error) => return Err(error.into()),
        };
        client
            .put_ingest_batch(batch(&id, &source, 0, 1, &payload))
            .await?;
        sessions.push(id);
    }
    Err("pending ingest payload never reached a bounded budget".into())
}
async fn memory_lifecycle(client: &mut IngestServiceClient<Channel>) -> TestResult {
    let first = fill_budget(client, 0).await?;
    let committed = first.first().ok_or("budget allowed no batches")?;
    let commit = client
        .commit_ingest_session(CommitIngestSessionRequest {
            session_id: committed.clone(),
        })
        .await?
        .into_inner()
        .session
        .ok_or("commit absent")?;
    let duplicate = client
        .commit_ingest_session(CommitIngestSessionRequest {
            session_id: committed.clone(),
        })
        .await?
        .into_inner()
        .session
        .ok_or("duplicate commit absent")?;
    if commit != duplicate || commit.batches_committed != 1 {
        return Err("commit retry was not idempotent".into());
    }
    // A successful commit must return its staging capacity immediately.
    let replacement = open(client, "budget", "after-commit", "after-commit").await?;
    client
        .put_ingest_batch(batch(
            &replacement,
            "after-commit",
            0,
            1,
            &"memory ".repeat(64 * 1024),
        ))
        .await?;
    abort(client, &replacement).await?;
    for id in &first[1..] {
        abort(client, id).await?;
    }
    let second = fill_budget(client, 1).await?;
    if second.len() != first.len() {
        return Err("abort did not restore all pending-payload capacity".into());
    }
    for id in second {
        abort(client, &id).await?;
    }
    let mut newest = String::new();
    for index in 0..1030 {
        newest = open(client, "retention", "source", &format!("retention-{index}")).await?;
        abort(client, &newest).await?;
    }
    let retained = client
        .list_ingest_sessions(ListIngestSessionsRequest {
            limit: 2000,
            ..Default::default()
        })
        .await?
        .into_inner()
        .sessions;
    if retained.len() > 1024 {
        return Err("session metadata escaped the retention window".into());
    }
    client
        .get_ingest_session(GetIngestSessionRequest { session_id: newest })
        .await?;
    match client
        .get_ingest_session(GetIngestSessionRequest {
            session_id: committed.clone(),
        })
        .await
    {
        Err(error) if error.code() == tonic::Code::NotFound => {}
        _ => return Err("old session was not evicted".into()),
    }
    let replay = open(client, "budget", "budget-0-0", "budget-0-0").await?;
    client
        .put_ingest_batch(batch(
            &replay,
            "budget-0-0",
            0,
            1,
            &"memory ".repeat(64 * 1024),
        ))
        .await?;
    client
        .commit_ingest_session(CommitIngestSessionRequest { session_id: replay })
        .await?;
    println!("Session retention and durable idempotency after eviction passed");
    println!(
        "Ingest admission budget, commit retry, and abort recovery passed: {} admitted sessions per fill",
        first.len()
    );
    Ok(())
}
async fn replace(client: &mut IngestServiceClient<Channel>, generation: usize) -> TestResult {
    let id = open(
        client,
        "snapshots",
        "source",
        &format!("generation-{generation}"),
    )
    .await?;
    client
        .put_ingest_batch(batch(&id, "source", generation, 256, "needle canonical"))
        .await?;
    client
        .commit_ingest_session(CommitIngestSessionRequest { session_id: id })
        .await?;
    Ok(())
}
fn coherent<'a>(values: impl Iterator<Item = &'a str>) -> TestResult {
    let mut expected = None;
    for value in values {
        if let Some(previous) = expected
            && previous != value
        {
            return Err("search mixed two committed generations".into());
        }
        expected = Some(value);
    }
    if expected.is_none() {
        return Err("search returned no canonical generation".into());
    }
    Ok(())
}
async fn snapshot_search(
    channel: Channel,
    http_port: u16,
    client: &mut IngestServiceClient<Channel>,
) -> TestResult {
    replace(client, 0).await?;
    let stop = Arc::new(AtomicBool::new(false));
    let mut workers = Vec::new();
    for _ in 0..2 {
        let stop = stop.clone();
        let channel = channel.clone();
        workers.push(tokio::spawn(async move {
            let http = reqwest::Client::builder().timeout(Duration::from_secs(15)).build()?;
            let mut vector = VectorServiceClient::new(channel);
            let mut searches = 0;
            while !stop.load(Ordering::Acquire) || searches < 10 {
                let response = http.post(format!("http://127.0.0.1:{http_port}/api/databases/zeta4g/fulltext/snapshots/search"))
                    .json(&serde_json::json!({"query":"needle","limit":256})).send().await?.error_for_status()?
                    .json::<serde_json::Value>().await?;
                let results = response["results"].as_array().ok_or("fulltext results absent")?;
                coherent(results.iter().filter_map(|hit| hit["metadata"]["generation"].as_str()))?;
                for hit in results {
                    let generation = hit["metadata"]["generation"].as_str().ok_or("fulltext generation absent")?;
                    if !hit["document_id"].as_str().ok_or("document id absent")?.ends_with(&format!("-{generation}")) {
                        return Err("fulltext entity and corpus belong to different generations".into());
                    }
                }
                let response = vector.search_vector(VectorSearchRequest { database: "zeta4g".into(), index_name: "snapshots".into(),
                    vector: Some(VectorQuery { values: vec![1.0,0.0] }), k: 128, min_score: None }).await?.into_inner();
                coherent(response.results.iter().filter_map(|hit| hit.metadata.get("generation").map(String::as_str)))?;
                for hit in &response.results {
                    let generation = hit.metadata.get("generation").ok_or("vector generation absent")?;
                    let Some(zeta4g_cli_grpc::vector::vector_entity::Kind::CorpusChunk(entity)) =
                        hit.entity.as_ref().and_then(|entity| entity.kind.as_ref()) else {
                        return Err("vector corpus entity absent".into());
                    };
                    if !entity.document_id.ends_with(&format!("-{generation}")) {
                        return Err("vector graph and record belong to different generations".into());
                    }
                }
                searches += 1;
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Ok::<usize,Box<dyn Error+Send+Sync>>(searches)
        }));
    }
    let result = async {
        for generation in 1..=32 {
            replace(client, generation).await?;
        }
        Ok::<(), Box<dyn Error + Send + Sync>>(())
    }
    .await;
    stop.store(true, Ordering::Release);
    let mut searches = 0;
    for worker in workers {
        searches += worker.await??;
    }
    result?;
    println!(
        "Concurrent fulltext/vector snapshot searches passed: {searches} paired searches across 32 replacements"
    );
    Ok(())
}
#[tokio::main]
async fn main() -> TestResult {
    let grpc: u16 = std::env::var("Z4G_E2E_GRPC_PORT")?.parse()?;
    let http: u16 = std::env::var("Z4G_E2E_HTTP_PORT")?.parse()?;
    let channel = tonic::transport::Endpoint::from_shared(format!("http://127.0.0.1:{grpc}"))?
        .timeout(Duration::from_secs(30))
        .connect()
        .await?;
    let mut client = IngestServiceClient::new(channel.clone());
    memory_lifecycle(&mut client).await?;
    snapshot_search(channel, http, &mut client).await?;
    Ok(())
}
