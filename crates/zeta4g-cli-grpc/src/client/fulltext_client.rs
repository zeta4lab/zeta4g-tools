//! Database-aware read-only Fulltext client.

use super::config::GrpcClientError;

define_grpc_client!(
    /// Fulltext search client.
    FulltextClient,
    crate::fulltext::fulltext_service_client::FulltextServiceClient<super::AuthenticatedChannel>
);

impl FulltextClient {
    pub async fn search(
        &mut self,
        database: &str,
        index_name: &str,
        query: &str,
        limit: u32,
        min_score: Option<f32>,
    ) -> Result<crate::fulltext::FulltextSearchResponse, GrpcClientError> {
        let request = crate::fulltext::FulltextSearchRequest {
            database: database.to_string(),
            index_name: index_name.to_string(),
            query: query.to_string(),
            limit,
            min_score,
        };
        let request = self.authenticated_request(request)?;
        let response = self.client.search_fulltext(request).await?;
        Ok(response.into_inner())
    }
}
