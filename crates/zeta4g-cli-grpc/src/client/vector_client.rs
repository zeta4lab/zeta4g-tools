//! Database-aware Vector Service client.

use super::config::GrpcClientError;

define_grpc_client!(
    /// Read-only vector search client.
    VectorClient,
    crate::vector::vector_service_client::VectorServiceClient<super::AuthenticatedChannel>
);

impl VectorClient {
    pub async fn search(
        &mut self,
        database: &str,
        index_name: &str,
        vector: Vec<f32>,
        k: u32,
        min_score: Option<f32>,
    ) -> Result<crate::vector::VectorSearchResponse, GrpcClientError> {
        let request = crate::vector::VectorSearchRequest {
            database: database.to_string(),
            index_name: index_name.to_string(),
            vector: Some(crate::vector::VectorQuery { values: vector }),
            k,
            min_score,
        };
        let request = self.authenticated_request(request)?;
        let response = self.client.search_vector(request).await?;
        Ok(response.into_inner())
    }
}
