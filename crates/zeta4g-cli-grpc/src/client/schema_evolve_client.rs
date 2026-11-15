//! Schema Evolve Service Client
//!
//! 스키마 진화 서비스 클라이언트 (Base+)

use super::config::GrpcClientError;

define_grpc_client!(
    /// Schema Evolution 서비스 클라이언트 (Base+)
    SchemaEvolveClient,
    crate::schema_evolve::schema_evolve_service_client::SchemaEvolveServiceClient<
        super::AuthenticatedChannel,
    >
);

impl SchemaEvolveClient {
    /// 라벨 분할
    pub async fn split_labels(
        &mut self,
        source_label: &str,
        target_labels: Vec<String>,
        classification: Option<crate::schema_evolve::ClassificationRule>,
        nodes: Vec<crate::schema_evolve::NodeData>,
        dry_run: bool,
    ) -> Result<crate::schema_evolve::EvolutionResponse, GrpcClientError> {
        let options = Some(crate::schema_evolve::MigrationOptions {
            dry_run,
            fail_fast: false,
            batch_size: 1000,
        });
        let request = crate::schema_evolve::SplitLabelsRequest {
            source_label: source_label.to_string(),
            target_labels,
            classification,
            remove_source: true,
            options,
            nodes,
        };
        let request = self.authenticated_request(request)?;
        let response = self.client.split_labels(request).await?;
        Ok(response.into_inner())
    }

    /// 관계 분할
    pub async fn split_relations(
        &mut self,
        source_rel: &str,
        target_rels: Vec<crate::schema_evolve::RelationTarget>,
        edges: Vec<crate::schema_evolve::EdgeData>,
        dry_run: bool,
    ) -> Result<crate::schema_evolve::EvolutionResponse, GrpcClientError> {
        let options = Some(crate::schema_evolve::MigrationOptions {
            dry_run,
            fail_fast: false,
            batch_size: 1000,
        });
        let request = crate::schema_evolve::SplitRelationsRequest {
            source_rel: source_rel.to_string(),
            target_rels,
            options,
            edges,
        };
        let request = self.authenticated_request(request)?;
        let response = self.client.split_relations(request).await?;
        Ok(response.into_inner())
    }

    /// 프로퍼티 추가
    #[allow(clippy::too_many_arguments)]
    pub async fn add_property(
        &mut self,
        label: Option<&str>,
        property_name: &str,
        data_type: &str,
        required: bool,
        default_value: Option<&str>,
        nodes: Vec<crate::schema_evolve::NodeData>,
        dry_run: bool,
    ) -> Result<crate::schema_evolve::EvolutionResponse, GrpcClientError> {
        let options = Some(crate::schema_evolve::MigrationOptions {
            dry_run,
            fail_fast: false,
            batch_size: 1000,
        });
        let request = crate::schema_evolve::AddPropertyRequest {
            label: label.map(|s| s.to_string()),
            property_name: property_name.to_string(),
            data_type: data_type.to_string(),
            required,
            default_value: default_value.map(|s| s.to_string()),
            options,
            nodes,
        };
        let request = self.authenticated_request(request)?;
        let response = self.client.add_property(request).await?;
        Ok(response.into_inner())
    }

    /// 라벨 병합
    pub async fn merge_labels(
        &mut self,
        source_labels: Vec<String>,
        target_label: &str,
        nodes: Vec<crate::schema_evolve::NodeData>,
        dry_run: bool,
    ) -> Result<crate::schema_evolve::EvolutionResponse, GrpcClientError> {
        let options = Some(crate::schema_evolve::MigrationOptions {
            dry_run,
            fail_fast: false,
            batch_size: 1000,
        });
        let request = crate::schema_evolve::MergeLabelsRequest {
            source_labels,
            target_label: target_label.to_string(),
            remove_sources: true,
            options,
            nodes,
        };
        let request = self.authenticated_request(request)?;
        let response = self.client.merge_labels(request).await?;
        Ok(response.into_inner())
    }

    /// 미리보기 (드라이런)
    pub async fn preview(
        &mut self,
        evolution: Option<crate::schema_evolve::SchemaEvolution>,
        nodes: Vec<crate::schema_evolve::NodeData>,
        edges: Vec<crate::schema_evolve::EdgeData>,
    ) -> Result<crate::schema_evolve::EvolutionResponse, GrpcClientError> {
        let request = crate::schema_evolve::PreviewRequest {
            evolution,
            nodes,
            edges,
        };
        let request = self.authenticated_request(request)?;
        let response = self.client.preview(request).await?;
        Ok(response.into_inner())
    }
}
