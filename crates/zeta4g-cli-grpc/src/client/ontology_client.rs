//! Ontology Service Client
//!
//! 온톨로지 관리 서비스 클라이언트 (Base+)

use super::config::GrpcClientError;

define_grpc_client!(
    /// Ontology 서비스 클라이언트 (Base+)
    OntologyClient,
    crate::ontology::ontology_service_client::OntologyServiceClient<super::AuthenticatedChannel>
);

impl OntologyClient {
    impl_empty_rpc!(
        /// 상태 조회
        get_status -> crate::ontology::OntologyStatusResponse,
        get_status,
        crate::ontology::Empty
    );

    impl_empty_rpc!(
        /// 온톨로지 목록 조회
        list_ontologies -> crate::ontology::ListOntologiesResponse,
        list_ontologies,
        crate::ontology::Empty
    );

    /// 온톨로지 조회
    pub async fn get_ontology(
        &mut self,
        name: &str,
    ) -> Result<crate::ontology::GetOntologyResponse, GrpcClientError> {
        let request = crate::ontology::GetOntologyRequest {
            name: name.to_string(),
        };
        let response = self.client.get_ontology(request).await?;
        Ok(response.into_inner())
    }

    /// 온톨로지 삭제
    pub async fn delete_ontology(
        &mut self,
        name: &str,
    ) -> Result<crate::ontology::StatusResponse, GrpcClientError> {
        let request = crate::ontology::DeleteOntologyRequest {
            name: name.to_string(),
        };
        let response = self.client.delete_ontology(request).await?;
        Ok(response.into_inner())
    }

    /// 온톨로지 생성
    pub async fn create_ontology(
        &mut self,
        name: &str,
        namespace: Option<&str>,
        description: Option<&str>,
        version: Option<&str>,
        classes: Vec<crate::ontology::ClassDefinition>,
        relations: Vec<crate::ontology::RelationDefinition>,
    ) -> Result<crate::ontology::CreateOntologyResponse, GrpcClientError> {
        let request = crate::ontology::CreateOntologyRequest {
            name: name.to_string(),
            namespace: namespace.map(|s| s.to_string()),
            description: description.map(|s| s.to_string()),
            version: version.map(|s| s.to_string()),
            classes,
            relations,
        };
        let response = self.client.create_ontology(request).await?;
        Ok(response.into_inner())
    }

    /// 스키마 조회 (LLM용)
    pub async fn get_schema(
        &mut self,
        name: &str,
        format: &str,
    ) -> Result<crate::ontology::SchemaResponse, GrpcClientError> {
        let request = crate::ontology::GetSchemaRequest {
            name: name.to_string(),
            format: format.to_string(),
        };
        let response = self.client.get_schema(request).await?;
        Ok(response.into_inner())
    }

    /// 스키마 → Cypher 변환
    pub async fn schema2cypher(
        &mut self,
        name: &str,
        output: &str,
        neo4j_version: u32,
    ) -> Result<crate::ontology::Schema2CypherResponse, GrpcClientError> {
        let request = crate::ontology::Schema2CypherRequest {
            name: name.to_string(),
            output: output.to_string(),
            if_not_exists: true,
            include_comments: true,
            include_examples: false,
            neo4j_version,
            include_type_constraints: true,
        };
        let response = self.client.schema2_cypher(request).await?;
        Ok(response.into_inner())
    }

    /// 데이터 검증
    pub async fn validate(
        &mut self,
        ontology_name: &str,
        nodes: Vec<crate::ontology::NodeData>,
        edges: Vec<crate::ontology::EdgeData>,
    ) -> Result<crate::ontology::ValidateResponse, GrpcClientError> {
        let request = crate::ontology::ValidateRequest {
            ontology_name: ontology_name.to_string(),
            nodes,
            edges,
            options: None,
        };
        let response = self.client.validate(request).await?;
        Ok(response.into_inner())
    }

    /// Cypher 검증
    pub async fn validate_cypher(
        &mut self,
        ontology_name: &str,
        cypher: &str,
    ) -> Result<crate::ontology::ValidateCypherResponse, GrpcClientError> {
        let request = crate::ontology::ValidateCypherRequest {
            ontology_name: ontology_name.to_string(),
            cypher: cypher.to_string(),
        };
        let response = self.client.validate_cypher(request).await?;
        Ok(response.into_inner())
    }

    /// 별칭 해석
    pub async fn resolve(
        &mut self,
        ontology_name: &str,
        terms: Vec<String>,
    ) -> Result<crate::ontology::ResolveResponse, GrpcClientError> {
        let request = crate::ontology::ResolveRequest {
            ontology_name: ontology_name.to_string(),
            terms,
        };
        let response = self.client.resolve(request).await?;
        Ok(response.into_inner())
    }

    /// 추론 실행
    pub async fn infer(
        &mut self,
        ontology_name: &str,
        node_labels: Vec<String>,
        edge_types: Vec<String>,
    ) -> Result<crate::ontology::InferResponse, GrpcClientError> {
        let request = crate::ontology::InferRequest {
            ontology_name: ontology_name.to_string(),
            node_labels,
            edge_types,
            config: None,
        };
        let response = self.client.infer(request).await?;
        Ok(response.into_inner())
    }

    /// 온톨로지 가져오기 (스트리밍)
    pub async fn import_ontology(
        &mut self,
        chunks: impl futures::Stream<Item = crate::ontology::ImportChunk> + Send + 'static,
    ) -> Result<crate::ontology::ImportResponse, GrpcClientError> {
        let response = self.client.import_ontology(chunks).await?;
        Ok(response.into_inner())
    }

    /// 온톨로지 내보내기 (스트리밍)
    pub async fn export_ontology(
        &mut self,
        name: &str,
        format: &str,
    ) -> Result<tonic::Streaming<crate::ontology::ExportChunk>, GrpcClientError> {
        let request = crate::ontology::ExportRequest {
            name: name.to_string(),
            format: format.to_string(),
        };
        let response = self.client.export_ontology(request).await?;
        Ok(response.into_inner())
    }

    /// 그래프 → Cypher 변환
    pub async fn graph2cypher(
        &mut self,
        nodes: Vec<crate::ontology::NodeData>,
        edges: Vec<crate::ontology::EdgeData>,
    ) -> Result<crate::ontology::Graph2CypherResponse, GrpcClientError> {
        let request = crate::ontology::Graph2CypherRequest {
            nodes,
            edges,
            options: None,
        };
        let response = self.client.graph2_cypher(request).await?;
        Ok(response.into_inner())
    }

    /// Cypher → 그래프 변환
    pub async fn cypher2graph(
        &mut self,
        cypher: &str,
    ) -> Result<crate::ontology::Cypher2GraphResponse, GrpcClientError> {
        let request = crate::ontology::Cypher2GraphRequest {
            cypher: cypher.to_string(),
            options: Some(crate::ontology::Cypher2GraphOptions {
                start_node_id: 1,
                start_edge_id: 1,
                strict_mode: true,
            }),
        };
        let response = self.client.cypher2_graph(request).await?;
        Ok(response.into_inner())
    }

    /// 온톨로지 비교
    pub async fn diff_ontologies(
        &mut self,
        base_name: &str,
        other_name: &str,
    ) -> Result<crate::ontology::DiffResponse, GrpcClientError> {
        let request = crate::ontology::DiffRequest {
            base_name: base_name.to_string(),
            other_name: other_name.to_string(),
        };
        let response = self.client.diff_ontologies(request).await?;
        Ok(response.into_inner())
    }

    /// 온톨로지 병합
    pub async fn merge_ontologies(
        &mut self,
        base_name: &str,
        other_name: &str,
        result_name: &str,
        strategy: &str,
    ) -> Result<crate::ontology::MergeResponse, GrpcClientError> {
        let options = Some(crate::ontology::MergeOptions {
            strategy: strategy.to_string(),
            merge_metadata: true,
            merge_prefixes: true,
        });
        let request = crate::ontology::MergeRequest {
            base_name: base_name.to_string(),
            other_name: other_name.to_string(),
            result_name: result_name.to_string(),
            options,
        };
        let response = self.client.merge_ontologies(request).await?;
        Ok(response.into_inner())
    }
}
