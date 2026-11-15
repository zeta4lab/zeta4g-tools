//! Cluster Service Client
//!
//! 클러스터 관리 서비스 클라이언트 (HA+)

use super::config::GrpcClientError;

define_grpc_client!(
    /// Cluster 서비스 클라이언트
    ClusterClient,
    crate::cluster::cluster_service_client::ClusterServiceClient<super::AuthenticatedChannel>
);

impl ClusterClient {
    impl_empty_rpc_field!(
        /// 노드 목록 조회
        list_nodes -> Vec<crate::cluster::NodeInfo>,
        list_nodes,
        crate::cluster::Empty,
        nodes
    );

    impl_empty_rpc!(
        /// 클러스터 헬스 조회
        get_health -> crate::cluster::ClusterHealthResponse,
        get_cluster_health,
        crate::cluster::Empty
    );

    impl_empty_rpc!(
        /// Raft 상태 조회
        get_raft_status -> crate::cluster::RaftStatusResponse,
        get_raft_status,
        crate::cluster::Empty
    );

    /// 클러스터 상태 조회
    pub async fn get_status(
        &mut self,
        detailed: bool,
    ) -> Result<crate::cluster::ClusterStatusResponse, GrpcClientError> {
        let request = crate::cluster::ClusterStatusRequest {
            detailed,
            include_metrics: detailed,
        };
        let request = self.authenticated_request(request)?;
        let response = self.client.get_cluster_status(request).await?;
        Ok(response.into_inner())
    }

    /// Canonical membership 조회.
    pub async fn get_membership(
        &mut self,
    ) -> Result<crate::cluster::MembershipStatusResponse, GrpcClientError> {
        let request = self.authenticated_request(crate::cluster::Empty {})?;
        let response = self.client.get_membership(request).await?;
        Ok(response.into_inner())
    }

    /// learner 추가.
    pub async fn add_learner(
        &mut self,
        metadata: crate::cluster::MembershipMutationMetadata,
        node_id: &str,
        raft_address: &str,
        grpc_address: &str,
    ) -> Result<crate::cluster::MembershipChangeResponse, GrpcClientError> {
        let request = crate::cluster::AddLearnerRequest {
            metadata: Some(metadata),
            node_id: node_id.to_string(),
            raft_address: raft_address.to_string(),
            grpc_address: grpc_address.to_string(),
        };
        let request = self.authenticated_request(request)?;
        let response = self.client.add_learner(request).await?;
        Ok(response.into_inner())
    }

    /// learner 승격.
    pub async fn promote_learner(
        &mut self,
        metadata: crate::cluster::MembershipMutationMetadata,
        node_id: &str,
    ) -> Result<crate::cluster::MembershipChangeResponse, GrpcClientError> {
        let request = self.authenticated_request(crate::cluster::MembershipNodeRequest {
            metadata: Some(metadata),
            node_id: node_id.to_string(),
        })?;
        let response = self.client.promote_learner(request).await?;
        Ok(response.into_inner())
    }

    /// 멤버 제거.
    pub async fn remove_member(
        &mut self,
        metadata: crate::cluster::MembershipMutationMetadata,
        node_id: &str,
        force: bool,
        force_evidence: Option<crate::cluster::ForceRemovalEvidence>,
    ) -> Result<crate::cluster::MembershipChangeResponse, GrpcClientError> {
        let request = crate::cluster::RemoveMemberRequest {
            metadata: Some(metadata),
            node_id: node_id.to_string(),
            force,
            force_evidence,
        };
        let request = self.authenticated_request(request)?;
        let response = self.client.remove_member(request).await?;
        Ok(response.into_inner())
    }

    /// 리더 이전.
    pub async fn transfer_leadership(
        &mut self,
        metadata: crate::cluster::MembershipMutationMetadata,
        target_node_id: &str,
    ) -> Result<crate::cluster::MembershipChangeResponse, GrpcClientError> {
        let request = self.authenticated_request(crate::cluster::TransferLeadershipRequest {
            metadata: Some(metadata),
            target_node_id: target_node_id.to_string(),
        })?;
        let response = self.client.transfer_leadership(request).await?;
        Ok(response.into_inner())
    }

    /// durable membership change 조회.
    pub async fn get_membership_change(
        &mut self,
        change_id: &str,
    ) -> Result<crate::cluster::MembershipChangeResponse, GrpcClientError> {
        let request = self.authenticated_request(crate::cluster::MembershipChangeQuery {
            change_id: change_id.to_string(),
        })?;
        let response = self.client.get_membership_change(request).await?;
        Ok(response.into_inner())
    }

    /// 리밸런싱 시작 (스트리밍)
    pub async fn rebalance(
        &mut self,
        strategy: &str,
        dry_run: bool,
        max_concurrent_moves: u32,
    ) -> Result<tonic::Streaming<crate::cluster::RebalanceProgress>, GrpcClientError> {
        let request = crate::cluster::RebalanceRequest {
            strategy: strategy.to_string(),
            dry_run,
            max_concurrent_moves,
            target_shard_count: None,
        };
        let request = self.authenticated_request(request)?;
        let response = self.client.rebalance(request).await?;
        Ok(response.into_inner())
    }
}
