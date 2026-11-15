//! Computing Service Client
//!
//! 분산 컴퓨팅 관리 서비스 클라이언트 (GX)

use super::config::GrpcClientError;

define_grpc_client!(
    /// Computing 서비스 클라이언트 (GX Edition)
    ComputingClient,
    crate::computing::computing_service_client::ComputingServiceClient<super::AuthenticatedChannel>
);

impl ComputingClient {
    /// 상태 조회
    pub async fn get_status(
        &mut self,
    ) -> Result<crate::computing::ComputingStatusResponse, GrpcClientError> {
        let request = self.authenticated_request(crate::computing::StatusRequest {})?;
        let response = self.client.get_status(request).await?;
        Ok(response.into_inner())
    }

    /// 헬스체크
    pub async fn get_health(
        &mut self,
    ) -> Result<crate::computing::ComputingHealthResponse, GrpcClientError> {
        let request = self.authenticated_request(crate::computing::StatusRequest {})?;
        let response = self.client.get_health(request).await?;
        Ok(response.into_inner())
    }

    /// 작업 목록 조회
    pub async fn list_jobs(
        &mut self,
        status_filter: &str,
        limit: u32,
        offset: u32,
    ) -> Result<crate::computing::ListJobsResponse, GrpcClientError> {
        let request = crate::computing::ListJobsRequest {
            status_filter: status_filter.to_string(),
            limit,
            offset,
        };
        let request = self.authenticated_request(request)?;
        let response = self.client.list_jobs(request).await?;
        Ok(response.into_inner())
    }

    /// 작업 상태 조회
    pub async fn get_job(
        &mut self,
        job_id: &str,
    ) -> Result<crate::computing::JobStatusResponse, GrpcClientError> {
        let request = crate::computing::GetJobRequest {
            job_id: job_id.to_string(),
        };
        let request = self.authenticated_request(request)?;
        let response = self.client.get_job(request).await?;
        Ok(response.into_inner())
    }

    /// 작업 취소
    pub async fn cancel_job(
        &mut self,
        job_id: &str,
    ) -> Result<crate::computing::StatusResponse, GrpcClientError> {
        let request = crate::computing::CancelJobRequest {
            job_id: job_id.to_string(),
        };
        let request = self.authenticated_request(request)?;
        let response = self.client.cancel_job(request).await?;
        Ok(response.into_inner())
    }

    /// Enable or disable process-local job admission during GX scale-in.
    pub async fn set_drain_mode(
        &mut self,
        draining: bool,
    ) -> Result<crate::computing::StatusResponse, GrpcClientError> {
        let request = crate::computing::DrainModeRequest { draining };
        let request = self.authenticated_request(request)?;
        let response = self.client.set_drain_mode(request).await?;
        Ok(response.into_inner())
    }

    /// Pregel 작업 제출
    pub async fn submit_pregel(
        &mut self,
        algorithm: &str,
        parameters: std::collections::HashMap<String, String>,
        max_supersteps: Option<u32>,
    ) -> Result<crate::computing::PregelSubmitResponse, GrpcClientError> {
        let request = crate::computing::PregelSubmitRequest {
            algorithm: algorithm.to_string(),
            parameters,
            max_supersteps,
        };
        let request = self.authenticated_request(request)?;
        let response = self.client.submit_pregel_job(request).await?;
        Ok(response.into_inner())
    }

    /// 워커 목록 조회
    pub async fn list_workers(
        &mut self,
    ) -> Result<crate::computing::ListWorkersResponse, GrpcClientError> {
        let request = self.authenticated_request(crate::computing::ListWorkersRequest {})?;
        let response = self.client.list_workers(request).await?;
        Ok(response.into_inner())
    }

    /// 알고리즘 목록 조회
    pub async fn list_algorithms(
        &mut self,
    ) -> Result<crate::computing::ListAlgorithmsResponse, GrpcClientError> {
        let request = self.authenticated_request(crate::computing::ListAlgorithmsRequest {})?;
        let response = self.client.list_algorithms(request).await?;
        Ok(response.into_inner())
    }
}
