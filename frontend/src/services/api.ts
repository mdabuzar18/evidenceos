import {
  HealthResponse,
  DatasetItem,
  DatasetPreviewData,
  DomainLookupRequest,
  DomainReputationResponse,
  ProviderStatusResponse,
  DomainHistoryResponse,
} from '../types';

const API_BASE = '/api/v1';

async function request<T>(endpoint: string, options?: RequestInit): Promise<T> {
  const url = `${API_BASE}${endpoint}`;
  try {
    const isFormData = options?.body instanceof FormData;
    const headers: Record<string, string> = {};

    if (!isFormData) {
      headers['Content-Type'] = 'application/json';
    }

    const response = await fetch(url, {
      ...options,
      headers: {
        ...headers,
        ...options?.headers,
      },
    });

    if (!response.ok) {
      let errorMsg = `HTTP Error ${response.status}: ${response.statusText}`;
      try {
        const errJson = await response.json();
        if (errJson.detail) {
          errorMsg = typeof errJson.detail === 'string' ? errJson.detail : JSON.stringify(errJson.detail);
        }
      } catch {
        // Fallback
      }
      throw new Error(errorMsg);
    }

    return await response.json();
  } catch (err: any) {
    console.error(`API Request to ${url} failed:`, err);
    throw err;
  }
}

export const api = {
  // Health
  getHealth: () => request<HealthResponse>('/health'),

  // Datasets
  getDatasets: () => request<DatasetItem[]>('/datasets'),
  getDataset: (id: string) => request<DatasetItem>(`/datasets/${id}`),
  getDatasetPreview: (id: string, limit: number = 20) =>
    request<DatasetPreviewData>(`/datasets/${id}/preview?limit=${limit}`),
  loadSampleDataset: (sampleType: 'cicids2017' | 'unsw_nb15') =>
    request<DatasetItem>('/datasets/load-sample', {
      method: 'POST',
      body: JSON.stringify({ sample_type: sampleType }),
    }),
  uploadDataset: (file: File, datasetName?: string) => {
    const formData = new FormData();
    formData.append('file', file);
    if (datasetName) {
      formData.append('dataset_name', datasetName);
    }
    return request<DatasetItem>('/datasets/upload', {
      method: 'POST',
      body: formData,
    });
  },
  updateTargetColumn: (id: string, targetColumn: string) =>
    request<DatasetItem>(`/datasets/${id}/target`, {
      method: 'PUT',
      body: JSON.stringify({ target_column: targetColumn }),
    }),
  deleteDataset: (id: string) =>
    request<{ dataset_id: string; message: string; success: boolean }>(`/datasets/${id}`, {
      method: 'DELETE',
    }),

  // URL Threat Intelligence (Google Safe Browsing API v5)
  lookupDomain: (data: DomainLookupRequest) =>
    request<DomainReputationResponse>('/domains/lookup', {
      method: 'POST',
      body: JSON.stringify(data),
    }),
  getDomainReputation: (domain: string) =>
    request<DomainReputationResponse>(`/domains/${encodeURIComponent(domain)}`),
  getDomainStatus: () =>
    request<ProviderStatusResponse>('/domains/status'),
  testDomainConnectivity: () =>
    request<{ connectivity_tested: boolean; status: string; http_status?: number; message?: string }>('/domains/connectivity'),
  getDomainHistory: (limit: number = 50) =>
    request<DomainHistoryResponse>(`/domains/history?limit=${limit}`),
  getInvestigationDomains: (investigationId: string) =>
    request<DomainReputationResponse[]>(`/domains/investigation/${investigationId}`),
};
