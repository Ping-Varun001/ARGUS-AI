import type {
  EventDetail,
  EventQueryParams,
  EventQueryResponse,
  GatewayFileSubmitPayload,
  GatewayHealth,
  GatewaySubmitPayload,
  GatewaySubmitResult,
  PolicyConfig,
  SystemStatus,
} from '../types';

export class ApiError extends Error {
  public status: number;
  public details?: unknown;

  constructor(message: string, status: number, details?: unknown) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.details = details;
  }
}

const getApiBaseUrl = (): string => {
  return import.meta.env.VITE_API_BASE_URL || '';
};

const getAdminApiKey = (): string => {
  return import.meta.env.VITE_ADMIN_API_KEY || 'argus-admin-placeholder-token-5678';
};

const buildHeaders = (): HeadersInit => {
  return {
    'Accept': 'application/json',
    'Content-Type': 'application/json',
    'X-ARGUS-Admin-Key': getAdminApiKey(),
  };
};

export async function fetchEvents(params: EventQueryParams = {}): Promise<EventQueryResponse> {
  const query = new URLSearchParams();

  if (params.limit !== undefined) query.set('limit', String(params.limit));
  if (params.offset !== undefined) query.set('offset', String(params.offset));
  if (params.policy_decision) query.set('policy_decision', params.policy_decision);
  if (params.enforcement_status) query.set('enforcement_status', params.enforcement_status);
  if (params.inspection_status) query.set('inspection_status', params.inspection_status);
  if (params.destination_host) query.set('destination_host', params.destination_host);
  if (params.correlation_id) query.set('correlation_id', params.correlation_id);
  if (params.sort_by) query.set('sort_by', params.sort_by);
  if (params.sort_order) query.set('sort_order', params.sort_order);

  const url = `${getApiBaseUrl()}/api/v1/events?${query.toString()}`;
  const response = await fetch(url, {
    method: 'GET',
    headers: buildHeaders(),
  });

  if (!response.ok) {
    let errorDetail = `Failed to fetch events (HTTP ${response.status})`;
    try {
      const errJson = await response.json();
      errorDetail = errJson.detail || errorDetail;
    } catch {
      // ignore json parse error on non-json error responses
    }
    throw new ApiError(errorDetail, response.status);
  }

  return response.json();
}

export async function fetchEventDetail(eventId: string): Promise<EventDetail> {
  const url = `${getApiBaseUrl()}/api/v1/events/${encodeURIComponent(eventId)}`;
  const response = await fetch(url, {
    method: 'GET',
    headers: buildHeaders(),
  });

  if (!response.ok) {
    let errorDetail = `Failed to fetch event detail (HTTP ${response.status})`;
    try {
      const errJson = await response.json();
      errorDetail = errJson.detail || errorDetail;
    } catch {
      // ignore json parse error
    }
    throw new ApiError(errorDetail, response.status);
  }

  return response.json();
}

export async function fetchPolicyConfig(): Promise<PolicyConfig> {
  const url = `${getApiBaseUrl()}/api/v1/policy`;
  const response = await fetch(url, {
    method: 'GET',
    headers: buildHeaders(),
  });

  if (!response.ok) {
    let errorDetail = `Failed to fetch policy configuration (HTTP ${response.status})`;
    try {
      const errJson = await response.json();
      errorDetail = errJson.detail || errorDetail;
    } catch {
      // ignore
    }
    throw new ApiError(errorDetail, response.status);
  }

  return response.json();
}

export async function fetchSystemStatus(): Promise<SystemStatus> {
  const url = `${getApiBaseUrl()}/api/v1/admin/status`;
  const response = await fetch(url, {
    method: 'GET',
    headers: buildHeaders(),
  });

  if (!response.ok) {
    let errorDetail = `Failed to fetch system status (HTTP ${response.status})`;
    try {
      const errJson = await response.json();
      errorDetail = errJson.detail || errorDetail;
    } catch {
      // ignore
    }
    throw new ApiError(errorDetail, response.status);
  }

  return response.json();
}

async function parseJsonOrThrow<T>(response: Response, fallbackMessage: string): Promise<T> {
  if (!response.ok) {
    let errorDetail = `${fallbackMessage} (HTTP ${response.status})`;
    try {
      const errJson = await response.json();
      errorDetail = errJson.detail || errorDetail;
    } catch {
      // ignore non-JSON error responses
    }
    throw new ApiError(errorDetail, response.status);
  }
  return response.json();
}

export async function fetchGatewayHealth(): Promise<GatewayHealth> {
  const response = await fetch(`${getApiBaseUrl()}/api/v1/gateway/health`, {
    method: 'GET',
    headers: { Accept: 'application/json' },
  });
  return parseJsonOrThrow<GatewayHealth>(response, 'Failed to check gateway health');
}

export async function submitGatewayActivity(
  payload: GatewaySubmitPayload
): Promise<GatewaySubmitResult> {
  const response = await fetch(`${getApiBaseUrl()}/api/v1/gateway/submit`, {
    method: 'POST',
    headers: {
      Accept: 'application/json',
      'Content-Type': 'application/json',
    },
    body: JSON.stringify(payload),
  });
  return parseJsonOrThrow<GatewaySubmitResult>(response, 'Gateway submission failed');
}

export async function submitGatewayFile(
  payload: GatewayFileSubmitPayload
): Promise<GatewaySubmitResult> {
  const response = await fetch(`${getApiBaseUrl()}/api/v1/gateway/submit-file`, {
    method: 'POST',
    headers: {
      Accept: 'application/json',
      'Content-Type': 'application/json',
    },
    body: JSON.stringify(payload),
  });
  return parseJsonOrThrow<GatewaySubmitResult>(response, 'Gateway file upload failed');
}
