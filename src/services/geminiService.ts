import type {
  BatchPredictionResult,
  DatasetStats,
  TrafficPredictionResult,
  TrainingMetrics,
} from "../types";

// Held strictly in JS memory (never persisted in localStorage/sessionStorage)
let memorySessionToken: string | null = null;

export function setSessionToken(token: string | null) {
  memorySessionToken = token;
}

export function getSessionToken(): string | null {
  return memorySessionToken;
}

export interface AuthAccountResponse {
  token: string;
  user: {
    uid: string;
    username: string;
  };
}

export async function registerAccount(
  username: string,
  password: string
): Promise<AuthAccountResponse> {
  const res = await fetch("/api/auth/register", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ username, password }),
  });
  const payload = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(
      typeof payload?.error === "string"
        ? payload.error
        : "Failed to create account."
    );
  }
  setSessionToken(payload.token);
  return payload as AuthAccountResponse;
}

export async function loginAccount(
  username: string,
  password: string
): Promise<AuthAccountResponse> {
  const res = await fetch("/api/auth/login", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ username, password }),
  });
  const payload = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(
      typeof payload?.error === "string"
        ? payload.error
        : "Invalid username or password."
    );
  }
  setSessionToken(payload.token);
  return payload as AuthAccountResponse;
}

export async function authFetch(
  input: string,
  init: RequestInit = {}
): Promise<Response> {
  if (!memorySessionToken) {
    throw new Error("Please sign in to access this feature.");
  }

  const headers = new Headers(init.headers);
  headers.set("Authorization", `Bearer ${memorySessionToken}`);
  if (init.body && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }

  return fetch(input, { ...init, headers });
}

async function postGemini<T>(
  endpoint: string,
  body: Record<string, unknown>
): Promise<T> {
  const response = await authFetch(endpoint, {
    method: "POST",
    body: JSON.stringify(body),
  });

  const payload = await response.json().catch(() => ({}));
  if (!response.ok) {
    const message =
      typeof payload?.error === "string"
        ? payload.error
        : `Request failed with status ${response.status}`;
    throw new Error(message);
  }

  return payload as T;
}

export const analyzeDataset = async (csvSnippet: string) => {
  return postGemini<DatasetStats>("/api/gemini/analyze-dataset", {
    csvSnippet,
  });
};

export const simulateTraining = async (datasetSummary: string) => {
  return postGemini<TrainingMetrics>("/api/gemini/simulate-training", {
    datasetSummary,
  });
};

export const predictTraffic = async (trafficData: string) => {
  return postGemini<TrafficPredictionResult>("/api/gemini/predict-traffic", {
    trafficData,
  });
};

export const predictBatchTraffic = async (lines: string[]) => {
  return postGemini<{ results: BatchPredictionResult[] }>(
    "/api/gemini/predict-batch",
    { lines }
  );
};
