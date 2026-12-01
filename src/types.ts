export interface Report {
  id: number;
  timestamp: string;
  accuracy: number;
  precision: number;
  recall: number;
  f1_score: number;
  attack_count: number;
  normal_count: number;
  gan_samples_generated?: number;
  training_time?: number;
  dataset_name: string;
}

export interface Prediction {
  id: number;
  timestamp: string;
  source_ip: string;
  dest_ip: string;
  protocol: string;
  prediction: 'Normal' | 'Attack';
  confidence: number;
  attack_category?: string;
  severity?: string;
  reason?: string;
}

export interface DatasetStats {
  rowCount: number;
  colCount: number;
  classDistribution: { name: string; value: number }[];
  featureImportance: { name: string; value: number }[];
  summary?: string;
  aiError?: string;
}

export interface SavedDataset extends DatasetStats {
  id: number;
  name: string;
  createdAt: string;
}

export interface TrainingMetrics {
  accuracy: number;
  precision: number;
  recall: number;
  f1_score: number;
  trainingTime: number;
  ganSamplesGenerated: number;
}

export interface OverviewStats {
  totalReports: number;
  totalPredictions: number;
  attackCount: number;
  normalCount: number;
  avgAccuracy: number | null;
  openAlerts: number;
  activeBlocks: number;
  savedDatasets: number;
}

export interface AppSettings {
  confidenceThreshold: number;
  autoSavePredictions: boolean;
  autoCreateAlerts: boolean;
  defaultProtocol: string;
}

export interface IncidentAlert {
  id: number;
  predictionId: number | null;
  title: string;
  sourceIp: string;
  protocol: string;
  attackCategory: string;
  severity: 'Critical' | 'High' | 'Medium' | 'Low';
  status: 'Open' | 'Investigating' | 'Mitigated' | 'Dismissed';
  notes: string;
  createdAt: string;
  updatedAt: string;
}

export interface BlockedIpRule {
  id: number;
  ipAddress: string;
  reason: string;
  severity: 'Critical' | 'High' | 'Medium' | 'Low';
  status: 'active' | 'released';
  createdAt: string;
}

export interface TrafficPredictionResult {
  prediction: 'Attack' | 'Normal';
  confidence: number;
  attackCategory: string;
  severity: 'Critical' | 'High' | 'Medium' | 'Low';
  reason: string;
  protocol: string;
  source_ip: string;
  dest_ip: string;
}

export interface BatchPredictionResult extends TrafficPredictionResult {
  line: string;
}
