export type Classification = 'low-risk' | 'suspicious' | 'high-risk' | 'inconclusive';

export interface UserProfile {
  _id: string;
  name: string;
  email: string;
  role: 'user' | 'admin';
  organization: string;
  avatarUrl?: string | null;
  theme?: 'dark' | 'light';
  emailConfirmed?: boolean;
  notificationPreferences: {
    highRiskAlerts: boolean;
    scanCompletions: boolean;
    reportUpdates: boolean;
    labMilestones: boolean;
  };
  createdAt: string;
}

export interface ScanIndicator {
  id: string;
  label: string;
  category: string;
  severity: 'info' | 'low' | 'medium' | 'high';
  detail: string;
}

export interface ShapContributionItem {
  feature: string;
  value: number;
  shapValue: number;
  importance: number;
  direction: 'risk' | 'safe';
  description: string;
}

export interface HybridContributions {
  ml: {
    status: 'connected' | 'local-fallback' | 'unavailable';
    engine: 'python-fastapi' | 'typescript-native-ml';
    modelUsed: string;
    probability: number;
    confidence: number;
    weight: number;
    weightedPoints: number;
    detail: string;
  };
  reputation: {
    status: 'verified' | 'unavailable' | 'inconclusive' | 'rate-limited';
    provider: string;
    maliciousCount: number;
    suspiciousCount: number;
    weight: number;
    weightedPoints: number;
    detail: string;
  };
  heuristics: {
    status: 'active';
    heuristicScore: number;
    brandStatus: string;
    weight: number;
    weightedPoints: number;
    detail: string;
  };
}

export interface UrlScanResult {
  _id?: string;
  url: string;
  hostname: string;
  rootDomain: string;
  scanMode: 'standard' | 'ecommerce' | 'quick' | 'qr' | 'message';
  riskScore: number;
  classification: Classification;
  indicators: ScanIndicator[];
  mlPrediction: {
    modelVersion: string;
    runtimeEngine?: 'python-fastapi' | 'typescript-native-ml';
    serviceStatus?: 'connected' | 'unavailable' | 'unconfigured';
    serviceNote?: string;
    selectedModel?: 'randomForest' | 'logisticRegression' | 'gradientBoosting';
    randomForestProbability: number;
    logisticRegressionProbability: number;
    gradientBoostingProbability?: number;
    phishingProbability?: number;
    confidence?: number;
    prediction: string;
    executionTimeMs?: number;
    topFeatures: Array<{ feature: string; value: number; importance: number }>;
    shapContributions?: ShapContributionItem[];
    suspiciousComponents?: Array<{ component: string; value: string; reason: string }>;
  };
  brandImpersonation: {
    suspectedBrand: string | null;
    officialDomain: string | null;
    similarityScore: number;
    status: 'none' | 'suspected' | 'high-similarity';
    differences: string[];
  };
  reputation: {
    provider: string;
    status: 'verified' | 'unavailable' | 'inconclusive' | 'rate-limited';
    maliciousCount: number;
    suspiciousCount: number;
    harmlessCount: number;
    registrar?: string;
    createdDate?: string;
    checkedAt: string;
    note: string;
  };
  explanation: {
    summary: string;
    techniques: string[];
    recommendations: string[];
    source: 'gemini' | 'rule-based';
    hybridContributions?: HybridContributions;
  };
  threatCategories: string[];
  createdAt?: string;
}

export interface NotificationItem {
  _id: string;
  title: string;
  message: string;
  type: 'high-risk-url' | 'scan-completed' | 'report-status' | 'lab-completed' | 'account-security';
  severity: 'info' | 'low' | 'medium' | 'high';
  read: boolean;
  relatedId?: string;
  createdAt: string;
}

export interface ThreatReportItem {
  _id: string;
  userId: string;
  reporterEmail: string;
  url: string;
  normalizedDomain: string;
  category: string;
  severity: 'low' | 'medium' | 'high' | 'critical';
  description: string;
  evidenceNote?: string;
  status: 'submitted' | 'under-review' | 'verified' | 'dismissed';
  adminNotes?: string;
  reviewedBy?: string;
  duplicateCount: number;
  createdAt: string;
  updatedAt: string;
}

export interface SingleModelEval {
  accuracy: number;
  precision: number;
  recall: number;
  f1Score: number;
  rocAuc?: number;
  falsePositiveRate: number;
  falseNegativeRate?: number;
  confusionMatrix: { tn: number; fp: number; fn: number; tp: number };
}

export interface ModelMetricsReport {
  modelVersion: string;
  trainedAt: string;
  runtimeEngine: 'python-fastapi' | 'typescript-native-ml';
  mlServiceStatus?: 'connected' | 'unavailable' | 'unconfigured';
  mlServiceNote?: string;
  selectedModel?: 'randomForest' | 'logisticRegression' | 'gradientBoosting';
  featureCount?: number;
  dataset: {
    name: string;
    totalSamples: number;
    duplicatesRemoved?: number;
    trainSamples: number;
    testSamples: number;
    uniqueDomains: number;
    domainOverlapCount: number;
    splitMethod: string;
  };
  models: {
    randomForest: SingleModelEval;
    logisticRegression: SingleModelEval;
    gradientBoosting?: SingleModelEval;
  };
  featureImportance: Array<{ feature: string; importance: number; description?: string }>;
  limitations: string[];
}
