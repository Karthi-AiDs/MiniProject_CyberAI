export const DETERMINISTIC_RULES = [
  { id: 'DET-001', ruleClass: 'UnauthorizedAccessRule', category: 'UNAUTHORIZED_ACCESS' },
  { id: 'DET-002', ruleClass: 'PermissionViolationRule', category: 'PERMISSION_VIOLATION' },
  { id: 'DET-003', ruleClass: 'UnexpectedToolRule', category: 'UNEXPECTED_TOOL' },
  { id: 'DET-004', ruleClass: 'SensitiveResourceRule', category: 'SENSITIVE_RESOURCE' },
  { id: 'DET-005', ruleClass: 'PrivilegedOperationRule', category: 'PRIVILEGED_OPERATION' },
  { id: 'DET-006', ruleClass: 'FrequencySpikeRule', category: 'FREQUENCY_SPIKE' },
  { id: 'DET-007', ruleClass: 'TargetScanningRule', category: 'TARGET_SCANNING' },
  { id: 'DET-008', ruleClass: 'BehaviorDeviationRule', category: 'BEHAVIOR_DEVIATION' },
  { id: 'DET-009', ruleClass: 'SuspiciousRelationshipRule', category: 'SUSPICIOUS_RELATIONSHIP' },
];

export const ANOMALY_RULE = {
  id: 'DET-ANOMALY',
  ruleClass: 'BehavioralAnomalyDetector',
  category: 'BEHAVIOR_DEVIATION',
  detector: 'IsolationForest',
};

export const ROUTES = [
  { id: 'overview', label: 'Overview' },
  { id: 'scenario-lab', label: 'Scenario Lab' },
  { id: 'propagation-graph', label: 'Propagation Graph' },
  { id: 'hybrid-detection', label: 'Hybrid Detection' },
  { id: 'approval-queue', label: 'Approval Queue' },
  { id: 'audit-trail', label: 'Audit Trail' },
];
