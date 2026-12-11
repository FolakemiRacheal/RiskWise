export type ThreatType =
  | 'Phishing'
  | 'Malware'
  | 'Credential Harvester'
  | 'Typosquatting'
  | 'C2 / Botnet'
  | 'Cryptojacking'
  | 'Dropper / Payload';

export type ThreatSeverity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';

export type MatchType =
  | 'exact_domain'
  | 'domain_suffix'
  | 'url_pattern'
  | 'ip_address'
  | 'sha256_hash';

export type ScanVerdict = 'SAFE' | 'SUSPICIOUS' | 'MALICIOUS';

export type ActionTaken = 'ALLOWED' | 'WARNED' | 'BLOCKED' | 'OVERRIDDEN';

export type ClientSource =
  | 'browser_extension'
  | 'web_sandbox'
  | 'manual_scanner'
  | 'api_client';

export interface ThreatSignature {
  id: number;
  indicator: string;
  match_type: MatchType;
  threat_type: ThreatType;
  severity: ThreatSeverity;
  source_feed: string;
  description: string;
  sha256_hash: string | null;
  is_active: boolean;
  hit_count: number;
  created_at: string;
}

export interface HeuristicFlag {
  code: string;
  label: string;
  severity: ThreatSeverity;
  points: number;
  detail: string;
}

export interface MatchedThreatInfo {
  id: number;
  indicator: string;
  match_type: MatchType;
  threat_type: ThreatType;
  severity: ThreatSeverity;
  source_feed: string;
  description: string;
}

export interface ClickedLinkRecord {
  id: number;
  url: string;
  normalized_url: string;
  domain: string;
  sha256_url: string;
  source_page_url: string;
  anchor_text: string;
  client_source: ClientSource;
  verdict: ScanVerdict;
  risk_score: number;
  action_taken: ActionTaken;
  matched_threats: MatchedThreatInfo[];
  heuristic_flags: HeuristicFlag[];
  scan_duration_ms: number;
  clicked_at: string;
}

export interface SecurityAlert {
  id: number;
  clicked_link_id: number;
  url: string;
  domain: string;
  severity: ThreatSeverity;
  verdict: ScanVerdict;
  risk_score: number;
  title: string;
  message: string;
  threat_type: string;
  acknowledged: boolean;
  acknowledged_at: string | null;
  created_at: string;
}

export interface DashboardStats {
  total_links_scanned: number;
  malicious_blocked: number;
  suspicious_warned: number;
  safe_allowed: number;
  active_threat_signatures: number;
  unacknowledged_alerts: number;
  avg_scan_duration_ms: number;
  protection_enabled: boolean;
  auto_block_malicious: boolean;
  extension_token: string;
  recent_hourly_counts: Array<{
    hour: string;
    safe: number;
    suspicious: number;
    malicious: number;
  }>;
}

export interface ScanRequestPayload {
  url: string;
  source_page_url?: string;
  anchor_text?: string;
  client_source?: ClientSource;
  dry_run?: boolean;
}

export interface ScanResponsePayload {
  record: ClickedLinkRecord;
  alert: SecurityAlert | null;
  should_block: boolean;
  should_notify: boolean;
}
