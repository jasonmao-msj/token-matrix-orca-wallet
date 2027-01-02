// Shared TypeScript contracts for Orca Wallet One-Click Feedback & Blackbox Diagnostics.
// Strictly aligned with the 4-repo Wire Contract (§1, §3.1, §3.2) and zero-PII redaction policy.

export type FeedbackCategory =
  | "media"
  | "chat"
  | "mcp"
  | "setup"
  | "billing"
  | "network"
  | "orca"
  | "other";

export interface FeedbackIncludeOptions {
  includeEnvConfig: boolean;
  includeMediaNetwork: boolean;
  includeOrcaLogs: boolean;
}

export interface SelfDiagnosisItem {
  code: string;
  severity: "info" | "warn" | "error";
  title: string;
  detail: string;
  actionLabel?: string;
  actionType?: "url" | "open_installer";
  actionUrl?: string;
}

export interface TmMediaAssetMeta {
  count?: number;
  exts?: string[];
  converted?: boolean;
  total_bytes?: number;
  local_err?: string | null;
}

export interface TmMediaBlackboxEvent {
  v?: number;
  ts?: string;
  ver?: string;
  host?: string;
  tool?: string;
  model?: string;
  modality?: string;
  op?: string;
  ok?: boolean;
  stage?: string;
  http_status?: number | null;
  error_class?: string | null;
  error_code?: string | null;
  short_ref?: string | null;
  job_id?: string | null;
  trace_id?: string | null;
  cf_ray?: string | null;
  elapsed_ms?: number | null;
  auto_continue?: number | null;
  asset_meta?: TmMediaAssetMeta | null;
  download_host?: string | null;
}

export type ProbeIpClass = "public" | "fake_ip" | "loopback" | "private" | "unresolved";

export interface NetworkProbeResult {
  host: string;
  dnsIps: string[];
  ipClass: ProbeIpClass;
  dnsMs: number | null;
  dnsError: string | null;
  tlsOk: boolean;
  tlsIssuer: string | null;
  tlsSubject: string | null;
  tlsMs: number | null;
  tlsError: string | null;
  httpsOk: boolean;
  httpsStatus: number | null;
  httpsMs: number | null;
  httpsError: string | null;
  clockSkewMs: number | null;
}

export interface ProxyEnvSummary {
  httpProxy: string | null;
  httpsProxy: string | null;
  allProxy: string | null;
  noProxy: string | null;
  nodeTlsRejectUnauthorized: string | null;
  sslCertFile: string | null;
  hasLocalProxy: boolean;
  localProxyTarget: string | null;
}

export interface LiveClientConfigHealth {
  exists: boolean;
  parseOk: boolean;
  baseUrlHost: string | null;
  hasKey: boolean;
  keyPrefix4: string | null;
  hasProxyManaged: boolean;
  hasStaleProxy15721: boolean;
  hasTmMediaMcp: boolean;
  mcpToolTimeout: string | number | null;
}

export interface CcSwitchSettingsHealth {
  exists: boolean;
  parseOk: boolean;
  hasCustomClaudeDir: boolean;
  hasCustomCodexDir: boolean;
  hasCustomAgyDir: boolean;
  hasCustomGrokDir: boolean;
  currentProviderClaude: string | null;
  currentProviderCodex: string | null;
  currentProviderAgy: string | null;
  currentProviderGrok: string | null;
}

export interface ConfigHealthSummary {
  ccSwitchSettings: CcSwitchSettingsHealth;
  claude: LiveClientConfigHealth;
  codex: LiveClientConfigHealth;
  agy: LiveClientConfigHealth;
  grok: LiveClientConfigHealth;
  tmMediaPath: string | null;
  orcaCliFound: boolean;
  installerDetected?: boolean;
}

export interface OrcaSessionOption {
  orcaSessionId: string;
  agent: string;
  agentLabel: string;
  title: string;
  state: string | null;
  updatedAtMs: number | null;
}

export interface SelectedSessionSnapshot {
  orcaSessionId: string;
  agent: string;
  title: string;
  state: string | null;
  updatedAtMs: number | null;
  entries: Array<{
    kind: string;
    role?: string;
    name?: string;
    state?: string;
    text?: string;
  }>;
}

export interface LocalBlackbox {
  collectedAt: string;
  tmMediaEvents: TmMediaBlackboxEvent[];
  tmMediaSelfCheck: Record<string, unknown> | null;
  setupLogTail: string[];
  setupState: Record<string, unknown> | null;
  configHealth: ConfigHealthSummary | null;
  proxyEnv: ProxyEnvSummary | null;
  networkProbes: NetworkProbeResult[];
  orcaStatus: Record<string, unknown> | null;
  orcaMcpList: Record<string, unknown> | null;
  orcaPluginList: Record<string, unknown> | null;
  orcaWalletLogsTail: string[];
  orcaDaemonErrorsTail: string[];
  orcaMemorySummary: Record<string, unknown> | null;
  crashpadLatestMtime: string | null;
  selectedSession?: SelectedSessionSnapshot | null;
}

export interface FeedbackClientMeta {
  source: "orca_plugin";
  pluginVersion: string;
  orcaVersion: string | null;
  os: string;
  arch: string;
  osRelease: string;
}

export interface FeedbackPayload {
  category: FeedbackCategory;
  description: string;
  clientMeta: FeedbackClientMeta;
  shortRefs: string[];
  localBlackbox: LocalBlackbox;
  selfDiagnosis: SelfDiagnosisItem[];
}

export interface FeedbackCollectResult {
  ok: boolean;
  draftId: string;
  collectedAt: string;
  elapsedMs: number;
  signedIn: boolean;
  apiOrigin: string;
  suggestedCategory: FeedbackCategory;
  extractedShortRefs: string[];
  recentMediaHint: {
    shortRef: string;
    model?: string;
    httpStatus?: number | null;
    errorCode?: string | null;
  } | null;
  recentSessions?: OrcaSessionOption[];
  selfDiagnosis: SelfDiagnosisItem[];
  clientMeta: FeedbackClientMeta;
  fullBlackbox: LocalBlackbox;
  previewBytes: number;
}

export interface StagedAttachmentMeta {
  id: string;
  name: string;
  mimeType: "image/webp" | "image/png" | "image/jpeg";
  sizeBytes: number;
}

export interface StageAttachmentResult {
  ok: boolean;
  attachment?: StagedAttachmentMeta;
  totalCount: number;
  error?: string;
}

export interface RemoveAttachmentResult {
  ok: boolean;
  totalCount: number;
}

export interface FeedbackSubmitResult {
  ok: boolean;
  ticketRef?: string;
  status?: string;
  createdAt?: string;
  selfDiagnosis?: SelfDiagnosisItem[];
  attachedShortRefs?: string[];
  offlineFallbackReady?: boolean;
  unauthenticated?: boolean;
  authExpired?: boolean;
  retryAfterSec?: number;
  error?: string;
  finalPayload?: FeedbackPayload;
  finalPayloadBytes?: number;
}

export interface RecentFeedbackTicket {
  ticketRef: string;
  category: FeedbackCategory | string;
  status: string;
  createdAt: string;
  publicReply?: string | null;
  repliedAt?: string | null;
  shortRefs?: string[];
  descriptionPreview?: string;
}

export interface GetRecentTicketsResult {
  ok: boolean;
  tickets: RecentFeedbackTicket[];
  remoteSynced: boolean;
  error?: string;
}
