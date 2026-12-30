// Production money-only & read-only subscription contracts for Token Matrix Orca Wallet Plugin.
// Strictly excludes token counts across API payloads, storage, and UI state.

export type AuthStatus = "signed_out" | "signed_in";
export type AuthFlowState = "idle" | "waiting";
export type BalanceLevel = "normal" | "low" | "critical";
export type SubscriptionStatus =
  | "active"
  | "expiring"
  | "capped"
  | "exhausted"
  | "expired"
  | "revoking"
  | "revoked"
  | "suspended";

export interface SubscriptionWindow {
  window: string;
  label: string;
  remainingPct: number;
  resetAt: string | null;
  capped?: boolean;
}

export interface SubscriptionFamilyCap {
  family: string;
  label: string;
  color?: string;
  remainingPct: number;
  capPct?: number;
  window?: string;
  resetAt: string | null;
  capped?: boolean;
}

export interface WalletSubscription {
  active: boolean;
  planCode?: string;
  planName: string;
  status: SubscriptionStatus;
  expiresAt: string | null;
  daysLeft: number | null;
  remainingPct: number;
  primaryWindow: SubscriptionWindow | null;
  windows: SubscriptionWindow[];
  familyCaps: SubscriptionFamilyCap[];
  fallbackToPayg: boolean;
  manageUrl: string;
}

export interface AccountIdentity {
  nickname: string;
  maskedEmail: string;
}

export interface ModelShare {
  id: string;
  name: string;
  family: string;
  spentYuan: number;
  sharePct: number;
  color: string;
}

export interface UpdateNotice {
  version: string;
  summary: string;
  downloadUrl?: string;
  bundleUrl?: string;
  bundleUrls?: string[];
  bundleSha256?: string;
  bundleSize?: number;
  signatureKeyId?: string;
  signature?: string;
  minOrca?: string;
  requiresReconsent?: boolean;
}

export interface RemoteConfig {
  version: string;
  labels: {
    statusPrefix: string;
    balanceTitle: string;
    rechargeCta: string;
    todayLabel: string;
    monthLabel: string;
    modelsTitle: string;
    modelsMoreLabel: string;
  };
  links: {
    walletUrl: string;
    usageUrl: string;
  };
  models: {
    enabled: boolean;
  };
  invite: {
    enabled: boolean;
    title: string;
    desc: string;
    perks: string[];
    copyLinkLabel: string;
    inviteUrl: string;
  };
  policy: {
    summaryPollSec: number;
    overviewCacheSec: number;
    lowBalanceYuan: number;
    criticalBalanceYuan: number;
  };
  update: UpdateNotice | null;
}

export interface WalletSummary {
  pluginVersion: string;
  apiOrigin: string;
  authStatus: AuthStatus;
  authFlow: AuthFlowState;
  authUrl: string | null;
  authCodeUrl?: string | null;
  account: AccountIdentity;
  balanceYuan: number;
  todayYuan: number;
  monthYuan: number;
  dailyAvgYuan: number;
  estDays: number;
  level: BalanceLevel;
  subscription: WalletSubscription | null;
  models: ModelShare[];
  config: RemoteConfig;
  masked: boolean;
  refreshing: boolean;
  updatingPlugin: boolean;
  updateVisible: boolean;
  justUpdatedVersion?: string | null;
  updateBlockedReason?: string | null;
  lastError: string | null;
}

export interface StartAuthResult {
  ok: boolean;
  authorizeUrl?: string;
  error?: string;
}

export interface CompleteCodeResult {
  ok: boolean;
  error?: string;
}

export interface ApplyUpdateResult {
  ok: boolean;
  status?:
    | "applying"
    | "updated"
    | "reconsent_required"
    | "orca_upgrade_required"
    | "fallback"
    | "error";
  updated?: boolean;
  targetVersion?: string;
  fallbackUrl?: string;
  message?: string;
}

export interface ServerSubscriptionWindow {
  window?: string;
  key?: string;
  id?: string;
  label?: string;
  name?: string;
  remainingPct?: number;
  usedPct?: number;
  resetAt?: string | null;
  resetsAt?: string | null;
  capped?: boolean;
  exhausted?: boolean;
}

export interface ServerSubscriptionFamilyCap {
  family?: string;
  label?: string;
  name?: string;
  remainingPct?: number;
  usedPct?: number;
  capPct?: number;
  limitPct?: number;
  periodPct?: number;
  window?: string;
  resetAt?: string | null;
  resetsAt?: string | null;
  capped?: boolean;
  exhausted?: boolean;
}

export interface ServerSubscriptionSummary {
  active?: boolean;
  planCode?: string;
  planName?: string;
  status?: string;
  expiresAt?: string | null;
  daysLeft?: number | null;
  remainingPct?: number;
  usedPct?: number;
  primaryWindow?: ServerSubscriptionWindow | null;
  fallbackToPayg?: boolean;
  manageUrl?: string | null;
}

export interface ServerSubscriptionOverview extends ServerSubscriptionSummary {
  windows?: ServerSubscriptionWindow[];
  familyCaps?: ServerSubscriptionFamilyCap[];
}

export interface ServerSummaryResponse {
  balanceE4: number;
  balanceYuan: number;
  todayE4: number;
  todayYuan: number;
  level: BalanceLevel;
  statusPrefix: string;
  pollSec: number;
  subscription?: ServerSubscriptionSummary | null;
  updatedAt: string;
}

export interface ServerOverviewModel {
  id: string;
  name: string;
  family: string;
  spentE4: number;
  spentYuan: number;
  sharePct: number;
}

export interface ServerOverviewResponse {
  account: AccountIdentity;
  timezone: string;
  balanceE4: number;
  balanceYuan: number;
  todayE4: number;
  todayYuan: number;
  monthE4: number;
  monthYuan: number;
  dailyAvgE4: number;
  dailyAvgYuan: number;
  estDays: number;
  level: BalanceLevel;
  subscription?: ServerSubscriptionOverview | null;
  models: ServerOverviewModel[];
  config: RemoteConfig;
  updatedAt: string;
}
