import crypto from "node:crypto";
import type {
  FeedbackPayload,
  FeedbackSubmitResult,
  GetRecentTicketsResult,
  RecentFeedbackTicket,
  RemoveAttachmentResult,
  SelfDiagnosisItem,
  StageAttachmentResult,
  StagedAttachmentMeta,
} from "./types";

export const MAX_ATTACHMENTS_PER_DRAFT = 3;
export const MAX_SINGLE_ATTACHMENT_BYTES = 450 * 1024; // 450 KiB (stays well under 1 MiB IPC when base64-encoded)
export const MAX_TOTAL_ATTACHMENTS_BYTES = 1_536 * 1024; // 1.5 MiB
export const ATTACHMENT_TTL_MS = 5 * 60 * 1000; // 5 minutes
export const SUBMIT_TIMEOUT_MS = 20_000;
export const RECENT_TICKETS_TIMEOUT_MS = 10_000;
export const MAX_STORED_TICKETS = 10;
export const STORAGE_FEEDBACK_TICKETS_KEY = "wallet.feedback.tickets.v1";

export interface StagedAttachment extends StagedAttachmentMeta {
  bytes: Uint8Array;
  stagedAtMs: number;
}

const PNG_MAGIC = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a] as const;
const JPEG_MAGIC = [0xff, 0xd8, 0xff] as const;

export function detectImageMimeFromBytes(
  bytes: Uint8Array,
): "image/webp" | "image/png" | "image/jpeg" | null {
  if (bytes.byteLength >= 8) {
    let isPng = true;
    for (let i = 0; i < PNG_MAGIC.length; i++) {
      if (bytes[i] !== PNG_MAGIC[i]) {
        isPng = false;
        break;
      }
    }
    if (isPng) return "image/png";
  }

  if (bytes.byteLength >= 3) {
    if (bytes[0] === JPEG_MAGIC[0] && bytes[1] === JPEG_MAGIC[1] && bytes[2] === JPEG_MAGIC[2]) {
      return "image/jpeg";
    }
  }

  if (bytes.byteLength >= 12) {
    // RIFF....WEBP
    if (
      bytes[0] === 0x52 &&
      bytes[1] === 0x49 &&
      bytes[2] === 0x46 &&
      bytes[3] === 0x46 &&
      bytes[8] === 0x57 &&
      bytes[9] === 0x45 &&
      bytes[10] === 0x42 &&
      bytes[11] === 0x50
    ) {
      return "image/webp";
    }
  }

  return null;
}

function extForMime(mime: "image/webp" | "image/png" | "image/jpeg"): string {
  if (mime === "image/png") return ".png";
  if (mime === "image/jpeg") return ".jpg";
  return ".webp";
}

function sanitizeAttachmentFilename(
  rawName: string,
  mime: "image/webp" | "image/png" | "image/jpeg",
  index: number,
): string {
  const base = (rawName || "")
    .replace(/^.*[\\/]/, "")
    .replace(/\.[A-Za-z0-9]+$/, "")
    .replace(/[^A-Za-z0-9._-]+/g, "_")
    .replace(/^[._-]+|[._-]+$/g, "")
    .slice(0, 40);
  return `${base || `screenshot-${index + 1}`}${extForMime(mime)}`;
}

// In-memory staged attachment store with automatic 5-minute TTL eviction.
// Kept purely in memory so screenshots never linger on disk.
export class AttachmentStagingStore {
  private readonly drafts = new Map<string, { updatedAtMs: number; items: StagedAttachment[] }>();
  private readonly now: () => number;

  constructor(now: () => number = () => Date.now()) {
    this.now = now;
  }

  pruneExpired(): void {
    const cutoff = this.now() - ATTACHMENT_TTL_MS;
    for (const [draftId, bucket] of this.drafts.entries()) {
      bucket.items = bucket.items.filter((item) => item.stagedAtMs >= cutoff);
      if (bucket.items.length === 0 || bucket.updatedAtMs < cutoff) {
        this.drafts.delete(draftId);
      }
    }
  }

  stage(params: {
    draftId: string;
    name?: string;
    base64: string;
  }): StageAttachmentResult {
    this.pruneExpired();
    const draftId = (params.draftId || "").trim();
    if (!draftId) {
      return { ok: false, totalCount: 0, error: "缺少草稿标识，请重新打开反馈页" };
    }

    const bucket = this.drafts.get(draftId) ?? { updatedAtMs: this.now(), items: [] };
    if (bucket.items.length >= MAX_ATTACHMENTS_PER_DRAFT) {
      return {
        ok: false,
        totalCount: bucket.items.length,
        error: `最多只能添加 ${MAX_ATTACHMENTS_PER_DRAFT} 张截图`,
      };
    }

    const rawB64 = (params.base64 || "").trim().replace(/^data:[^;]+;base64,/i, "");
    if (!rawB64 || rawB64.length > Math.ceil((MAX_SINGLE_ATTACHMENT_BYTES * 4) / 3) + 16) {
      return {
        ok: false,
        totalCount: bucket.items.length,
        error: "单张截图不能超过 450 KB",
      };
    }
    if (!/^[A-Za-z0-9+/]+={0,2}$/.test(rawB64)) {
      return {
        ok: false,
        totalCount: bucket.items.length,
        error: "图片数据格式无效",
      };
    }

    const decoded = Buffer.from(rawB64, "base64");
    if (decoded.byteLength === 0 || decoded.byteLength > MAX_SINGLE_ATTACHMENT_BYTES) {
      return {
        ok: false,
        totalCount: bucket.items.length,
        error: "单张截图不能超过 450 KB",
      };
    }

    const existingBytes = bucket.items.reduce((sum, item) => sum + item.sizeBytes, 0);
    if (existingBytes + decoded.byteLength > MAX_TOTAL_ATTACHMENTS_BYTES) {
      return {
        ok: false,
        totalCount: bucket.items.length,
        error: "截图总大小超出限制，请移除部分截图后重试",
      };
    }

    const detectedMime = detectImageMimeFromBytes(decoded);
    if (!detectedMime) {
      return {
        ok: false,
        totalCount: bucket.items.length,
        error: "仅支持 PNG / JPEG / WebP 图片格式",
      };
    }

    const nowMs = this.now();
    const id = `att_${crypto.randomBytes(6).toString("hex")}`;
    const name = sanitizeAttachmentFilename(params.name || "", detectedMime, bucket.items.length);
    const staged: StagedAttachment = {
      id,
      name,
      mimeType: detectedMime,
      sizeBytes: decoded.byteLength,
      bytes: new Uint8Array(decoded),
      stagedAtMs: nowMs,
    };

    bucket.items.push(staged);
    bucket.updatedAtMs = nowMs;
    this.drafts.set(draftId, bucket);

    return {
      ok: true,
      attachment: {
        id: staged.id,
        name: staged.name,
        mimeType: staged.mimeType,
        sizeBytes: staged.sizeBytes,
      },
      totalCount: bucket.items.length,
    };
  }

  remove(draftId: string, attachmentId: string): RemoveAttachmentResult {
    this.pruneExpired();
    const bucket = this.drafts.get((draftId || "").trim());
    if (!bucket) return { ok: true, totalCount: 0 };
    bucket.items = bucket.items.filter((item) => item.id !== attachmentId);
    bucket.updatedAtMs = this.now();
    if (bucket.items.length === 0) {
      this.drafts.delete(draftId);
      return { ok: true, totalCount: 0 };
    }
    return { ok: true, totalCount: bucket.items.length };
  }

  getAttachments(draftId: string): StagedAttachment[] {
    this.pruneExpired();
    const bucket = this.drafts.get((draftId || "").trim());
    return bucket ? bucket.items.slice() : [];
  }

  clearDraft(draftId: string): void {
    this.drafts.delete((draftId || "").trim());
  }

  clearAll(): void {
    this.drafts.clear();
  }
}

// Deterministic RFC 7578 multipart/form-data builder (zero third-party deps).
export function buildMultipartBody(
  payloadJson: string,
  attachments: readonly StagedAttachment[],
): { contentType: string; body: Uint8Array } {
  const boundary = `----TMWalletFeedback${crypto.randomBytes(12).toString("hex")}`;
  const chunks: Uint8Array[] = [];
  const pushStr = (s: string) => chunks.push(Buffer.from(s, "utf8"));

  // Field 1: `payload` (exact UTF-8 bytes matching the user preview)
  pushStr(
    `--${boundary}\r\n` +
      `Content-Disposition: form-data; name="payload"\r\n` +
      `Content-Type: application/json; charset=utf-8\r\n\r\n`,
  );
  pushStr(payloadJson);
  pushStr("\r\n");

  // Field 2..N: `attachments`
  for (const att of attachments) {
    const safeName = att.name.replace(/["\r\n\\]/g, "_");
    pushStr(
      `--${boundary}\r\n` +
        `Content-Disposition: form-data; name="attachments"; filename="${safeName}"\r\n` +
        `Content-Type: ${att.mimeType}\r\n\r\n`,
    );
    chunks.push(att.bytes);
    pushStr("\r\n");
  }

  pushStr(`--${boundary}--\r\n`);
  return {
    contentType: `multipart/form-data; boundary=${boundary}`,
    body: Buffer.concat(chunks),
  };
}

function parseRetryAfterSeconds(headerVal: string | null): number | undefined {
  if (!headerVal || !headerVal.trim()) return undefined;
  const trimmed = headerVal.trim();
  if (/^\d+$/.test(trimmed)) {
    const sec = Number(trimmed);
    return Number.isFinite(sec) && sec > 0 ? sec : undefined;
  }
  const targetMs = Date.parse(trimmed);
  if (Number.isFinite(targetMs)) {
    const delta = Math.ceil((targetMs - Date.now()) / 1000);
    return delta > 0 ? delta : undefined;
  }
  return undefined;
}

export interface FeedbackHttpDeps {
  fetchFn?: typeof fetch;
  trackController?: (ctrl: AbortController) => () => void;
}

export async function submitFeedbackToServer(params: {
  apiOrigin: string;
  accessToken: string;
  pluginVersion: string;
  payload: FeedbackPayload;
  payloadJson: string;
  attachments: readonly StagedAttachment[];
  deps?: FeedbackHttpDeps;
}): Promise<FeedbackSubmitResult> {
  const fetchFn = params.deps?.fetchFn ?? fetch;
  const controller = new AbortController();
  const untrack = params.deps?.trackController?.(controller);
  const timer = setTimeout(() => controller.abort(), SUBMIT_TIMEOUT_MS);

  try {
    const url = `${params.apiOrigin}/api/plugin/feedback`;
    const headers: Record<string, string> = {
      authorization: `Bearer ${params.accessToken}`,
      accept: "application/json",
      "x-tm-plugin-version": params.pluginVersion,
    };

    let body: string | Uint8Array;
    if (params.attachments.length > 0) {
      const mp = buildMultipartBody(params.payloadJson, params.attachments);
      headers["content-type"] = mp.contentType;
      body = mp.body;
    } else {
      headers["content-type"] = "application/json; charset=utf-8";
      body = params.payloadJson;
    }

    const res = await fetchFn(url, {
      method: "POST",
      headers,
      body: body as BodyInit,
      signal: controller.signal,
    });

    if (res.status === 401 || res.status === 403) {
      return {
        ok: false,
        authExpired: true,
        offlineFallbackReady: true,
        error: "登录授权已失效，请重新登录后提交，或先导出脱敏诊断包。",
        finalPayload: params.payload,
        finalPayloadBytes: Buffer.byteLength(params.payloadJson, "utf8"),
      };
    }

    if (res.status === 429) {
      const retryAfterSec = parseRetryAfterSeconds(res.headers.get("retry-after"));
      return {
        ok: false,
        retryAfterSec,
        offlineFallbackReady: true,
        error: retryAfterSec
          ? `提交过于频繁，请 ${retryAfterSec} 秒后重试，或先导出脱敏诊断包。`
          : "提交过于频繁，请稍后重试，或先导出脱敏诊断包。",
        finalPayload: params.payload,
        finalPayloadBytes: Buffer.byteLength(params.payloadJson, "utf8"),
      };
    }

    const data = (await res.json().catch(() => ({}))) as {
      ok?: boolean;
      ticketRef?: string;
      status?: string;
      createdAt?: string;
      selfDiagnosis?: SelfDiagnosisItem[];
      attachedShortRefs?: string[];
      message?: string;
      statusMessage?: string;
    };

    if (!res.ok || !data.ticketRef) {
      return {
        ok: false,
        offlineFallbackReady: true,
        error:
          data.message ||
          data.statusMessage ||
          `服务暂时不可用（HTTP ${res.status}），可先导出脱敏诊断包发送给客服。`,
        finalPayload: params.payload,
        finalPayloadBytes: Buffer.byteLength(params.payloadJson, "utf8"),
      };
    }

    return {
      ok: true,
      ticketRef: String(data.ticketRef),
      status: typeof data.status === "string" ? data.status : "open",
      createdAt: typeof data.createdAt === "string" ? data.createdAt : new Date().toISOString(),
      selfDiagnosis: Array.isArray(data.selfDiagnosis) ? data.selfDiagnosis : [],
      attachedShortRefs: Array.isArray(data.attachedShortRefs)
        ? data.attachedShortRefs.filter((r): r is string => typeof r === "string")
        : params.payload.shortRefs,
    };
  } catch (err) {
    const isAbort = err && typeof err === "object" && "name" in err && err.name === "AbortError";
    return {
      ok: false,
      offlineFallbackReady: true,
      error: isAbort
        ? "提交超时（20 秒），请导出脱敏诊断包或复制摘要联系客服。"
        : "网络连接失败，无法直连提交。请导出脱敏诊断包或复制摘要联系客服。",
      finalPayload: params.payload,
      finalPayloadBytes: Buffer.byteLength(params.payloadJson, "utf8"),
    };
  } finally {
    clearTimeout(timer);
    untrack?.();
  }
}

export function normalizeStoredTickets(raw: unknown): RecentFeedbackTicket[] {
  if (!Array.isArray(raw)) return [];
  const out: RecentFeedbackTicket[] = [];
  const seen = new Set<string>();
  for (const item of raw) {
    if (!item || typeof item !== "object" || Array.isArray(item)) continue;
    const obj = item as Record<string, unknown>;
    const ticketRef = typeof obj.ticketRef === "string" ? obj.ticketRef.trim() : "";
    if (!ticketRef || seen.has(ticketRef)) continue;
    seen.add(ticketRef);
    out.push({
      ticketRef,
      category: typeof obj.category === "string" ? obj.category : "other",
      status: typeof obj.status === "string" ? obj.status : "open",
      createdAt: typeof obj.createdAt === "string" ? obj.createdAt : "",
      ...(typeof obj.publicReply === "string" && obj.publicReply.trim()
        ? { publicReply: obj.publicReply.trim().slice(0, 1000) }
        : { publicReply: null }),
      ...(typeof obj.repliedAt === "string" && obj.repliedAt.trim()
        ? { repliedAt: obj.repliedAt.trim() }
        : { repliedAt: null }),
      ...(Array.isArray(obj.shortRefs)
        ? {
            shortRefs: obj.shortRefs
              .filter((r): r is string => typeof r === "string" && r.trim().length > 0)
              .slice(0, 5),
          }
        : {}),
      ...(typeof obj.descriptionPreview === "string" && obj.descriptionPreview.trim()
        ? { descriptionPreview: obj.descriptionPreview.trim().slice(0, 80) }
        : {}),
    });
    if (out.length >= MAX_STORED_TICKETS) break;
  }
  return out;
}

export function mergeRecentTickets(
  remote: readonly RecentFeedbackTicket[],
  local: readonly RecentFeedbackTicket[],
): RecentFeedbackTicket[] {
  const byRef = new Map<string, RecentFeedbackTicket>();
  for (const item of local) {
    byRef.set(item.ticketRef, item);
  }
  for (const item of remote) {
    const prev = byRef.get(item.ticketRef);
    byRef.set(item.ticketRef, {
      ...(prev ?? {}),
      ...item,
      ...(item.descriptionPreview
        ? { descriptionPreview: item.descriptionPreview }
        : prev?.descriptionPreview
          ? { descriptionPreview: prev.descriptionPreview }
          : {}),
    });
  }
  return Array.from(byRef.values())
    .sort((a, b) => Date.parse(b.createdAt || "0") - Date.parse(a.createdAt || "0"))
    .slice(0, MAX_STORED_TICKETS);
}

// On-demand fetch of user's own submitted tickets & staff replies (NEVER polled in background).
export async function fetchRecentTicketsFromServer(params: {
  apiOrigin: string;
  accessToken: string;
  pluginVersion: string;
  localTickets: readonly RecentFeedbackTicket[];
  deps?: FeedbackHttpDeps;
}): Promise<GetRecentTicketsResult> {
  const fetchFn = params.deps?.fetchFn ?? fetch;
  const controller = new AbortController();
  const untrack = params.deps?.trackController?.(controller);
  const timer = setTimeout(() => controller.abort(), RECENT_TICKETS_TIMEOUT_MS);

  try {
    const res = await fetchFn(`${params.apiOrigin}/api/plugin/feedback`, {
      method: "GET",
      headers: {
        authorization: `Bearer ${params.accessToken}`,
        accept: "application/json",
        "x-tm-plugin-version": params.pluginVersion,
      },
      signal: controller.signal,
    });
    if (!res.ok) {
      return {
        ok: true,
        tickets: params.localTickets.slice(0, MAX_STORED_TICKETS),
        remoteSynced: false,
        error: res.status === 401 || res.status === 403 ? "登录已失效，仅展示本机历史回执" : `同步失败 (${res.status})`,
      };
    }
    const raw = (await res.json().catch(() => ({}))) as {
      tickets?: unknown;
      items?: unknown;
      data?: { tickets?: unknown; items?: unknown } | unknown[];
    };
    const rawList = Array.isArray(raw)
      ? raw
      : Array.isArray(raw.tickets)
        ? raw.tickets
        : Array.isArray(raw.items)
          ? raw.items
          : Array.isArray(raw.data)
            ? raw.data
            : raw.data && typeof raw.data === "object" && Array.isArray((raw.data as { tickets?: unknown }).tickets)
              ? ((raw.data as { tickets: unknown[] }).tickets)
              : raw.data && typeof raw.data === "object" && Array.isArray((raw.data as { items?: unknown }).items)
                ? ((raw.data as { items: unknown[] }).items)
                : [];
    const remoteTickets = normalizeStoredTickets(rawList);
    const merged = mergeRecentTickets(remoteTickets, params.localTickets);
    return { ok: true, tickets: merged, remoteSynced: true };
  } catch {
    return {
      ok: true,
      tickets: params.localTickets.slice(0, MAX_STORED_TICKETS),
      remoteSynced: false,
      error: "网络异常，仅展示本机保存的历史回执",
    };
  } finally {
    clearTimeout(timer);
    untrack?.();
  }
}
