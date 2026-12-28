/**
 * Per-document scan failure / incomplete-scan state for the extension UI.
 *
 * When a scan times out or errors, the LSP preserves prior diagnostics marked as
 * stale rather than clearing them, and notifies the client that the scan did not
 * complete. Keep the incomplete state separate from diagnostics so the status bar
 * never misreports the file as "Safe" / "0 issues".
 */

export type IncompleteScanStatus = "timeout" | "failed" | "partial";
export type IncompleteScanReason = "timeout" | "error" | string;

export interface ScanFailure {
  uri?: string;
  message?: string;
  status?: IncompleteScanStatus;
  reason?: IncompleteScanReason;
  stale?: boolean;
}

export interface ScanFailureDetail {
  message: string;
  status?: IncompleteScanStatus;
  reason?: IncompleteScanReason;
  stale?: boolean;
}

const DEFAULT_SCAN_FAILURE_MESSAGE = "The scanner failed before producing diagnostics.";

export function normalizeScanFailureMessage(message?: string): string {
  const normalized = message?.replace(/\s+/g, " ").trim();
  return normalized || DEFAULT_SCAN_FAILURE_MESSAGE;
}

export function scanFailureViewMessage(message?: string): string {
  return `Last scan failed: ${normalizeScanFailureMessage(message)} Open the Aegis output for details.`;
}

export function statusBarTextForIncompleteScan(_reason?: IncompleteScanReason): string {
  return "$(warning) Aegis：扫描未完成";
}

export function statusBarTooltipForIncompleteScan(
  message?: string,
  reason?: IncompleteScanReason,
): string {
  const normalized = normalizeScanFailureMessage(message);
  const reasonTag = reason ? ` (${reason})` : "";
  return `Aegis：扫描未完成${reasonTag}：${normalized}\n\nClick to open Aegis logs.`;
}

export class ScanFailureState {
  private readonly failuresByUri = new Map<string, ScanFailureDetail>();
  private genericFailure: ScanFailureDetail | undefined;

  record(failure: ScanFailure): string {
    const message = normalizeScanFailureMessage(failure.message);
    const detail: ScanFailureDetail = {
      message,
      status: failure.status,
      reason: failure.reason,
      stale: failure.stale,
    };
    if (failure.uri) {
      this.failuresByUri.set(failure.uri, detail);
    } else {
      this.genericFailure = detail;
    }
    return message;
  }

  clearForScan(uri?: string): void {
    this.genericFailure = undefined;
    if (uri) {
      this.failuresByUri.delete(uri);
    }
  }

  getDetailForUri(uri?: string): ScanFailureDetail | undefined {
    if (uri) {
      return this.failuresByUri.get(uri) ?? this.genericFailure;
    }
    return this.genericFailure;
  }

  getForUri(uri?: string): string | undefined {
    return this.getDetailForUri(uri)?.message;
  }
}
