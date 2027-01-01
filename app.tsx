import { useCallback, useEffect, useRef, useState } from "react";
import {
  definePluginApp,
  experimental_usePluginId,
  useComposer,
  useRealtime,
  useRealtimeConnectionState,
  useRpc,
} from "@get-bb/plugin-sdk/app";
import type { PendingRequest, rpcContract } from "./contract";
import { Button } from "@/components/ui/button";
import { Icon } from "@/components/ui/icon";
import { isAndroidNonChrome, preferAndroidChromeUrl } from "@/lib/android-intent";

const autoOpenedRequestIds = new Set<string>();

function LatchPendingCard({ threadId }: { threadId: string }) {
  const pluginId = experimental_usePluginId();
  const rpc = useRpc<typeof rpcContract>();
  const connectionState = useRealtimeConnectionState();
  const [requests, setRequests] = useState<PendingRequest[]>([]);
  const [busyId, setBusyId] = useState<string | null>(null);
  const prevConnRef = useRef(connectionState);

  const refetch = useCallback(() => {
    rpc
      .call("pending_list", { threadId })
      .then((res) => setRequests(res.requests))
      .catch(() => {});
  }, [rpc, threadId]);

  useEffect(() => {
    // oxlint-disable-next-line react/set-state-in-effect -- Clear the previous thread's requests before refetching.
    setRequests([]);
    refetch();
  }, [refetch]);

  useEffect(() => {
    if (prevConnRef.current !== "connected" && connectionState === "connected") {
      refetch();
    }
    prevConnRef.current = connectionState;
  }, [connectionState, refetch]);

  useRealtime("requests-changed", (event: unknown) => {
    const tid =
      event && typeof event === "object" && "threadId" in event
        ? (event as { threadId?: unknown }).threadId
        : undefined;
    if (typeof tid !== "string" || tid === threadId) {
      refetch();
    }
  });

  useEffect(() => {
    if (requests.length === 0) return;
    if (document.visibilityState !== "visible") return;
    for (const req of requests) {
      if (autoOpenedRequestIds.has(req.id)) continue;
      autoOpenedRequestIds.add(req.id);
      const approveUrl = `${window.location.origin}/api/v1/plugins/${encodeURIComponent(pluginId)}/http/approve?id=${encodeURIComponent(req.id)}`;
      const openUrl = preferAndroidChromeUrl(approveUrl);
      window.open(openUrl, "_blank", "noopener,noreferrer");
    }
  }, [pluginId, requests]);

  if (requests.length === 0) return null;

  const preferChrome = isAndroidNonChrome(navigator.userAgent);

  return (
    <div className="flex flex-col gap-2 pb-1">
      {requests.map((req) => {
        const approveUrl = `${window.location.origin}/api/v1/plugins/${encodeURIComponent(pluginId)}/http/approve?id=${encodeURIComponent(req.id)}`;
        const openUrl = preferAndroidChromeUrl(approveUrl);
        const summary =
          req.kind === "read"
            ? `Search "${req.query ?? ""}"`
            : `Create "${req.createSpec?.title ?? ""}" (${req.createSpec?.username ?? ""})`;
        return (
          <div
            key={req.id}
            className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border bg-card px-3 py-2 text-sm"
          >
            <div className="flex min-w-0 flex-1 items-center gap-2">
              <Icon
                name="KeyRound"
                className="size-4 shrink-0 text-muted-foreground"
              />
              <div className="min-w-0 flex-1">
                <div className="truncate font-medium">Latch: {summary}</div>
                {req.reason ? (
                  <div className="truncate text-xs text-muted-foreground">
                    {req.reason}
                  </div>
                ) : null}
              </div>
            </div>
            <div className="flex items-center gap-1.5">
              <Button asChild size="sm">
                <a
                  href={openUrl}
                  {...(preferChrome
                    ? {}
                    : { target: "_blank", rel: "noopener noreferrer" })}
                >
                  Approve in Browser
                </a>
              </Button>
              <Button
                variant="ghost"
                size="sm"
                disabled={busyId === req.id}
                onClick={() => {
                  setBusyId(req.id);
                  rpc
                    .call("pending_deny", { requestId: req.id })
                    .catch(() => {})
                    .finally(() => {
                      setBusyId(null);
                      refetch();
                    });
                }}
              >
                Deny
              </Button>
            </div>
          </div>
        );
      })}
    </div>
  );
}

function LatchBanner() {
  const { scope } = useComposer();
  return scope.kind === "thread" ? (
    <LatchPendingCard threadId={scope.threadId} />
  ) : null;
}

export default definePluginApp((app) => {
  app.composer.customize({
    id: "latch-approval",
    scopes: ["thread"],
    banners: [
      {
        id: "latch-pending",
        chrome: "bare",
        component: LatchBanner,
      },
    ],
  });
});
