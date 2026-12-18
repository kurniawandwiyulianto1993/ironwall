import { useEffect, useState } from "react";
import { AlertTriangle, Copy, Check, RotateCcw, Download, Send, Terminal } from "lucide-react";
import { api } from "../api";
import { ConfirmModal } from "../components/ConfirmModal";
import type { PreviewResponse, ServerItem } from "../types";

interface PreviewPageProps {
  servers: ServerItem[];
  selectedServerId: number | null;
  onSelectServer: (id: number) => void;
  onRefresh: () => Promise<void>;
  notify: (kind: "success" | "error", text: string) => void;
}

export function PreviewPage({
  servers,
  selectedServerId,
  onSelectServer,
  onRefresh,
  notify,
}: PreviewPageProps) {
  const activeId = selectedServerId ?? servers[0]?.id ?? null;
  const [preview, setPreview] = useState<PreviewResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [copiedConf, setCopiedConf] = useState(false);
  const [copiedCmd, setCopiedCmd] = useState(false);
  const [publishing, setPublishing] = useState(false);
  const [publishingAndDownloading, setPublishingAndDownloading] = useState(false);
  const [rollbackRev, setRollbackRev] = useState<number | null>(null);
  const [rollingBack, setRollingBack] = useState(false);

  async function loadPreview(id: number) {
    setLoading(true);
    try {
      const data = await api.getPreview(id);
      setPreview(data);
    } catch (err) {
      notify("error", err instanceof Error ? err.message : "Failed to load preview");
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    if (activeId !== null) {
      void loadPreview(activeId);
    }
  }, [activeId]);

  const origin =
    typeof window !== "undefined" && window.location.origin
      ? window.location.origin
      : "https://ironwall.example.internal";

  const manualApplyCommand = `curl -fsSL -H "Authorization: Bearer <SERVER_TOKEN>" \\
  ${origin}/api/v1/pull/nftables.conf \\
  -o /tmp/nftables.conf.new && \\
sudo nft -c -f /tmp/nftables.conf.new && \\
sudo cp -p /etc/nftables.conf /etc/nftables.conf.bak && \\
sudo install -o root -g root -m 0755 /tmp/nftables.conf.new /etc/nftables.conf && \\
rm -f /tmp/nftables.conf.new && \\
sudo nft -f /etc/nftables.conf`;

  async function copyConf() {
    if (!preview) return;
    try {
      await navigator.clipboard.writeText(preview.rendered_conf);
      setCopiedConf(true);
      setTimeout(() => setCopiedConf(false), 2000);
      notify("success", "Copied nftables.conf to clipboard.");
    } catch {
      notify("error", "Clipboard access unavailable.");
    }
  }

  async function copyApplyCommand() {
    try {
      await navigator.clipboard.writeText(manualApplyCommand);
      setCopiedCmd(true);
      setTimeout(() => setCopiedCmd(false), 2000);
      notify("success", "Copied curl + nft apply command to clipboard.");
    } catch {
      notify("error", "Clipboard access unavailable.");
    }
  }

  async function handlePublish() {
    if (activeId === null) return;
    setPublishing(true);
    try {
      const res = await api.publishServer(activeId);
      notify("success", `Published revision ${res.revision}.`);
      await Promise.all([loadPreview(activeId), onRefresh()]);
    } catch (err) {
      notify("error", err instanceof Error ? err.message : "Publish failed");
    } finally {
      setPublishing(false);
    }
  }

  async function handlePublishAndDownload() {
    if (activeId === null) return;
    setPublishingAndDownloading(true);
    try {
      const res = await api.publishServer(activeId);
      notify("success", `Published revision ${res.revision}. Starting download...`);
      await Promise.all([loadPreview(activeId), onRefresh()]);
      const link = document.createElement("a");
      link.href = api.downloadConfigUrl(activeId);
      link.setAttribute("download", "");
      document.body.appendChild(link);
      link.click();
      link.remove();
    } catch (err) {
      notify("error", err instanceof Error ? err.message : "Publish & download failed");
    } finally {
      setPublishingAndDownloading(false);
    }
  }

  async function handleRollback() {
    if (activeId === null || rollbackRev === null) return;
    setRollingBack(true);
    try {
      const res = await api.rollbackServer(activeId, rollbackRev);
      notify(
        "success",
        `Rolled back to revision ${res.target_revision} (published as revision ${res.new_revision}).`
      );
      setRollbackRev(null);
      await Promise.all([loadPreview(activeId), onRefresh()]);
    } catch (err) {
      notify("error", err instanceof Error ? err.message : "Rollback failed");
    } finally {
      setRollingBack(false);
    }
  }

  if (servers.length === 0) {
    return (
      <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-8 text-center text-slate-400">
        Register a server first to preview, publish, and download its nftables.conf.
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-2xl font-bold text-white">Preview, Diff & Download</h2>
          <p className="text-sm text-slate-400">
            Inspect rendered nftables.conf changes, publish a new revision, download directly, or pull via curl.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <select
            aria-label="Select server for preview"
            value={activeId ?? ""}
            onChange={(e) => onSelectServer(Number(e.target.value))}
            className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-sm text-white"
          >
            {servers.map((s) => (
              <option key={s.id} value={s.id}>
                {s.name} ({s.hostname})
              </option>
            ))}
          </select>
          {activeId !== null && (
            <>
              {preview?.has_unpublished_changes ? (
                <>
                  <button
                    type="button"
                    disabled={publishing || publishingAndDownloading}
                    onClick={handlePublishAndDownload}
                    className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-3.5 py-2 text-sm font-semibold text-white hover:bg-indigo-500 disabled:opacity-50"
                  >
                    <Download className="h-4 w-4" />
                    {publishingAndDownloading ? "Publishing..." : "Publish & Download"}
                  </button>
                  <button
                    type="button"
                    disabled={publishing || publishingAndDownloading}
                    onClick={handlePublish}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-indigo-500/40 bg-indigo-600/20 px-3.5 py-2 text-sm font-medium text-indigo-200 hover:bg-indigo-600/30 disabled:opacity-50"
                  >
                    <Send className="h-4 w-4" />
                    {publishing ? "Publishing..." : "Publish Revision"}
                  </button>
                  {preview.published_revision !== null ? (
                    <a
                      href={api.downloadConfigUrl(activeId)}
                      download
                      className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800 px-3.5 py-2 text-sm font-medium text-slate-200 hover:bg-slate-700"
                    >
                      <Download className="h-4 w-4" />
                      Download Published Rev #{preview.published_revision}
                    </a>
                  ) : (
                    <a
                      href={api.downloadConfigUrl(activeId, "draft")}
                      download
                      className="inline-flex items-center gap-1.5 rounded-lg border border-amber-500/40 bg-amber-500/10 px-3.5 py-2 text-sm font-medium text-amber-200 hover:bg-amber-500/20"
                    >
                      <Download className="h-4 w-4" />
                      Download Draft
                    </a>
                  )}
                </>
              ) : (
                <>
                  <button
                    type="button"
                    disabled={publishing}
                    onClick={handlePublish}
                    className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-3.5 py-2 text-sm font-semibold text-white hover:bg-indigo-500 disabled:opacity-50"
                  >
                    <Send className="h-4 w-4" />
                    {publishing ? "Publishing..." : "Publish Revision"}
                  </button>
                  <a
                    href={api.downloadConfigUrl(activeId)}
                    download
                    className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/40 bg-emerald-600/20 px-3.5 py-2 text-sm font-medium text-emerald-200 hover:bg-emerald-600/30"
                  >
                    <Download className="h-4 w-4" />
                    Download nftables.conf
                  </a>
                </>
              )}
            </>
          )}
        </div>
      </div>

      {preview?.has_unpublished_changes && (
        <div
          role="alert"
          className="flex flex-wrap items-start gap-3 rounded-xl border border-amber-500/40 bg-amber-500/10 p-4 text-sm text-amber-200"
        >
          <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0 text-amber-400" />
          <div className="space-y-1">
            <div className="font-semibold text-amber-100">Unpublished changes</div>
            <p className="text-xs text-amber-200/90">
              {preview.published_revision !== null
                ? `Your latest Sets or Settings edits have not been published yet. Direct download and curl pull will still serve Rev #${preview.published_revision} until you publish.`
                : "This server has not been published yet. Click Publish & Download to freeze Revision #1 before pulling via curl."}
            </p>
          </div>
        </div>
      )}

      {/* Copyable curl + nft -c -f + backup + apply box */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
        <div className="flex items-center justify-between mb-2">
          <div className="flex items-center gap-2 text-sm font-semibold text-white">
            <Terminal className="h-4 w-4 text-emerald-400" />
            Manual Pull, Validate & Apply (curl + nft -c -f)
          </div>
          <button
            type="button"
            onClick={copyApplyCommand}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs text-slate-200 hover:bg-slate-700"
          >
            {copiedCmd ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
            {copiedCmd ? "Copied" : "Copy Command"}
          </button>
        </div>
        <pre className="overflow-x-auto rounded-lg border border-slate-800 bg-slate-950 p-3 font-mono text-xs text-emerald-300">
          {manualApplyCommand}
        </pre>
      </div>

      {loading || !preview ? (
        <div className="text-sm text-slate-400">Loading preview...</div>
      ) : (
        <>
          {/* Colored Diff Viewer */}
          <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
            <h3 className="text-sm font-semibold text-white mb-3">
              Unpublished Diff — {preview.server_name}
            </h3>
            {preview.diff_lines.length === 0 ? (
              <p className="text-xs text-slate-400">
                No changes compared to the latest published revision.
              </p>
            ) : (
              <pre
                data-testid="diff-viewer"
                className="overflow-x-auto rounded-lg border border-slate-800 bg-slate-950 p-3 font-mono text-xs leading-5"
              >
                {preview.diff_lines.map((line, idx) => {
                  const cls = line.startsWith("+")
                    ? "bg-emerald-500/15 text-emerald-300"
                    : line.startsWith("-")
                    ? "bg-rose-500/15 text-rose-300"
                    : "text-slate-400";
                  return (
                    <div key={idx} className={`px-2 ${cls}`}>
                      {line}
                    </div>
                  );
                })}
              </pre>
            )}
          </div>

          {/* Rendered nftables.conf */}
          <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
            <div className="flex items-center justify-between mb-3">
              <h3 className="text-sm font-semibold text-white">Rendered nftables.conf</h3>
              <button
                type="button"
                onClick={copyConf}
                className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs text-slate-200 hover:bg-slate-700"
              >
                {copiedConf ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
                {copiedConf ? "Copied" : "Copy"}
              </button>
            </div>
            <pre className="max-h-96 overflow-auto rounded-lg border border-slate-800 bg-slate-950 p-3 font-mono text-xs text-slate-200">
              {preview.rendered_conf}
            </pre>
          </div>

          {/* Revision History */}
          <div className="rounded-xl border border-slate-800 bg-slate-900/70 overflow-hidden">
            <div className="px-4 py-3 border-b border-slate-800">
              <h3 className="text-sm font-semibold text-white">Published Revision History</h3>
            </div>
            <table className="min-w-full divide-y divide-slate-800 text-sm">
              <thead className="bg-slate-900 text-left text-xs uppercase tracking-wider text-slate-400">
                <tr>
                  <th className="px-4 py-2.5">Revision</th>
                  <th className="px-4 py-2.5">SHA-256</th>
                  <th className="px-4 py-2.5 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80">
                {preview.revisions.length === 0 ? (
                  <tr>
                    <td colSpan={3} className="px-4 py-6 text-center text-slate-500">
                      No revisions published yet. Click Publish Revision above.
                    </td>
                  </tr>
                ) : (
                  preview.revisions.map((rev) => (
                    <tr key={rev.revision}>
                      <td className="px-4 py-2.5 font-mono text-white">rev {rev.revision}</td>
                      <td className="px-4 py-2.5 font-mono text-xs text-slate-400">
                        {rev.config_sha256.slice(0, 16)}…
                      </td>
                      <td className="px-4 py-2.5 text-right">
                        <button
                          type="button"
                          onClick={() => setRollbackRev(rev.revision)}
                          className="inline-flex items-center gap-1 rounded-md border border-amber-500/40 bg-amber-500/10 px-2.5 py-1 text-xs text-amber-200 hover:bg-amber-500/20"
                        >
                          <RotateCcw className="h-3.5 w-3.5" />
                          Rollback
                        </button>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </>
      )}

      <ConfirmModal
        open={rollbackRev !== null}
        title={`Rollback to Revision ${rollbackRev ?? ""}?`}
        description="A new monotonically increasing revision containing the target snapshot will be published for this server."
        confirmLabel="Confirm Rollback"
        danger
        busy={rollingBack}
        onConfirm={handleRollback}
        onCancel={() => setRollbackRev(null)}
      />
    </div>
  );
}
