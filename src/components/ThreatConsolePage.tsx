import React, { useCallback, useEffect, useState } from 'react';
import {
  ShieldBan,
  Siren,
  TriangleAlert as AlertTriangle,
  CircleCheck as CheckCircle2,
  Trash2,
  Plus,
  Search
} from 'lucide-react';
import { authFetch } from '../services/geminiService';
import type { BlockedIpRule, IncidentAlert } from '../types';

export const ThreatConsolePage = ({
  onDataChanged
}: {
  onDataChanged: () => void;
}) => {
  const [alerts, setAlerts] = useState<IncidentAlert[]>([]);
  const [blockedIps, setBlockedIps] = useState<BlockedIpRule[]>([]);
  const [isLoading, setIsLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);

  const [statusFilter, setStatusFilter] = useState<string>('All');
  const [alertSearch, setAlertSearch] = useState('');
  const [editingNotesId, setEditingNotesId] = useState<number | null>(null);
  const [notesDraft, setNotesDraft] = useState('');

  // Manual IP Block Form
  const [newIp, setNewIp] = useState('');
  const [newReason, setNewReason] = useState('');
  const [newSeverity, setNewSeverity] = useState<'Critical' | 'High' | 'Medium' | 'Low'>('High');
  const [isSubmittingIp, setIsSubmittingIp] = useState(false);

  const loadConsoleData = useCallback(async () => {
    setIsLoading(true);
    setError(null);
    try {
      const [alertsRes, blocksRes] = await Promise.all([
        authFetch('/api/alerts'),
        authFetch('/api/blocked-ips')
      ]);
      if (!alertsRes.ok || !blocksRes.ok) {
        throw new Error('Failed to load incident alerts or firewall rules.');
      }
      const [alertsJson, blocksJson] = await Promise.all([
        alertsRes.json(),
        blocksRes.json()
      ]);
      setAlerts(Array.isArray(alertsJson) ? alertsJson : []);
      setBlockedIps(Array.isArray(blocksJson) ? blocksJson : []);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load threat console.');
    } finally {
      setIsLoading(false);
    }
  }, []);

  useEffect(() => {
    loadConsoleData();
  }, [loadConsoleData]);

  const handleUpdateAlertStatus = async (
    id: number,
    status: IncidentAlert['status']
  ) => {
    setError(null);
    try {
      const res = await authFetch(`/api/alerts/${id}`, {
        method: 'PATCH',
        body: JSON.stringify({ status })
      });
      if (!res.ok) {
        const p = await res.json().catch(() => ({}));
        throw new Error(p?.error || 'Failed to update alert status.');
      }
      const updated = (await res.json()) as IncidentAlert;
      setAlerts((prev) => prev.map((a) => (a.id === id ? updated : a)));
      onDataChanged();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to update alert.');
    }
  };

  const handleSaveNotes = async (id: number) => {
    setError(null);
    try {
      const res = await authFetch(`/api/alerts/${id}`, {
        method: 'PATCH',
        body: JSON.stringify({ notes: notesDraft })
      });
      if (!res.ok) {
        const p = await res.json().catch(() => ({}));
        throw new Error(p?.error || 'Failed to save analyst notes.');
      }
      const updated = (await res.json()) as IncidentAlert;
      setAlerts((prev) => prev.map((a) => (a.id === id ? updated : a)));
      setEditingNotesId(null);
      setStatusMsg('Analyst notes updated.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to save notes.');
    }
  };

  const handleDeleteAlert = async (id: number) => {
    setError(null);
    try {
      const res = await authFetch(`/api/alerts/${id}`, { method: 'DELETE' });
      if (!res.ok) {
        throw new Error('Failed to remove alert.');
      }
      setAlerts((prev) => prev.filter((a) => a.id !== id));
      onDataChanged();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to delete alert.');
    }
  };

  const handleBlockIp = async (
    ipAddress: string,
    reason: string,
    severity: 'Critical' | 'High' | 'Medium' | 'Low'
  ) => {
    setError(null);
    setStatusMsg(null);
    const res = await authFetch('/api/blocked-ips', {
      method: 'POST',
      body: JSON.stringify({ ipAddress, reason, severity })
    });
    const payload = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(payload?.error || 'Failed to add firewall rule.');
    }
    setBlockedIps((prev) => {
      const filtered = prev.filter((item) => item.id !== payload.id);
      return [payload as BlockedIpRule, ...filtered];
    });
    setStatusMsg(`Blocked ${ipAddress} in firewall watchlist.`);
    onDataChanged();
  };

  const handleManualBlockSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newIp.trim() || !newReason.trim()) return;
    setIsSubmittingIp(true);
    try {
      await handleBlockIp(newIp.trim(), newReason.trim(), newSeverity);
      setNewIp('');
      setNewReason('');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to block IP.');
    } finally {
      setIsSubmittingIp(false);
    }
  };

  const handleToggleRuleStatus = async (rule: BlockedIpRule) => {
    setError(null);
    const nextStatus = rule.status === 'active' ? 'released' : 'active';
    try {
      const res = await authFetch(`/api/blocked-ips/${rule.id}`, {
        method: 'PATCH',
        body: JSON.stringify({ status: nextStatus })
      });
      if (!res.ok) {
        throw new Error('Failed to update rule status.');
      }
      const updated = (await res.json()) as BlockedIpRule;
      setBlockedIps((prev) => prev.map((r) => (r.id === rule.id ? updated : r)));
      onDataChanged();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to toggle firewall rule.');
    }
  };

  const handleDeleteRule = async (id: number) => {
    setError(null);
    try {
      const res = await authFetch(`/api/blocked-ips/${id}`, { method: 'DELETE' });
      if (!res.ok) {
        throw new Error('Failed to delete firewall rule.');
      }
      setBlockedIps((prev) => prev.filter((r) => r.id !== id));
      onDataChanged();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to delete firewall rule.');
    }
  };

  const filteredAlerts = alerts.filter((a) => {
    if (statusFilter !== 'All' && a.status !== statusFilter) return false;
    const q = alertSearch.trim().toLowerCase();
    if (!q) return true;
    return (
      a.title.toLowerCase().includes(q) ||
      a.sourceIp.toLowerCase().includes(q) ||
      a.attackCategory.toLowerCase().includes(q) ||
      a.protocol.toLowerCase().includes(q)
    );
  });

  const severityBadge = (sev: string) => {
    switch (sev) {
      case 'Critical':
        return 'bg-red-500/20 text-red-400 border-red-500/30';
      case 'High':
        return 'bg-orange-500/15 text-orange-400 border-orange-500/30';
      case 'Medium':
        return 'bg-amber-500/15 text-amber-400 border-amber-500/30';
      default:
        return 'bg-emerald-500/15 text-emerald-400 border-emerald-500/30';
    }
  };

  return (
    <div className="space-y-10">
      <div className="space-y-2">
        <h2 className="text-3xl font-bold text-zinc-100">Incident Triage &amp; Watchlist</h2>
        <p className="text-zinc-400">
          Investigate escalated intrusion alerts, track analyst notes, and manage blocked IP firewall rules.
        </p>
      </div>

      {statusMsg && (
        <div className="p-4 rounded-2xl bg-emerald-500/10 border border-emerald-500/20 text-emerald-400 text-sm flex items-center gap-3">
          <CheckCircle2 size={18} className="shrink-0" />
          <span>{statusMsg}</span>
        </div>
      )}

      {error && (
        <div className="p-4 rounded-2xl bg-red-500/10 border border-red-500/20 text-red-400 text-sm flex items-center gap-3">
          <AlertTriangle size={18} className="shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {/* Incident Alerts Queue */}
      <div className="space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <h3 className="text-xl font-bold text-zinc-100 flex items-center gap-2">
            <Siren className="text-amber-400" size={22} />
            Incident Alerts ({filteredAlerts.length})
          </h3>
          <div className="flex flex-wrap items-center gap-3">
            <div className="relative">
              <Search size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-zinc-500" />
              <input
                type="text"
                value={alertSearch}
                onChange={(e) => setAlertSearch(e.target.value)}
                placeholder="Filter IP or category..."
                className="bg-zinc-900 border border-zinc-800 rounded-xl pl-9 pr-3 py-2 text-xs text-zinc-200 focus:outline-none focus:border-emerald-500/50"
              />
            </div>
            <div className="flex gap-1.5 bg-zinc-900 p-1 rounded-xl border border-zinc-800">
              {['All', 'Open', 'Investigating', 'Mitigated', 'Dismissed'].map((st) => (
                <button
                  key={st}
                  type="button"
                  onClick={() => setStatusFilter(st)}
                  className={`px-3 py-1 rounded-lg text-xs font-medium transition-colors ${
                    statusFilter === st
                      ? 'bg-emerald-500 text-zinc-950 font-bold'
                      : 'text-zinc-400 hover:text-zinc-200'
                  }`}
                >
                  {st}
                </button>
              ))}
            </div>
          </div>
        </div>

        <div className="space-y-3">
          {filteredAlerts.map((alert) => (
            <div
              key={alert.id}
              className="bg-zinc-900/60 border border-zinc-800 rounded-2xl p-5 space-y-4"
            >
              <div className="flex flex-wrap items-start justify-between gap-4">
                <div className="space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span
                      className={`px-2 py-0.5 text-xs font-bold rounded-md border ${severityBadge(
                        alert.severity
                      )}`}
                    >
                      {alert.severity}
                    </span>
                    <span className="px-2 py-0.5 text-xs font-mono bg-zinc-800 text-zinc-300 rounded-md">
                      {alert.attackCategory}
                    </span>
                    <span className="text-xs font-mono text-zinc-500">
                      {alert.sourceIp} ({alert.protocol})
                    </span>
                  </div>
                  <div className="text-base font-bold text-zinc-100">{alert.title}</div>
                  <div className="text-xs text-zinc-500 font-mono">
                    {new Date(alert.createdAt).toLocaleString()}
                  </div>
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  <select
                    value={alert.status}
                    onChange={(e) =>
                      handleUpdateAlertStatus(
                        alert.id,
                        e.target.value as IncidentAlert['status']
                      )
                    }
                    className="bg-zinc-950 border border-zinc-800 rounded-xl px-3 py-1.5 text-xs text-zinc-200 focus:outline-none focus:border-emerald-500/50"
                  >
                    <option value="Open">Open</option>
                    <option value="Investigating">Investigating</option>
                    <option value="Mitigated">Mitigated</option>
                    <option value="Dismissed">Dismissed</option>
                  </select>

                  <button
                    type="button"
                    onClick={() =>
                      handleBlockIp(
                        alert.sourceIp,
                        `Escalated from alert: ${alert.title}`,
                        alert.severity
                      ).catch((err) =>
                        setError(err instanceof Error ? err.message : 'Failed to block IP.')
                      )
                    }
                    className="px-3 py-1.5 bg-red-500/15 hover:bg-red-500/25 border border-red-500/30 text-red-300 text-xs font-semibold rounded-xl transition-colors flex items-center gap-1.5"
                  >
                    <ShieldBan size={14} />
                    Block IP
                  </button>

                  <button
                    type="button"
                    onClick={() => handleDeleteAlert(alert.id)}
                    className="p-1.5 text-zinc-500 hover:text-red-400 rounded-lg transition-colors"
                    aria-label="Delete alert"
                  >
                    <Trash2 size={15} />
                  </button>
                </div>
              </div>

              {editingNotesId === alert.id ? (
                <div className="flex flex-wrap gap-2">
                  <input
                    type="text"
                    value={notesDraft}
                    onChange={(e) => setNotesDraft(e.target.value)}
                    placeholder="Add investigation notes..."
                    className="flex-1 min-w-[220px] bg-zinc-950 border border-zinc-700 rounded-xl px-3 py-2 text-xs text-zinc-100 focus:outline-none focus:border-emerald-500"
                  />
                  <button
                    type="button"
                    onClick={() => handleSaveNotes(alert.id)}
                    className="px-4 py-2 bg-emerald-500 hover:bg-emerald-600 text-zinc-950 text-xs font-bold rounded-xl"
                  >
                    Save Notes
                  </button>
                  <button
                    type="button"
                    onClick={() => setEditingNotesId(null)}
                    className="px-3 py-2 bg-zinc-800 hover:bg-zinc-700 text-zinc-300 text-xs rounded-xl"
                  >
                    Cancel
                  </button>
                </div>
              ) : (
                <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-zinc-800/80 text-xs">
                  <span className="text-zinc-400">
                    {alert.notes ? `Notes: ${alert.notes}` : 'No analyst notes yet.'}
                  </span>
                  <button
                    type="button"
                    onClick={() => {
                      setEditingNotesId(alert.id);
                      setNotesDraft(alert.notes || '');
                    }}
                    className="text-emerald-400 hover:text-emerald-300 font-medium"
                  >
                    {alert.notes ? 'Edit Notes' : '+ Add Notes'}
                  </button>
                </div>
              )}
            </div>
          ))}

          {!isLoading && filteredAlerts.length === 0 && (
            <div className="bg-zinc-900/30 border border-zinc-800 rounded-2xl p-10 text-center text-zinc-500 text-sm">
              No incident alerts match the current filter. High-confidence attacks from Real-Time Detection automatically create alerts here.
            </div>
          )}
        </div>
      </div>

      {/* Firewall Blocklist / Watchlist */}
      <div className="space-y-6">
        <h3 className="text-xl font-bold text-zinc-100 flex items-center gap-2">
          <ShieldBan className="text-red-400" size={22} />
          Firewall Watchlist &amp; Block Rules ({blockedIps.length})
        </h3>

        <form
          onSubmit={handleManualBlockSubmit}
          className="bg-zinc-900/50 border border-zinc-800 rounded-2xl p-5 grid grid-cols-1 md:grid-cols-4 gap-3"
        >
          <input
            type="text"
            value={newIp}
            onChange={(e) => setNewIp(e.target.value)}
            placeholder="Source IP (e.g. 203.0.113.45)"
            className="bg-zinc-950 border border-zinc-800 rounded-xl px-4 py-2.5 text-sm text-zinc-100 font-mono focus:outline-none focus:border-emerald-500/50"
            required
          />
          <input
            type="text"
            value={newReason}
            onChange={(e) => setNewReason(e.target.value)}
            placeholder="Block reason (e.g. DNS flood)"
            className="bg-zinc-950 border border-zinc-800 rounded-xl px-4 py-2.5 text-sm text-zinc-100 focus:outline-none focus:border-emerald-500/50 md:col-span-2"
            required
          />
          <div className="flex gap-2">
            <select
              value={newSeverity}
              onChange={(e) =>
                setNewSeverity(e.target.value as 'Critical' | 'High' | 'Medium' | 'Low')
              }
              className="bg-zinc-950 border border-zinc-800 rounded-xl px-3 py-2.5 text-xs text-zinc-100 focus:outline-none focus:border-emerald-500/50"
            >
              <option value="Critical">Critical</option>
              <option value="High">High</option>
              <option value="Medium">Medium</option>
              <option value="Low">Low</option>
            </select>
            <button
              type="submit"
              disabled={isSubmittingIp}
              className="flex-1 bg-emerald-500 hover:bg-emerald-600 disabled:opacity-50 text-zinc-950 font-bold px-4 py-2.5 rounded-xl text-sm transition-colors flex items-center justify-center gap-1.5"
            >
              <Plus size={16} />
              Add Rule
            </button>
          </div>
        </form>

        <div className="bg-zinc-900 border border-zinc-800 rounded-3xl overflow-x-auto">
          <table className="w-full text-left">
            <thead>
              <tr className="border-b border-zinc-800 bg-zinc-800/50">
                <th className="px-6 py-4 text-xs font-bold text-zinc-500 uppercase tracking-wider">
                  IP Address
                </th>
                <th className="px-6 py-4 text-xs font-bold text-zinc-500 uppercase tracking-wider">
                  Severity
                </th>
                <th className="px-6 py-4 text-xs font-bold text-zinc-500 uppercase tracking-wider">
                  Reason
                </th>
                <th className="px-6 py-4 text-xs font-bold text-zinc-500 uppercase tracking-wider">
                  Status
                </th>
                <th className="px-6 py-4 text-xs font-bold text-zinc-500 uppercase tracking-wider">
                  Actions
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-zinc-800">
              {blockedIps.map((rule) => (
                <tr key={rule.id} className="hover:bg-zinc-800/30 transition-colors">
                  <td className="px-6 py-4 text-zinc-100 font-mono text-sm">{rule.ipAddress}</td>
                  <td className="px-6 py-4">
                    <span
                      className={`px-2 py-0.5 text-xs font-bold rounded-md border ${severityBadge(
                        rule.severity
                      )}`}
                    >
                      {rule.severity}
                    </span>
                  </td>
                  <td className="px-6 py-4 text-zinc-300 text-sm">{rule.reason}</td>
                  <td className="px-6 py-4">
                    <span
                      className={`px-2 py-1 text-xs font-bold rounded-md border ${
                        rule.status === 'active'
                          ? 'bg-red-500/10 text-red-400 border-red-500/20'
                          : 'bg-zinc-800 text-zinc-400 border-zinc-700'
                      }`}
                    >
                      {rule.status.toUpperCase()}
                    </span>
                  </td>
                  <td className="px-6 py-4">
                    <div className="flex items-center gap-3">
                      <button
                        type="button"
                        onClick={() => handleToggleRuleStatus(rule)}
                        className="text-xs font-semibold text-emerald-400 hover:text-emerald-300"
                      >
                        {rule.status === 'active' ? 'Release' : 'Re-Block'}
                      </button>
                      <button
                        type="button"
                        onClick={() => handleDeleteRule(rule.id)}
                        className="text-zinc-500 hover:text-red-400"
                        aria-label="Delete rule"
                      >
                        <Trash2 size={15} />
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
              {!isLoading && blockedIps.length === 0 && (
                <tr>
                  <td colSpan={5} className="px-6 py-10 text-center text-zinc-500 text-sm">
                    No firewall rules configured yet.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
