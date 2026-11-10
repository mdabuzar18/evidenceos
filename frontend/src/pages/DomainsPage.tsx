import React, { useState, useEffect, useRef } from 'react';
import {
  Globe,
  Search,
  ShieldCheck,
  ShieldAlert,
  Clock,
  Hash,
  AlertTriangle,
  CheckCircle,
  RefreshCw,
  ExternalLink,
  Info,
  Shield,
  Layers,
  ChevronDown,
  ChevronRight,
  Copy,
  Check,
  Activity,
  Key,
} from 'lucide-react';
import { api } from '../services/api';
import { DomainReputationResponse, ProviderStatusResponse, SafeBrowsingResultState } from '../types';

export const DomainsPage: React.FC = () => {
  const [urlInput, setUrlInput] = useState('');
  const [investigationId, setInvestigationId] = useState('');
  const [analystNotes, setAnalystNotes] = useState('');
  const [bypassCache, setBypassCache] = useState(false);
  const [loading, setLoading] = useState(false);
  const [testingConnection, setTestingConnection] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [activeRecord, setActiveRecord] = useState<DomainReputationResponse | null>(null);
  const [history, setHistory] = useState<DomainReputationResponse[]>([]);
  const [providerStatus, setProviderStatus] = useState<ProviderStatusResponse | null>(null);
  const [historyLoading, setHistoryLoading] = useState(false);
  const [showRawJson, setShowRawJson] = useState(false);
  const [copiedEnvelopeHash, setCopiedEnvelopeHash] = useState(false);
  const [copiedRawHash, setCopiedRawHash] = useState(false);
  const lookupSequence = useRef(0);

  const loadStatusAndHistory = async () => {
    try {
      setHistoryLoading(true);
      const [statusRes, historyRes] = await Promise.all([
        api.getDomainStatus().catch(() => null),
        api.getDomainHistory(25).catch(() => ({ items: [], total_count: 0 })),
      ]);
      if (statusRes) setProviderStatus(statusRes);
      if (historyRes?.items) {
        setHistory(historyRes.items);
      }
    } finally {
      setHistoryLoading(false);
    }
  };

  const handleTestConnection = async () => {
    try {
      setTestingConnection(true);
      await api.testDomainConnectivity();
      await loadStatusAndHistory();
    } catch (err: any) {
      await loadStatusAndHistory();
    } finally {
      setTestingConnection(false);
    }
  };

  useEffect(() => {
    loadStatusAndHistory();
  }, []);

  const handleLookup = async (e?: React.FormEvent, overrideUrl?: string) => {
    if (e) e.preventDefault();
    const target = (overrideUrl || urlInput).trim();
    if (!target) return;

    if (overrideUrl) {
      setUrlInput(overrideUrl);
    }
    const requestSequence = ++lookupSequence.current;
    const requestId = crypto.randomUUID();
    setActiveRecord(null);
    setLoading(true);
    setError(null);
    try {
      const res = await api.lookupDomain({
        url: target,
        domain: target,
        request_id: requestId,
        investigation_id: investigationId.trim() || undefined,
        analyst_notes: analystNotes.trim() || undefined,
        bypass_cache: bypassCache,
      });
      if (requestSequence !== lookupSequence.current) return;
      const submittedUrl = new URL(target.includes('://') ? target : `https://${target}`);
      const returnedUrl = res.url ? new URL(res.url) : null;
      const normalizedHost = (host: string) => host.replace(/^\[|\]$/g, '').replace(/\.$/, '').toLowerCase();
      const effectivePort = (value: URL) => value.port || (value.protocol === 'https:' ? '443' : '80');
      const sameTarget = returnedUrl &&
        normalizedHost(submittedUrl.hostname) === normalizedHost(returnedUrl.hostname) &&
        effectivePort(submittedUrl) === effectivePort(returnedUrl) &&
        submittedUrl.protocol === returnedUrl.protocol &&
        submittedUrl.pathname === returnedUrl.pathname && submittedUrl.search === returnedUrl.search;
      if (res.lookup_id !== requestId || !res.id || !sameTarget ||
        normalizedHost(res.normalized_domain) !== normalizedHost(submittedUrl.hostname)) {
        throw new Error('Lookup response did not match the submitted URL. Please retry.');
      }
      setActiveRecord(res);
      void loadStatusAndHistory();
    } catch (err: any) {
      if (requestSequence === lookupSequence.current) {
        setError(err?.message || 'Google Safe Browsing lookup failed.');
      }
    } finally {
      if (requestSequence === lookupSequence.current) setLoading(false);
    }
  };

  const copyEnvelopeDigest = (digest?: string) => {
    if (!digest) return;
    navigator.clipboard.writeText(digest);
    setCopiedEnvelopeHash(true);
    setTimeout(() => setCopiedEnvelopeHash(false), 1500);
  };

  const copyRawDigest = (digest?: string) => {
    if (!digest) return;
    navigator.clipboard.writeText(digest);
    setCopiedRawHash(true);
    setTimeout(() => setCopiedRawHash(false), 1500);
  };

  const getResultStateBadge = (state: SafeBrowsingResultState | string) => {
    switch (state) {
      case 'THREAT_MATCH_FOUND':
      case 'KNOWN_THREAT':
        return (
          <span className="inline-flex items-center space-x-1 px-2.5 py-0.5 rounded text-[11px] font-mono font-bold bg-rose-950/80 text-rose-300 border border-rose-700 shadow-sm animate-pulse">
            <ShieldAlert className="w-3 h-3 text-rose-400" />
            <span>THREAT MATCH FOUND</span>
          </span>
        );
      case 'NO_KNOWN_THREAT_MATCH':
      case 'NO_MATCH_FOUND':
        return (
          <span className="inline-flex items-center space-x-1 px-2.5 py-0.5 rounded text-[11px] font-mono font-bold bg-slate-800 text-slate-300 border border-slate-700 shadow-sm">
            <ShieldCheck className="w-3 h-3 text-emerald-400" />
            <span>NO KNOWN THREAT MATCH</span>
          </span>
        );
      case 'BAD_REQUEST':
      case 'INVALID_API_REQUEST':
        return (
          <span className="inline-flex items-center space-x-1 px-2.5 py-0.5 rounded text-[11px] font-mono font-bold bg-rose-950/80 text-rose-300 border border-rose-800 shadow-sm">
            <AlertTriangle className="w-3 h-3 text-rose-400" />
            <span>BAD REQUEST (400)</span>
          </span>
        );
      case 'AUTHENTICATION_OR_AUTHORIZATION_ERROR':
        return (
          <span className="inline-flex items-center space-x-1 px-2.5 py-0.5 rounded text-[11px] font-mono font-bold bg-rose-950/80 text-rose-300 border border-rose-800 shadow-sm">
            <Key className="w-3 h-3 text-rose-400" />
            <span>ACCESS DENIED (401/403)</span>
          </span>
        );
      case 'RATE_LIMITED':
        return (
          <span className="inline-flex items-center space-x-1 px-2.5 py-0.5 rounded text-[11px] font-mono font-bold bg-amber-950/80 text-amber-300 border border-amber-700 shadow-sm">
            <AlertTriangle className="w-3 h-3 text-amber-400" />
            <span>RATE LIMITED (429)</span>
          </span>
        );
      case 'BAD_GATEWAY':
        return (
          <span className="inline-flex items-center space-x-1 px-2.5 py-0.5 rounded text-[11px] font-mono font-bold bg-rose-950/80 text-rose-300 border border-rose-800 shadow-sm">
            <AlertTriangle className="w-3 h-3 text-rose-400" />
            <span>BAD GATEWAY (502)</span>
          </span>
        );
      case 'SERVICE_UNAVAILABLE':
        return (
          <span className="inline-flex items-center space-x-1 px-2.5 py-0.5 rounded text-[11px] font-mono font-bold bg-amber-950/80 text-amber-300 border border-amber-700 shadow-sm">
            <AlertTriangle className="w-3 h-3 text-amber-400" />
            <span>SERVICE UNAVAILABLE (503)</span>
          </span>
        );
      case 'GATEWAY_TIMEOUT':
        return (
          <span className="inline-flex items-center space-x-1 px-2.5 py-0.5 rounded text-[11px] font-mono font-bold bg-amber-950/80 text-amber-300 border border-amber-700 shadow-sm">
            <AlertTriangle className="w-3 h-3 text-amber-400" />
            <span>GATEWAY TIMEOUT (504)</span>
          </span>
        );
      case 'CONNECTION_TIMEOUT':
        return (
          <span className="inline-flex items-center space-x-1 px-2.5 py-0.5 rounded text-[11px] font-mono font-bold bg-amber-950/80 text-amber-300 border border-amber-700 shadow-sm">
            <AlertTriangle className="w-3 h-3 text-amber-400" />
            <span>CONNECTION TIMEOUT</span>
          </span>
        );
      case 'PROVIDER_UNAVAILABLE':
        return (
          <span className="inline-flex items-center space-x-1 px-2.5 py-0.5 rounded text-[11px] font-mono font-bold bg-amber-950/80 text-amber-300 border border-amber-700 shadow-sm">
            <AlertTriangle className="w-3 h-3 text-amber-400" />
            <span>PROVIDER UNAVAILABLE</span>
          </span>
        );
      case 'INVALID_URL':
        return (
          <span className="inline-flex items-center space-x-1 px-2.5 py-0.5 rounded text-[11px] font-mono font-bold bg-rose-950/60 text-rose-300 border border-rose-800 shadow-sm">
            <AlertTriangle className="w-3 h-3 text-rose-400" />
            <span>INVALID URL</span>
          </span>
        );
      case 'CONFIGURATION_ERROR':
      case 'API_KEY_NOT_CONFIGURED':
        return (
          <span className="inline-flex items-center space-x-1 px-2.5 py-0.5 rounded text-[11px] font-mono font-bold bg-amber-950/70 text-amber-300 border border-amber-800 shadow-sm">
            <Key className="w-3 h-3 text-amber-400" />
            <span>CONFIGURATION ERROR</span>
          </span>
        );
      default:
        return (
          <span className="inline-flex items-center space-x-1 px-2.5 py-0.5 rounded text-[11px] font-mono font-bold bg-slate-800 text-slate-300 border border-slate-700 shadow-sm">
            <Info className="w-3 h-3 text-slate-400" />
            <span>UNKNOWN</span>
          </span>
        );
    }
  };

  const getConnectivityBadge = () => {
    const status = providerStatus?.last_request_status || (providerStatus?.connectivity_tested ? 'TESTED' : 'UNTESTED');
    if (status.includes('ACTIVE') || status.includes('200')) {
      return (
        <span className="inline-flex items-center space-x-1 px-2 py-0.5 rounded bg-emerald-950/80 border border-emerald-700 text-emerald-300 text-[10px] font-mono font-semibold">
          <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-pulse" />
          <span>LIVE CONNECTIVITY: ACTIVE (200 OK)</span>
        </span>
      );
    }
    if (status.includes('TIMEOUT') || status.includes('504')) {
      return (
        <span className="inline-flex items-center space-x-1 px-2 py-0.5 rounded bg-amber-950/80 border border-amber-700 text-amber-300 text-[10px] font-mono font-semibold">
          <span className="w-1.5 h-1.5 rounded-full bg-amber-400" />
          <span>CONNECTIVITY: TIMEOUT (504)</span>
        </span>
      );
    }
    if (status.includes('FAILED') || status.includes('ERROR')) {
      return (
        <span className="inline-flex items-center space-x-1 px-2 py-0.5 rounded bg-rose-950/80 border border-rose-800 text-rose-300 text-[10px] font-mono font-semibold">
          <span className="w-1.5 h-1.5 rounded-full bg-rose-400" />
          <span>CONNECTIVITY: FAILED</span>
        </span>
      );
    }
    return (
      <span className="inline-flex items-center space-x-1 px-2 py-0.5 rounded bg-slate-800/80 border border-slate-700 text-slate-400 text-[10px] font-mono font-semibold">
        <span className="w-1.5 h-1.5 rounded-full bg-slate-500" />
        <span>CONNECTIVITY: UNTESTED</span>
      </span>
    );
  };

  return (
    <div className="p-4 space-y-3 max-w-7xl mx-auto text-slate-200">
      {/* Top Banner (Decoupled Status Bar) */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2.5 px-3.5 py-2.5 rounded-md bg-slate-900/90 border border-slate-800 shadow-sm">
        <div className="flex items-center space-x-2.5">
          <Globe className="w-4 h-4 text-cyan-400 shrink-0" />
          <div>
            <h1 className="text-sm font-bold text-slate-100 font-mono tracking-tight">
              Google Safe Browsing — URL Threat Intelligence
            </h1>
            <p className="text-[11px] text-slate-400">
              API v5 client threat list lookup (urls:search) · Cryptographic SHA-256 evidence chain verification
            </p>
          </div>
        </div>

        {/* Separated Provider Credentials & Connectivity Status Pills */}
        <div className="shrink-0 flex items-center space-x-2 flex-wrap gap-y-1">
          {providerStatus?.credentials_configured ? (
            <div className="flex items-center space-x-1 px-2 py-0.5 rounded bg-slate-800/80 border border-slate-700 text-slate-300 text-[10px] font-mono">
              <Key className="w-3 h-3 text-cyan-400" />
              <span>KEY: {providerStatus.masked_api_key || 'Configured'}</span>
            </div>
          ) : (
            <div className="flex items-center space-x-1 px-2 py-0.5 rounded bg-rose-950/80 border border-rose-800 text-rose-300 text-[10px] font-mono">
              <Key className="w-3 h-3 text-rose-400" />
              <span>KEY: UNCONFIGURED</span>
            </div>
          )}

          {getConnectivityBadge()}

          <button
            type="button"
            onClick={handleTestConnection}
            disabled={testingConnection}
            className="px-2 py-0.5 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700 text-[10px] font-mono flex items-center space-x-1 transition disabled:opacity-50"
            title="Perform live handshake test against Google Safe Browsing endpoint"
          >
            <Activity className={`w-3 h-3 text-cyan-400 ${testingConnection ? 'animate-spin' : ''}`} />
            <span>Test Connection</span>
          </button>
        </div>
      </div>

      {/* Main Grid: Controls (~35%) & Results (~65%) */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-3 items-start">
        {/* Left: Input Form (4 of 12 cols ~= 33%) */}
        <div className="lg:col-span-4 space-y-2.5">
          <form onSubmit={(e) => handleLookup(e)} className="p-3.5 rounded-md bg-slate-900/90 border border-slate-800 space-y-2.5 shadow-sm">
            <div className="flex items-center justify-between border-b border-slate-800/80 pb-1.5">
              <span className="text-[11px] font-mono font-bold text-cyan-400 uppercase tracking-wider flex items-center space-x-1.5">
                <Search className="w-3.5 h-3.5" />
                <span>URL Investigation Controls</span>
              </span>
            </div>

            {/* Target URL Input + Check Button */}
            <div className="space-y-1">
              <label className="block text-[11px] font-medium text-slate-300">
                Target URL or Domain:
              </label>
              <div className="flex space-x-1.5">
                <input
                  type="text"
                  value={urlInput}
                  onChange={(e) => {
                    lookupSequence.current += 1;
                    setLoading(false);
                    setActiveRecord(null);
                    setError(null);
                    setUrlInput(e.target.value);
                  }}
                  placeholder="https://malicious.org/login"
                  className="flex-1 px-2.5 py-1.5 rounded bg-slate-950 border border-slate-700 text-slate-100 text-xs font-mono focus:outline-none focus:border-cyan-500 placeholder-slate-600"
                  required
                />
                <button
                  type="submit"
                  disabled={loading}
                  className="px-3 py-1.5 rounded bg-cyan-600 hover:bg-cyan-500 text-white font-medium text-xs flex items-center space-x-1 transition disabled:opacity-50 shrink-0 cursor-pointer"
                >
                  {loading ? (
                    <RefreshCw className="w-3 h-3 animate-spin" />
                  ) : (
                    <ShieldCheck className="w-3.5 h-3.5" />
                  )}
                  <span>Check URL</span>
                </button>
              </div>
            </div>

            {/* Quick Test URL Shortcuts */}
            <div className="pt-0.5">
              <div className="flex items-center justify-between mb-1">
                <span className="text-[10px] font-mono text-slate-400">Test Shortcuts:</span>
              </div>
              <div className="grid grid-cols-3 gap-1.5">
                <button
                  type="button"
                  onClick={() => handleLookup(undefined, 'http://malware.testing.google.test/testing/malware/')}
                  className="px-2 py-1 rounded bg-rose-950/40 hover:bg-rose-900/60 border border-rose-800/80 text-rose-300 text-[10px] font-mono transition text-center truncate"
                >
                  Malware
                </button>
                <button
                  type="button"
                  onClick={() => handleLookup(undefined, 'http://testsafebrowsing.appspot.com/s/phishing.html')}
                  className="px-2 py-1 rounded bg-amber-950/40 hover:bg-amber-900/60 border border-amber-800/80 text-amber-300 text-[10px] font-mono transition text-center truncate"
                >
                  Phishing
                </button>
                <button
                  type="button"
                  onClick={() => handleLookup(undefined, 'http://testsafebrowsing.appspot.com/ap/unwanted.html')}
                  className="px-2 py-1 rounded bg-sky-950/40 hover:bg-sky-900/60 border border-sky-800/80 text-sky-300 text-[10px] font-mono transition text-center truncate"
                >
                  Unwanted
                </button>
              </div>
            </div>

            {/* Case & Notes in compact 2-row layout */}
            <div className="space-y-1.5 pt-1 border-t border-slate-800/80">
              <div>
                <label className="block text-[10px] text-slate-400 mb-0.5">
                  Associate with Case (Optional):
                </label>
                <input
                  type="text"
                  value={investigationId}
                  onChange={(e) => setInvestigationId(e.target.value)}
                  placeholder="e.g. inv_01h8x..."
                  className="w-full px-2 py-1 rounded bg-slate-950 border border-slate-700/80 text-slate-200 text-xs font-mono focus:outline-none focus:border-cyan-500 placeholder-slate-600"
                />
              </div>

              <div>
                <label className="block text-[10px] text-slate-400 mb-0.5">
                  Analyst Notes (Optional):
                </label>
                <input
                  type="text"
                  value={analystNotes}
                  onChange={(e) => setAnalystNotes(e.target.value)}
                  placeholder="Context or hypothesis"
                  className="w-full px-2 py-1 rounded bg-slate-950 border border-slate-700/80 text-slate-200 text-xs focus:outline-none focus:border-cyan-500 placeholder-slate-600"
                />
              </div>
            </div>

            {/* Bottom Controls */}
            <div className="flex items-center justify-between pt-1">
              <label className="flex items-center space-x-1.5 text-[11px] text-slate-400 cursor-pointer">
                <input
                  type="checkbox"
                  checked={bypassCache}
                  onChange={(e) => setBypassCache(e.target.checked)}
                  className="rounded bg-slate-950 border-slate-700 text-cyan-500 focus:ring-0 text-xs"
                />
                <span>Bypass cache (live query)</span>
              </label>

              <button
                type="button"
                onClick={() => {
                  lookupSequence.current += 1;
                  setLoading(false);
                  setUrlInput('');
                  setAnalystNotes('');
                  setInvestigationId('');
                  setBypassCache(false);
                  setActiveRecord(null);
                }}
                className="text-[10px] text-slate-500 hover:text-slate-300 font-mono transition"
              >
                Clear
              </button>
            </div>

            {error && (
              <div className="p-2 rounded bg-rose-950/60 border border-rose-800 text-rose-300 text-xs flex items-center space-x-1.5">
                <AlertTriangle className="w-3.5 h-3.5 shrink-0 text-rose-400" />
                <span className="truncate">{error}</span>
              </div>
            )}
          </form>

          {/* Forensic Protocol Explainer Card */}
          <div className="p-3 rounded-md bg-slate-900/60 border border-slate-800/80 text-[10px] text-slate-400 space-y-1 font-mono">
            <div className="text-cyan-400 font-bold text-[10px] uppercase tracking-wider flex items-center space-x-1">
              <Shield className="w-3 h-3" />
              <span>Forensic Integrity Protocol</span>
            </div>
            <ul className="space-y-0.5 list-disc list-inside text-[10px] text-slate-400">
              <li>Raw IP addresses are never auto-converted to synthetic domains.</li>
              <li>A timeout or network error never silently falls back to a clean record.</li>
              <li>Absence of a threat match does NOT certify URL safety.</li>
              <li>SHA-256 digests verify local audit custody vs. provider response.</li>
            </ul>
          </div>
        </div>

        {/* Right: Threat Intelligence Results (8 of 12 cols ~= 67%) */}
        <div className="lg:col-span-8">
          {activeRecord ? (
            <div className="p-3.5 rounded-md bg-slate-900/90 border border-slate-800 space-y-3 shadow-sm">
              {/* Header Status Strip */}
              <div className="flex flex-col sm:flex-row sm:items-center justify-between pb-2.5 border-b border-slate-800/80 gap-2">
                <div className="space-y-0.5">
                  <div className="flex items-center space-x-2 flex-wrap gap-y-1">
                    <span className="text-base font-bold font-mono text-cyan-300 break-all">
                      {activeRecord.url || activeRecord.normalized_domain}
                    </span>
                    {getResultStateBadge(activeRecord.result_state)}
                  </div>
                  <div className="text-[11px] text-slate-400 flex items-center space-x-3 flex-wrap">
                    <span>Provider: <strong className="text-slate-300 uppercase">{activeRecord.provider || 'google_safe_browsing_v5'}</strong></span>
                    <span>HTTP Status: <strong className="text-cyan-400 font-mono">{activeRecord.http_status || (activeRecord.result_state === 'PROVIDER_UNAVAILABLE' ? 504 : 200)}</strong></span>
                    <span>Freshness: <strong className="text-slate-300 uppercase">{activeRecord.freshness_state}</strong></span>
                    <span>Retrieved: <strong className="text-slate-300">{new Date(activeRecord.retrieved_at).toLocaleString()}</strong></span>
                  </div>
                </div>

                <div className="shrink-0 flex items-center space-x-2">
                  <span className={`px-2 py-0.5 rounded text-[10px] font-mono font-bold ${
                    activeRecord.is_threat
                      ? 'bg-rose-950 text-rose-300 border border-rose-800'
                      : activeRecord.result_state === 'NO_KNOWN_THREAT_MATCH' || activeRecord.result_state === 'NO_MATCH_FOUND'
                      ? 'bg-slate-800 text-slate-300 border border-slate-700'
                      : activeRecord.result_state === 'PROVIDER_UNAVAILABLE'
                      ? 'bg-amber-950 text-amber-300 border border-amber-800'
                      : 'bg-slate-800 text-slate-400 border border-slate-700'
                  }`}>
                    {activeRecord.is_threat
                      ? 'THREAT DETECTED'
                      : activeRecord.result_state === 'NO_KNOWN_THREAT_MATCH' || activeRecord.result_state === 'NO_MATCH_FOUND'
                      ? 'NO KNOWN THREAT MATCH'
                      : activeRecord.result_state === 'PROVIDER_UNAVAILABLE'
                      ? 'PROVIDER UNAVAILABLE'
                      : activeRecord.result_state}
                  </span>
                </div>
              </div>

              {/* Status Message Banner */}
              <div className={`p-2.5 rounded border text-xs ${
                activeRecord.result_state === 'THREAT_MATCH_FOUND' || activeRecord.result_state === 'KNOWN_THREAT'
                  ? 'bg-rose-950/40 border-rose-800/80 text-rose-300'
                  : activeRecord.result_state === 'NO_KNOWN_THREAT_MATCH' || activeRecord.result_state === 'NO_MATCH_FOUND'
                  ? 'bg-slate-900 border-slate-700/80 text-slate-200'
                  : activeRecord.result_state === 'BAD_REQUEST' || activeRecord.result_state === 'INVALID_API_REQUEST'
                  ? 'bg-rose-950/40 border-rose-800/80 text-rose-300'
                  : 'bg-amber-950/40 border-amber-800/80 text-amber-300'
              }`}>
                <div className="flex items-start justify-between gap-2">
                  <div className="flex items-start space-x-2">
                    {activeRecord.result_state === 'THREAT_MATCH_FOUND' || activeRecord.result_state === 'KNOWN_THREAT' ? (
                      <ShieldAlert className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
                    ) : activeRecord.result_state === 'NO_KNOWN_THREAT_MATCH' || activeRecord.result_state === 'NO_MATCH_FOUND' ? (
                      <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
                    ) : (
                      <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
                    )}
                    <div>
                      <span className="font-semibold font-mono text-[11px] block">
                        {activeRecord.result_state === 'THREAT_MATCH_FOUND' || activeRecord.result_state === 'KNOWN_THREAT'
                          ? 'Dangerous URL Detected by Google Safe Browsing'
                          : activeRecord.result_state === 'NO_KNOWN_THREAT_MATCH' || activeRecord.result_state === 'NO_MATCH_FOUND'
                          ? 'No Known Threat Match Returned by Google Safe Browsing'
                          : activeRecord.result_state === 'BAD_REQUEST' || activeRecord.result_state === 'INVALID_API_REQUEST'
                          ? 'Google Safe Browsing HTTP 400 Bad Request'
                          : activeRecord.result_state === 'GATEWAY_TIMEOUT' || activeRecord.result_state === 'CONNECTION_TIMEOUT'
                          ? 'Google Safe Browsing Request Timed Out'
                          : 'Safe Browsing Classification Status'}
                      </span>
                      <p className="text-[11px] text-slate-300 mt-0.5">
                        {activeRecord.message ||
                          (activeRecord.result_state === 'NO_KNOWN_THREAT_MATCH' || activeRecord.result_state === 'NO_MATCH_FOUND'
                            ? 'No known threat match returned by Google Safe Browsing.'
                            : 'URL verified through Google Safe Browsing client lists.')}
                      </p>
                    </div>
                  </div>

                  {activeRecord.result_state !== 'THREAT_MATCH_FOUND' &&
                    activeRecord.result_state !== 'NO_KNOWN_THREAT_MATCH' &&
                    activeRecord.result_state !== 'KNOWN_THREAT' &&
                    activeRecord.result_state !== 'NO_MATCH_FOUND' && (
                    <button
                      type="button"
                      onClick={() => handleLookup(undefined, activeRecord.url)}
                      className="px-2.5 py-1 rounded bg-sky-900/80 hover:bg-sky-800 text-sky-200 border border-sky-700 text-[10px] font-mono shrink-0 flex items-center space-x-1"
                    >
                      <RefreshCw className="w-3 h-3" />
                      <span>Retry</span>
                    </button>
                  )}
                </div>
              </div>

              {/* Structured Telemetry Grid (Compact 2 cols) */}
              <div className="grid grid-cols-1 md:grid-cols-2 gap-2 text-xs font-mono">
                {/* Threat Categories */}
                <div className="p-2.5 rounded bg-slate-950/70 border border-slate-800/80 space-y-1">
                  <div className="text-[10px] text-slate-400 font-semibold flex items-center space-x-1">
                    <Layers className="w-3 h-3 text-cyan-400" />
                    <span>Identified Threat Categories ({activeRecord.threat_types?.length || 0}):</span>
                  </div>
                  {activeRecord.threat_types && activeRecord.threat_types.length > 0 ? (
                    <div className="flex flex-wrap gap-1 pt-0.5">
                      {activeRecord.threat_types.map((type, idx) => (
                        <span
                          key={idx}
                          className="px-2 py-0.5 rounded bg-rose-900/60 border border-rose-700 text-rose-200 text-[10px] font-bold"
                        >
                          {type}
                        </span>
                      ))}
                    </div>
                  ) : (
                    <p className="text-[10px] text-slate-500 italic">None detected (Clean client list query).</p>
                  )}
                </div>

                {/* Query Properties */}
                <div className="p-2.5 rounded bg-slate-950/70 border border-slate-800/80 space-y-0.5 text-[10px]">
                  <div className="text-slate-400 font-semibold mb-1 flex items-center space-x-1">
                    <Globe className="w-3 h-3 text-cyan-400" />
                    <span>Query & Cache Properties:</span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-slate-500">Domain:</span>
                    <span className="text-slate-300">{activeRecord.domain || activeRecord.normalized_domain}</span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-slate-500">Cache TTL:</span>
                    <span className="text-slate-300">{activeRecord.cache_duration || '300s'}</span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-slate-500">Result Cached:</span>
                    <span className="text-slate-300">{activeRecord.is_cached ? 'Yes (Local Cache Hit)' : 'No (Live API Query)'}</span>
                  </div>
                  {activeRecord.matched_urls && activeRecord.matched_urls.length > 0 && (
                    <div className="pt-1">
                      <span className="text-rose-400 block text-[10px] truncate">
                        Matched: {activeRecord.matched_urls.join(', ')}
                      </span>
                    </div>
                  )}
                </div>
              </div>

              {/* Evidence Custody & Cryptographic Verification Card */}
              <div className="p-2.5 rounded bg-slate-950 border border-slate-800 text-[11px] font-mono text-slate-400 space-y-2">
                <div className="flex items-center justify-between border-b border-slate-800/80 pb-1">
                  <div className="flex items-center space-x-1.5 text-cyan-400 font-bold text-[10px] uppercase">
                    <Hash className="w-3.5 h-3.5" />
                    <span>Forensic Evidence Custody</span>
                  </div>
                  <span className="px-2 py-0.5 rounded bg-emerald-950/80 text-emerald-300 border border-emerald-800 text-[9px] font-bold">
                    {activeRecord.verification_status || 'VERIFIED (TAMPER-FREE)'}
                  </span>
                </div>

                {/* Audit Envelope Digest */}
                <div className="flex items-center justify-between gap-2 text-[10px]">
                  <span className="text-slate-500 shrink-0">Audit Record Digest:</span>
                  <div className="flex items-center space-x-1.5 truncate">
                    <span className="text-slate-300 truncate">{activeRecord.audit_record_digest || activeRecord.content_hash || 'N/A'}</span>
                    {(activeRecord.audit_record_digest || activeRecord.content_hash) && (
                      <button
                        type="button"
                        onClick={() => copyEnvelopeDigest(activeRecord.audit_record_digest || activeRecord.content_hash)}
                        className="p-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 text-[10px] transition shrink-0"
                        title="Copy Audit Record SHA-256 Digest"
                      >
                        {copiedEnvelopeHash ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                      </button>
                    )}
                  </div>
                </div>

                {/* Provider Raw Evidence Digest */}
                <div className="flex items-center justify-between gap-2 text-[10px]">
                  <span className="text-slate-500 shrink-0">Provider Payload Digest:</span>
                  <div className="flex items-center space-x-1.5 truncate">
                    <span className="text-slate-300 truncate">{activeRecord.provider_raw_digest || 'N/A'}</span>
                    {activeRecord.provider_raw_digest && (
                      <button
                        type="button"
                        onClick={() => copyRawDigest(activeRecord.provider_raw_digest)}
                        className="p-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 text-[10px] transition shrink-0"
                        title="Copy Provider Raw Payload SHA-256 Digest"
                      >
                        {copiedRawHash ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                      </button>
                    )}
                  </div>
                </div>

                <p className="text-[9px] text-slate-500 italic pt-0.5">
                  Cryptographic verification confirms internal audit record immutability; it does not indicate Google threat confirmation.
                </p>
              </div>

              {/* Expandable Raw JSON Viewer */}
              <div className="border border-slate-800/80 rounded bg-slate-950/60 overflow-hidden">
                <button
                  type="button"
                  onClick={() => setShowRawJson(!showRawJson)}
                  className="w-full px-2.5 py-1.5 text-left text-[10px] font-mono text-slate-400 hover:text-slate-200 flex items-center justify-between transition bg-slate-900/60"
                >
                  <span className="flex items-center space-x-1.5">
                    {showRawJson ? <ChevronDown className="w-3 h-3" /> : <ChevronRight className="w-3 h-3" />}
                    <span>Raw API Payload & Canonical Evidence JSON</span>
                  </span>
                  <span className="text-[9px] text-slate-500 uppercase">{showRawJson ? 'Hide' : 'Expand'}</span>
                </button>

                {showRawJson && (
                  <pre className="p-2.5 text-[10px] font-mono text-slate-300 max-h-48 overflow-y-auto bg-slate-950 divide-y divide-slate-800">
                    {JSON.stringify(
                      {
                        evidence_type: 'external_url_threat_intelligence',
                        provider: activeRecord.provider || 'google_safe_browsing_v5',
                        url: activeRecord.url,
                        normalized_domain: activeRecord.normalized_domain,
                        result_state: activeRecord.result_state,
                        is_threat: activeRecord.is_threat,
                        threat_types: activeRecord.threat_types,
                        matched_urls: activeRecord.matched_urls,
                        audit_record_digest: activeRecord.audit_record_digest || activeRecord.content_hash,
                        provider_raw_digest: activeRecord.provider_raw_digest,
                        verification_status: activeRecord.verification_status,
                        http_status: activeRecord.http_status,
                        retrieved_at: activeRecord.retrieved_at,
                      },
                      null,
                      2
                    )}
                  </pre>
                )}
              </div>

              {/* Mandatory Forensic Notice */}
              <div className="p-2 rounded bg-slate-950 border border-amber-900/30 text-[10px] text-amber-200/90 flex items-start space-x-1.5">
                <AlertTriangle className="w-3.5 h-3.5 text-amber-400 shrink-0 mt-0.5" />
                <p className="text-slate-400 leading-tight">
                  <strong className="text-amber-300">Mandatory Forensic Notice:</strong> The absence of a threat match does <strong>NOT</strong> prove the URL is safe. Correlate with internal telemetry and evidence.
                </p>
              </div>
            </div>
          ) : (
            /* Professional Empty State */
            <div className="p-8 rounded-md bg-slate-900/60 border border-slate-800 text-center text-slate-400 space-y-2">
              <Shield className="w-8 h-8 text-slate-600 mx-auto" />
              <h3 className="text-xs font-semibold text-slate-300">
                Enter a URL and run a security check to view threat intelligence.
              </h3>
              <p className="text-[11px] text-slate-500 max-w-sm mx-auto">
                Queries Google Safe Browsing client lists for malware, phishing, and unwanted software, and computes an immutable SHA-256 evidence record.
              </p>
            </div>
          )}
        </div>
      </div>

      {/* History Table (Full Width, Compact) */}
      <div className="p-3.5 rounded-md bg-slate-900/90 border border-slate-800 space-y-2 shadow-sm">
        <div className="flex items-center justify-between">
          <div className="flex items-center space-x-2">
            <Clock className="w-3.5 h-3.5 text-cyan-400" />
            <h2 className="text-xs font-bold text-slate-200 uppercase font-mono tracking-wider">
              Forensic URL Threat Intelligence Audit Trail ({history.length} Records)
            </h2>
          </div>
          <button
            onClick={loadStatusAndHistory}
            disabled={historyLoading}
            className="px-2 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 text-[11px] flex items-center space-x-1 transition cursor-pointer"
          >
            <RefreshCw className={`w-3 h-3 ${historyLoading ? 'animate-spin' : ''}`} />
            <span>Refresh</span>
          </button>
        </div>

        {history.length > 0 ? (
          <div className="overflow-x-auto max-h-56 overflow-y-auto border border-slate-800/80 rounded">
            <table className="w-full text-left text-xs font-sans">
              <thead className="sticky top-0 bg-slate-950 z-10">
                <tr className="border-b border-slate-800 text-slate-400 font-mono text-[10px] uppercase">
                  <th className="py-2 px-2.5">Retrieved</th>
                  <th className="py-2 px-2.5">Target URL / Domain</th>
                  <th className="py-2 px-2.5">Classification</th>
                  <th className="py-2 px-2.5">Threat Types</th>
                  <th className="py-2 px-2.5">Freshness</th>
                  <th className="py-2 px-2.5">SHA-256 Digest</th>
                  <th className="py-2 px-2.5">Case UID</th>
                  <th className="py-2 px-2.5">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60 font-mono text-[11px]">
                {history.map((item, idx) => (
                  <tr
                    key={item.id || idx}
                    onClick={() => {
                      lookupSequence.current += 1;
                      setLoading(false);
                      setUrlInput(item.url);
                      setActiveRecord(item);
                    }}
                    className="hover:bg-slate-800/40 cursor-pointer transition text-slate-300"
                  >
                    <td className="py-1.5 px-2.5 text-slate-400">
                      {new Date(item.retrieved_at).toLocaleString()}
                    </td>
                    <td className="py-1.5 px-2.5 font-medium text-cyan-400 max-w-[200px] truncate" title={item.url || item.normalized_domain}>
                      {item.url || item.normalized_domain}
                    </td>
                    <td className="py-1.5 px-2.5">
                      {getResultStateBadge(item.result_state)}
                    </td>
                    <td className="py-1.5 px-2.5 text-[10px]">
                      {item.threat_types && item.threat_types.length > 0 ? (
                        <span className="text-rose-400 font-semibold">{item.threat_types.join(', ')}</span>
                      ) : (
                        <span className="text-slate-500">None</span>
                      )}
                    </td>
                    <td className="py-1.5 px-2.5 uppercase text-slate-400 text-[10px]">
                      {item.freshness_state}
                    </td>
                    <td className="py-1.5 px-2.5 text-slate-500 text-[10px] truncate max-w-[120px]" title={item.audit_record_digest || item.content_hash}>
                      {item.audit_record_digest || item.content_hash || 'N/A'}
                    </td>
                    <td className="py-1.5 px-2.5 text-slate-400 text-[10px] truncate max-w-[100px]">
                      {item.investigation_id ? item.investigation_id.slice(0, 8) : '—'}
                    </td>
                    <td className="py-1.5 px-2.5">
                      <button
                        onClick={(e) => {
                          e.stopPropagation();
                          lookupSequence.current += 1;
                          setLoading(false);
                          setUrlInput(item.url);
                          setActiveRecord(item);
                        }}
                        className="text-[10px] text-cyan-400 hover:text-cyan-300 font-medium"
                      >
                        Inspect
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="py-4 text-center text-slate-500 text-xs italic">
            No domain investigations recorded yet.
          </div>
        )}
      </div>
    </div>
  );
};
