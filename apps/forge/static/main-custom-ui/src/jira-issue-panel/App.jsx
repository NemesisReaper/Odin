import React, { useCallback, useEffect, useState } from 'react';
import { invokeRemote, view } from '@forge/bridge';

function classifyThrownError(err) {
  const message = err instanceof Error ? err.message : String(err);
  if (message.includes('Forge Invocation Token')) {
    return { code: 'unauthenticated', message, traceId: null };
  }
  return { code: 'source_unavailable', message, traceId: null };
}

function isWakingResponse(res) {
  return res && (res.status === 502 || res.status === 503 || res.status === 504);
}

const MAX_WAKE_RETRIES = 24; // 24 * 5s = 2 minutes
const WAKE_RETRY_INTERVAL_MS = 5000;

function extractResponseError(res) {
  const apiErr = res.body && res.body.error ? res.body.error : null;
  return {
    code: apiErr?.code || 'source_unavailable',
    message: apiErr?.message || `Remote returned HTTP ${res.status}`,
    traceId: apiErr?.trace_id || null,
  };
}

const BADGE_STYLES = {
  fresh: { background: '#DCFFF1', color: '#216E4E' },
  valid: { background: '#DCFFF1', color: '#216E4E' },
  satisfied: { background: '#DCFFF1', color: '#216E4E' },
  go: { background: '#DCFFF1', color: '#216E4E' },
  reversible: { background: '#DCFFF1', color: '#216E4E' },
  stale: { background: '#FFF7D6', color: '#974F0C' },
  potentially_stale: { background: '#FFF7D6', color: '#974F0C' },
  risk_accepted: { background: '#FFF7D6', color: '#974F0C' },
  unknown: { background: '#F1F2F4', color: '#44546F' },
  error: { background: '#FFECEB', color: '#AE2A19' },
  invalid: { background: '#FFECEB', color: '#AE2A19' },
  violated: { background: '#FFECEB', color: '#AE2A19' },
  hold: { background: '#FFECEB', color: '#AE2A19' },
  irreversible: { background: '#FFECEB', color: '#AE2A19' },
  static: { background: '#DCFFF1', color: '#216E4E' },
  direct: { background: '#DCFFF1', color: '#216E4E' },
  indirect: { background: '#E9F2FF', color: '#0055CC' },
  external: { background: '#F3F0FF', color: '#5E4DB2' },
  inferred: { background: '#FFF7D6', color: '#974F0C' },
  unresolved: { background: '#FFECEB', color: '#AE2A19' },
  yes: { background: '#DCFFF1', color: '#216E4E' },
  no: { background: '#FFECEB', color: '#AE2A19' },
  active: { background: '#DCFFF1', color: '#216E4E' },
  expired: { background: '#F1F2F4', color: '#44546F' },
  revoked_frozen: { background: '#FFECEB', color: '#AE2A19' },
  traced: { background: '#DCFFF1', color: '#216E4E' },
  traced_inferred: { background: '#FFF7D6', color: '#974F0C' },
  'traced (inferred, declared coverage)': { background: '#FFF7D6', color: '#974F0C' },
  partial: { background: '#E9F2FF', color: '#0055CC' },
  gap: { background: '#FFECEB', color: '#AE2A19' },
  ambiguous: { background: '#FFF7D6', color: '#974F0C' },
  draft: { background: '#F1F2F4', color: '#44546F' },
  confirmed: { background: '#DCFFF1', color: '#216E4E' },
  needs_reconfirmation: { background: '#FFF7D6', color: '#974F0C' },
  clarified: { background: '#DCFFF1', color: '#216E4E' },
  dismissed: { background: '#F1F2F4', color: '#44546F' },
};

function renderHighlightedText(text, passages) {
  if (!text || !passages || passages.length === 0) return text;
  const target = passages.find((p) => p && text.includes(p));
  if (!target) return text;
  const idx = text.indexOf(target);
  return (
    <>
      {text.slice(0, idx)}
      <mark style={{ background: '#FFF0B3', padding: '0 2px', borderRadius: 2 }}>{target}</mark>
      {text.slice(idx + target.length)}
    </>
  );
}

function StatusBadge({ status }) {
  const key = (status || 'unknown').toLowerCase();
  const palette = BADGE_STYLES[key] || BADGE_STYLES.unknown;
  return (
    <span
      style={{
        display: 'inline-block',
        padding: '1px 6px',
        borderRadius: 3,
        fontSize: 11,
        fontWeight: 600,
        textTransform: 'uppercase',
        ...palette,
      }}
    >
      {key}
    </span>
  );
}

function App() {
  const [state, setState] = useState({
    status: 'loading',
    whoami: null,
    issueKey: null,
    change: null,
    evidence: [],
    auditEvents: [],
    syncStatus: null,
    coordination: null,
    decisions: null,
    releases: [],
    impact: null,
    requirements: null,
    error: null,
  });
  const [refreshing, setRefreshing] = useState(false);
  const [refreshError, setRefreshError] = useState(null);
  const [confirmRevokeId, setConfirmRevokeId] = useState(null);
  const [revokingId, setRevokingId] = useState(null);
  const [coordError, setCoordError] = useState(null);
  const [decError, setDecError] = useState(null);
  const [decBusy, setDecBusy] = useState(false);
  const [showDecForm, setShowDecForm] = useState(false);
  const [confirmSupersede, setConfirmSupersede] = useState(false);
  const [formVerdict, setFormVerdict] = useState('go');
  const [formRationale, setFormRationale] = useState('');
  const [formCondType, setFormCondType] = useState('evidence_fresh');
  const [formCondParam, setFormCondParam] = useState('24');
  const [sampleBusy, setSampleBusy] = useState(false);
  const [sampleMsg, setSampleMsg] = useState(null);
  const [sampleErr, setSampleErr] = useState(null);
  const [expandedImpactKey, setExpandedImpactKey] = useState(null);
  const [showRepoForm, setShowRepoForm] = useState(false);
  const [repoName, setRepoName] = useState('');
  const [repoProvider, setRepoProvider] = useState('local');
  const [repoBusy, setRepoBusy] = useState(false);
  const [repoErr, setRepoErr] = useState(null);
  const [createdToken, setCreatedToken] = useState(null);
  const [copiedToken, setCopiedToken] = useState(false);
  const [reqBusy, setReqBusy] = useState(false);
  const [reqError, setReqError] = useState(null);
  const [clarNotes, setClarNotes] = useState({});
  const [wakeAttempt, setWakeAttempt] = useState(0);
  const [riskOpen, setRiskOpen] = useState(false);
  const [riskData, setRiskData] = useState(null);
  const [calibData, setCalibData] = useState(null);
  const [reviewPrioData, setReviewPrioData] = useState(null);
  const [riskBusy, setRiskBusy] = useState(false);
  const [riskErr, setRiskErr] = useState(null);
  const [outcomeType, setOutcomeType] = useState('incident');
  const [outcomeSev, setOutcomeSev] = useState('high');
  const [outcomeNotes, setOutcomeNotes] = useState('');

  const fetchChangeDetails = useCallback(async (changeId) => {
    const [changeRes, evRes, auditRes, syncRes, coordRes, decRes, relRes, impactRes, reqRes] =
      await Promise.all([
        invokeRemote({ path: `/v1/changes/${changeId}`, method: 'GET' }),
        invokeRemote({ path: `/v1/changes/${changeId}/evidence`, method: 'GET' }),
        invokeRemote({ path: `/v1/changes/${changeId}/audit?limit=5&offset=0`, method: 'GET' }),
        invokeRemote({ path: `/v1/sync/status?change_id=${changeId}`, method: 'GET' }),
        invokeRemote({ path: `/v1/changes/${changeId}/coordination`, method: 'GET' }),
        invokeRemote({ path: `/v1/changes/${changeId}/decisions`, method: 'GET' }),
        invokeRemote({ path: `/v1/changes/${changeId}/releases`, method: 'GET' }),
        invokeRemote({ path: `/v1/changes/${changeId}/impact`, method: 'GET' }),
        invokeRemote({ path: `/v1/changes/${changeId}/requirements`, method: 'GET' }),
      ]);

    return {
      change: changeRes.status >= 200 && changeRes.status < 300 ? changeRes.body : null,
      evidence: evRes.status >= 200 && evRes.status < 300 ? evRes.body?.items || [] : [],
      auditEvents: auditRes.status >= 200 && auditRes.status < 300 ? auditRes.body?.items || [] : [],
      syncStatus: syncRes.status >= 200 && syncRes.status < 300 ? syncRes.body : null,
      coordination: coordRes.status >= 200 && coordRes.status < 300 ? coordRes.body : null,
      decisions: decRes.status >= 200 && decRes.status < 300 ? decRes.body : null,
      releases: relRes.status >= 200 && relRes.status < 300 ? relRes.body?.releases || [] : [],
      impact: impactRes.status >= 200 && impactRes.status < 300 ? impactRes.body?.impact || null : null,
      requirements: reqRes.status >= 200 && reqRes.status < 300 ? reqRes.body : null,
    };
  }, []);

  const loadPanel = useCallback(async () => {
    setState({
      status: 'loading',
      whoami: null,
      issueKey: null,
      change: null,
      evidence: [],
      auditEvents: [],
      syncStatus: null,
      impact: null,
      error: null,
    });
    setRefreshError(null);

    try {
      const [forgeCtx, whoamiRes] = await Promise.all([
        view.getContext(),
        invokeRemote({ path: '/v1/whoami', method: 'GET' }),
      ]);

      if (whoamiRes.status < 200 || whoamiRes.status >= 300 || !whoamiRes.body) {
        const waking = isWakingResponse(whoamiRes);
        setState((prev) => ({
          ...prev,
          status: waking ? 'waking' : 'error',
          error: extractResponseError(whoamiRes),
        }));
        return;
      }

      const whoami = whoamiRes.body;
      const issueKey = forgeCtx?.extension?.issue?.key || null;
      if (!issueKey) {
        setState((prev) => ({
          ...prev,
          status: 'error',
          whoami,
          error: {
            code: 'validation_error',
            message: 'Issue key not found in Forge view context (extension.issue.key)',
            traceId: null,
          },
        }));
        return;
      }

      const tenantKey = whoami.tenant?.id || whoami.tenant?.installation_id || 'unknown';
      const idempotencyKey = `issue-panel:v1:${tenantKey}:${issueKey}`;

      const changeRes = await invokeRemote({
        path: '/v1/changes',
        method: 'POST',
        headers: { 'Idempotency-Key': idempotencyKey },
        body: { source_type: 'jira_issue', source_external_id: issueKey },
      });

      if (changeRes.status < 200 || changeRes.status >= 300 || !changeRes.body) {
        setState((prev) => ({
          ...prev,
          status: 'error',
          whoami,
          issueKey,
          error: extractResponseError(changeRes),
        }));
        return;
      }

      const details = await fetchChangeDetails(changeRes.body.id);
      setState({
        status: 'ok',
        whoami,
        issueKey,
        change: details.change || changeRes.body,
        evidence: details.evidence,
        auditEvents: details.auditEvents,
        syncStatus: details.syncStatus,
        coordination: details.coordination,
        decisions: details.decisions,
        releases: details.releases,
        impact: details.impact,
        requirements: details.requirements,
        error: null,
      });
      setWakeAttempt(0);
    } catch (err) {
      const classified = classifyThrownError(err);
      const waking = classified.code === 'source_unavailable';
      setState((prev) => ({
        ...prev,
        status: waking ? 'waking' : 'error',
        error: classified,
      }));
    }
  }, [fetchChangeDetails]);

  useEffect(() => {
    if (state.status !== 'waking') return undefined;
    if (wakeAttempt >= MAX_WAKE_RETRIES) {
      setState((prev) => ({
        ...prev,
        status: 'error',
        error: prev.error || {
          code: 'source_unavailable',
          message: 'Backend did not wake up within 2 minutes.',
          traceId: null,
        },
      }));
      return undefined;
    }
    const timer = setTimeout(() => {
      setWakeAttempt((n) => n + 1);
      loadPanel();
    }, WAKE_RETRY_INTERVAL_MS);
    return () => clearTimeout(timer);
  }, [state.status, wakeAttempt, loadPanel]);

  const handleRefreshSources = useCallback(async () => {
    if (!state.change?.id || refreshing) return;
    setRefreshing(true);
    setRefreshError(null);
    try {
      const idemKey = `refresh:${state.change.id}:${Date.now()}`;
      const res = await invokeRemote({
        path: `/v1/changes/${state.change.id}/sources/refresh`,
        method: 'POST',
        headers: { 'Idempotency-Key': idemKey },
      });
      if (res.status < 200 || res.status >= 300) {
        setRefreshError(extractResponseError(res));
        const details = await fetchChangeDetails(state.change.id);
        setState((prev) => ({
          ...prev,
          change: details.change || prev.change,
          evidence: details.evidence,
          auditEvents: details.auditEvents,
          syncStatus: details.syncStatus,
        }));
        return;
      }
      const details = await fetchChangeDetails(state.change.id);
      setState((prev) => ({
        ...prev,
        change: details.change || res.body?.change || prev.change,
        evidence: details.evidence,
        auditEvents: details.auditEvents,
        syncStatus: details.syncStatus,
        coordination: details.coordination,
        decisions: details.decisions,
        releases: details.releases,
        impact: details.impact,
      }));
    } catch (err) {
      setRefreshError(classifyThrownError(err));
    } finally {
      setRefreshing(false);
    }
  }, [state.change, refreshing, fetchChangeDetails]);

  const handleRevokeExecution = useCallback(
    async (executionId) => {
      if (!state.change?.id || revokingId) return;
      setRevokingId(executionId);
      setCoordError(null);
      try {
        const res = await invokeRemote({
          path: `/v1/executions/${executionId}/revoke`,
          method: 'POST',
          headers: { 'Idempotency-Key': `revoke:${executionId}:${Date.now()}` },
          body: { reason: 'revoked_from_jira_issue_panel' },
        });
        if (res.status < 200 || res.status >= 300) {
          setCoordError(extractResponseError(res));
          return;
        }
        setConfirmRevokeId(null);
        const details = await fetchChangeDetails(state.change.id);
        setState((prev) => ({
          ...prev,
          auditEvents: details.auditEvents,
          coordination: details.coordination,
        }));
      } catch (err) {
        setCoordError(classifyThrownError(err));
      } finally {
        setRevokingId(null);
      }
    },
    [state.change, revokingId, fetchChangeDetails]
  );

  const handleReassessDecision = useCallback(
    async (decisionId) => {
      if (!state.change?.id || decBusy) return;
      setDecBusy(true);
      setDecError(null);
      try {
        const res = await invokeRemote({
          path: `/v1/decisions/${decisionId}/reassess`,
          method: 'POST',
        });
        if (res.status < 200 || res.status >= 300) {
          setDecError(extractResponseError(res));
          return;
        }
        const details = await fetchChangeDetails(state.change.id);
        setState((prev) => ({
          ...prev,
          decisions: details.decisions,
          releases: details.releases,
          auditEvents: details.auditEvents,
        }));
      } catch (err) {
        setDecError(classifyThrownError(err));
      } finally {
        setDecBusy(false);
      }
    },
    [state.change, decBusy, fetchChangeDetails]
  );

  const handleSubmitDecision = useCallback(
    async (isSupersede) => {
      if (!state.change?.id || decBusy || !formRationale.trim()) return;
      setDecBusy(true);
      setDecError(null);
      try {
        const condParams =
          formCondType === 'evidence_fresh'
            ? { max_age_hours: Number(formCondParam) || 24 }
            : formCondType === 'jira_issue_status'
              ? { issue_key: formCondParam.trim() || 'KAN-2', allowed_statuses: ['Done'] }
              : {};
        const conditions = [{ key: `cond_${formCondType}`, type: formCondType, params: condParams }];
        const currentDec = state.decisions?.current;
        const path =
          isSupersede && currentDec
            ? `/v1/decisions/${currentDec.id}/supersede`
            : `/v1/changes/${state.change.id}/decisions`;
        const payload =
          isSupersede && currentDec
            ? {
                if_version: currentDec.version,
                verdict: formVerdict,
                rationale: formRationale.trim(),
                conditions,
              }
            : { verdict: formVerdict, rationale: formRationale.trim(), conditions };

        const res = await invokeRemote({
          path,
          method: 'POST',
          headers: { 'Idempotency-Key': `dec:${state.change.id}:${Date.now()}` },
          body: payload,
        });
        if (res.status < 200 || res.status >= 300) {
          setDecError(extractResponseError(res));
          return;
        }
        setShowDecForm(false);
        setConfirmSupersede(false);
        setFormRationale('');
        const details = await fetchChangeDetails(state.change.id);
        setState((prev) => ({
          ...prev,
          decisions: details.decisions,
          releases: details.releases,
          auditEvents: details.auditEvents,
        }));
      } catch (err) {
        setDecError(classifyThrownError(err));
      } finally {
        setDecBusy(false);
      }
    },
    [state.change, state.decisions, decBusy, formVerdict, formRationale, formCondType, formCondParam, fetchChangeDetails]
  );

  useEffect(() => {
    loadPanel();
  }, [loadPanel]);

  const loadRiskAndCalibration = async () => {
    if (!state.change?.id || riskBusy) return;
    setRiskBusy(true);
    setRiskErr(null);
    try {
      const [rRes, cRes, pRes] = await Promise.all([
        invokeRemote({ path: `/v1/changes/${state.change.id}/risk`, method: 'GET' }),
        invokeRemote({ path: '/v1/calibration', method: 'GET' }),
        invokeRemote({ path: `/v1/changes/${state.change.id}/review-priority`, method: 'GET' }),
      ]);
      if (rRes.status >= 200 && rRes.status < 300) setRiskData(rRes.body);
      else setRiskErr(extractResponseError(rRes));
      if (cRes.status >= 200 && cRes.status < 300) setCalibData(cRes.body);
      if (pRes.status >= 200 && pRes.status < 300) setReviewPrioData(pRes.body);
    } catch (err) {
      setRiskErr(classifyThrownError(err));
    } finally {
      setRiskBusy(false);
    }
  };

  const handleReportOutcome = async (releaseId) => {
    if (!releaseId || riskBusy) return;
    setRiskBusy(true);
    setRiskErr(null);
    try {
      const res = await invokeRemote({
        path: `/v1/releases/${releaseId}/outcomes`,
        method: 'POST',
        headers: { 'Idempotency-Key': `outcome:${releaseId}:${Date.now()}` },
        body: {
          outcome_type: outcomeType,
          severity: outcomeSev,
          occurred_at: new Date().toISOString(),
          notes: outcomeNotes.trim(),
        },
      });
      if (res.status < 200 || res.status >= 300) {
        setRiskErr(extractResponseError(res));
      } else {
        setOutcomeNotes('');
        await loadRiskAndCalibration();
      }
    } catch (err) {
      setRiskErr(classifyThrownError(err));
    } finally {
      setRiskBusy(false);
    }
  };

  const handleVerifyOutcome = async (outcomeId) => {
    if (!outcomeId || riskBusy) return;
    setRiskBusy(true);
    setRiskErr(null);
    try {
      const res = await invokeRemote({
        path: `/v1/outcomes/${outcomeId}/verify`,
        method: 'POST',
        headers: { 'Idempotency-Key': `verify:${outcomeId}:${Date.now()}` },
      });
      if (res.status < 200 || res.status >= 300) setRiskErr(extractResponseError(res));
      else await loadRiskAndCalibration();
    } catch (err) {
      setRiskErr(classifyThrownError(err));
    } finally {
      setRiskBusy(false);
    }
  };

  const handleApproveLesson = async (candId) => {
    if (!candId || riskBusy) return;
    setRiskBusy(true);
    setRiskErr(null);
    try {
      const res = await invokeRemote({
        path: `/v1/lessons/${candId}/approve`,
        method: 'POST',
        headers: { 'Idempotency-Key': `lesson:${candId}:${Date.now()}` },
        body: {},
      });
      if (res.status < 200 || res.status >= 300) setRiskErr(extractResponseError(res));
      else await loadRiskAndCalibration();
    } catch (err) {
      setRiskErr(classifyThrownError(err));
    } finally {
      setRiskBusy(false);
    }
  };

  const handleRefreshRequirements = async () => {
    if (!state.change?.id || reqBusy) return;
    setReqBusy(true);
    setReqError(null);
    try {
      const res = await invokeRemote({
        path: `/v1/changes/${state.change.id}/requirements/refresh`,
        method: 'POST',
        headers: { 'Idempotency-Key': `req-refresh:${state.change.id}:${Date.now()}` },
      });
      if (res.status < 200 || res.status >= 300) {
        setReqError(extractResponseError(res));
        return;
      }
      const details = await fetchChangeDetails(state.change.id);
      setState((prev) => ({ ...prev, ...details }));
    } catch (err) {
      setReqError(classifyThrownError(err));
    } finally {
      setReqBusy(false);
    }
  };

  const handleConfirmSnapshot = async (snapshotId) => {
    if (!state.change?.id || !snapshotId || reqBusy) return;
    setReqBusy(true);
    setReqError(null);
    try {
      const res = await invokeRemote({
        path: `/v1/intent-snapshots/${snapshotId}/confirm`,
        method: 'POST',
        headers: { 'Idempotency-Key': `snap-confirm:${snapshotId}:${Date.now()}` },
      });
      if (res.status < 200 || res.status >= 300) {
        setReqError(extractResponseError(res));
        return;
      }
      const details = await fetchChangeDetails(state.change.id);
      setState((prev) => ({ ...prev, ...details }));
    } catch (err) {
      setReqError(classifyThrownError(err));
    } finally {
      setReqBusy(false);
    }
  };

  const handleResolveClarification = async (clarId, status) => {
    if (!state.change?.id || !clarId || reqBusy) return;
    const note = (clarNotes[clarId] || '').trim() || (status === 'clarified' ? 'Clarified by reviewer' : 'Dismissed by reviewer');
    setReqBusy(true);
    setReqError(null);
    try {
      const res = await invokeRemote({
        path: `/v1/clarifications/${clarId}/resolve`,
        method: 'POST',
        headers: { 'Idempotency-Key': `clar-${status}:${clarId}:${Date.now()}` },
        body: { status, note },
      });
      if (res.status < 200 || res.status >= 300) {
        setReqError(extractResponseError(res));
        return;
      }
      const details = await fetchChangeDetails(state.change.id);
      setState((prev) => ({ ...prev, ...details }));
    } catch (err) {
      setReqError(classifyThrownError(err));
    } finally {
      setReqBusy(false);
    }
  };

  const handleConfirmImplLink = async (reqId, sym) => {
    if (!state.change?.id || !sym?.node_key || reqBusy) return;
    setReqBusy(true);
    setReqError(null);
    try {
      const res = await invokeRemote({
        path: `/v1/changes/${state.change.id}/traceability/confirm-impl`,
        method: 'POST',
        headers: { 'Idempotency-Key': `confirm-impl:${reqId}:${sym.node_key}:${Date.now()}` },
        body: {
          req_id: reqId,
          target_key: sym.node_key,
          evidence_file: sym.file || null,
          line_start: sym.line_start || null,
        },
      });
      if (res.status < 200 || res.status >= 300) {
        setReqError(extractResponseError(res));
        return;
      }
      const details = await fetchChangeDetails(state.change.id);
      setState((prev) => ({ ...prev, ...details }));
    } catch (err) {
      setReqError(classifyThrownError(err));
    } finally {
      setReqBusy(false);
    }
  };

  const handleSampleData = async (action) => {
    setSampleBusy(true);
    setSampleErr(null);
    setSampleMsg(null);
    try {
      const qs = state.change?.id ? `?change_id=${state.change.id}` : '';
      const res = await invokeRemote({
        path: `/v1/admin/sample-data${qs}`,
        method: action === 'load' ? 'POST' : 'DELETE',
        headers: {
          'Idempotency-Key': `sample-${action}-${state.whoami?.tenant?.id || 'site'}-${Date.now()}`,
        },
      });
      if (res.status < 200 || res.status >= 300) {
        setSampleErr(extractResponseError(res));
      } else {
        setSampleMsg(
          action === 'load'
            ? 'Sample onboarding records [SAMPLE] loaded (idempotent, clearly labelled).'
            : 'Sample onboarding records [SAMPLE] removed.'
        );
        if (state.change?.id) {
          const details = await fetchChangeDetails(state.change.id);
          setState((prev) => ({ ...prev, ...details }));
        }
      }
    } catch (err) {
      setSampleErr(classifyThrownError(err));
    } finally {
      setSampleBusy(false);
    }
  };

  if (state.status === 'loading') {
    return <div style={{ padding: 12 }}>Loading ContextGuard change &amp; tenant context...</div>;
  }

  if (state.status === 'waking') {
    return (
      <div style={{ padding: 12 }}>
        <div style={{ fontWeight: 600, color: '#974F0C' }}>
          Backend is waking up (free hosting)
        </div>
        <div style={{ marginTop: 4, fontSize: 12, color: '#44546F' }}>
          Retrying automatically every 5 seconds (attempt {wakeAttempt + 1} of {MAX_WAKE_RETRIES},
          up to 2 minutes)...
        </div>
        <button
          type="button"
          onClick={() => {
            setWakeAttempt(0);
            loadPanel();
          }}
          style={{ marginTop: 8 }}
        >
          Retry now
        </button>
      </div>
    );
  }

  if (state.status === 'error') {
    const { code, message, traceId } = state.error;
    return (
      <div style={{ padding: 12 }}>
        <div style={{ fontWeight: 600, color: '#AE2A19' }}>
          Error: <code>{code}</code>
        </div>
        <div style={{ marginTop: 4 }}>{message}</div>
        {traceId && (
          <div style={{ marginTop: 4, fontSize: 12, color: '#626F86' }}>
            Trace ID: <code>{traceId}</code>
          </div>
        )}
        <button type="button" onClick={loadPanel} style={{ marginTop: 8 }}>
          Retry
        </button>
      </div>
    );
  }

  const {
    whoami,
    change,
    evidence,
    auditEvents,
    syncStatus,
    coordination,
    decisions,
    releases,
    impact,
  } = state;
  const currentDecision = decisions?.current || null;

  const handleRegisterRepoAndToken = async (e) => {
    e.preventDefault();
    if (!repoName.trim()) return;
    setRepoBusy(true);
    setRepoErr(null);
    setCreatedToken(null);
    setCopiedToken(false);
    try {
      const regRes = await invokeRemote({
        path: '/v1/repositories',
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Idempotency-Key': `repo-reg-${repoName.trim()}-${Date.now()}`,
        },
        body: JSON.stringify({ name: repoName.trim(), provider: repoProvider }),
      });
      if (regRes.status < 200 || regRes.status >= 300) {
        setRepoErr(extractResponseError(regRes));
        return;
      }
      const repoId = regRes.body.id;
      const tokRes = await invokeRemote({
        path: `/v1/repositories/${repoId}/ingest-tokens`,
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Idempotency-Key': `ing-tok-${repoId}-${Date.now()}`,
        },
        body: JSON.stringify({ label: 'panel-indexer', ttl_days: 30 }),
      });
      if (tokRes.status < 200 || tokRes.status >= 300) {
        setRepoErr(extractResponseError(tokRes));
        return;
      }
      setCreatedToken({ repoId, repoName: repoName.trim(), token: tokRes.body.token });
      setRepoName('');
    } catch (err) {
      setRepoErr(classifyThrownError(err));
    } finally {
      setRepoBusy(false);
    }
  };
  const { tenant, app, principal } = whoami;
  const hasRefreshed = Boolean(change?.source_verified || evidence.length > 0);
  const hasDecision = Boolean(currentDecision);
  const hasAgent = Boolean((coordination?.executions || []).length > 0);
  const showChecklist = !hasRefreshed || !hasDecision || !hasAgent;

  return (
    <div style={{ padding: 12, fontFamily: 'inherit', fontSize: 13 }}>
      {showChecklist && (
        <div
          style={{
            padding: 10,
            marginBottom: 10,
            borderRadius: 4,
            border: '1px solid #B3D4FF',
            background: '#E9F2FF',
          }}
        >
          <div style={{ fontWeight: 600, marginBottom: 6 }}>First-run checklist</div>
          <ul style={{ margin: '0 0 8px', paddingLeft: 18, lineHeight: 1.6 }}>
            <li>{hasRefreshed ? '✅' : '⬜'} 1. Refresh sources (verify Jira issue &amp; linked Confluence pages)</li>
            <li>{hasDecision ? '✅' : '⬜'} 2. Create a Go / Hold / Risk Accepted decision with conditions</li>
            <li>{hasAgent ? '✅' : '⬜'} 3. Register an agent &amp; connect over MCP (see User Guide)</li>
          </ul>
          <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
            <button
              type="button"
              disabled={sampleBusy}
              onClick={() => handleSampleData('load')}
              style={{ padding: '3px 8px', fontSize: 12, cursor: 'pointer' }}
            >
              {sampleBusy ? 'Working…' : 'Load sample data [SAMPLE]'}
            </button>
            <button
              type="button"
              disabled={sampleBusy}
              onClick={() => handleSampleData('remove')}
              style={{ padding: '3px 8px', fontSize: 12, cursor: 'pointer' }}
            >
              Remove sample data
            </button>
          </div>
          {sampleMsg && <div style={{ marginTop: 6, fontSize: 12, color: '#216E4E' }}>{sampleMsg}</div>}
          {sampleErr && (
            <div style={{ marginTop: 6, fontSize: 12, color: '#AE2A19' }}>
              Error <code>{sampleErr.code}</code>: {sampleErr.message}
            </div>
          )}
        </div>
      )}

      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 8 }}>
        <div style={{ fontWeight: 600 }}>ContextGuard (odin) — Change Record</div>
        <button
          type="button"
          onClick={handleRefreshSources}
          disabled={refreshing}
          style={{
            padding: '4px 10px',
            borderRadius: 3,
            border: '1px solid #0C66E4',
            background: refreshing ? '#F1F2F4' : '#0C66E4',
            color: refreshing ? '#626F86' : '#FFFFFF',
            cursor: refreshing ? 'default' : 'pointer',
            fontWeight: 500,
          }}
        >
          {refreshing ? 'Refreshing…' : 'Refresh sources'}
        </button>
      </div>

      {refreshError && (
        <div
          style={{
            padding: 8,
            marginBottom: 10,
            borderRadius: 3,
            background: '#FFECEB',
            color: '#AE2A19',
          }}
        >
          <strong>
            {refreshError.code === 'permission_denied'
              ? 'Permission denied'
              : `Refresh error (${refreshError.code})`}
          </strong>
          : {refreshError.message}
          {refreshError.traceId && (
            <div style={{ fontSize: 11, marginTop: 2 }}>
              Trace ID: <code>{refreshError.traceId}</code>
            </div>
          )}
        </div>
      )}

      {change.sync_status === 'stale' && (
        <div
          style={{
            padding: 8,
            marginBottom: 10,
            borderRadius: 3,
            background: '#FFF7D6',
            color: '#974F0C',
          }}
        >
          <strong>Source changed since last refresh</strong>
          {change.stale_reason ? ` (${change.stale_reason})` : ''}. Click{' '}
          <strong>Refresh sources</strong> to re-verify.
        </div>
      )}

      <dl style={{ margin: 0, display: 'grid', gridTemplateColumns: '140px 1fr', rowGap: 4 }}>
        <dt style={{ color: '#626F86' }}>Change ID</dt>
        <dd style={{ margin: 0 }}>
          <code>{change.id}</code>
        </dd>
        <dt style={{ color: '#626F86' }}>Source</dt>
        <dd style={{ margin: 0 }}>
          <code>{change.source_external_id}</code> ({change.source_type})
        </dd>
        {change.title && (
          <>
            <dt style={{ color: '#626F86' }}>Title</dt>
            <dd style={{ margin: 0 }}>{change.title}</dd>
          </>
        )}
        <dt style={{ color: '#626F86' }}>Status</dt>
        <dd style={{ margin: 0 }}>
          {change.status} · <StatusBadge status={change.sync_status} />
        </dd>
        <dt style={{ color: '#626F86' }}>Source verified</dt>
        <dd style={{ margin: 0, color: change.source_verified ? '#216E4E' : '#974F0C' }}>
          {change.source_verified ? 'yes' : 'no — source not yet verified'}
        </dd>
      </dl>

      <div style={{ fontWeight: 600, marginTop: 14, marginBottom: 6 }}>
        Evidence ({evidence.length})
      </div>
      {evidence.length === 0 ? (
        <div style={{ color: '#626F86' }}>
          No evidence fetched yet. Click <strong>Refresh sources</strong> to fetch authorized Jira
          and linked Confluence pages.
        </div>
      ) : (
        <ul style={{ margin: 0, paddingLeft: 18 }}>
          {evidence.map((ev) => (
            <li key={ev.id} style={{ marginBottom: 6 }}>
              <div>
                <strong>{ev.source_type}</strong>: <code>{ev.source_external_id}</code>{' '}
                <StatusBadge status={ev.sync_status} />{' '}
                <span style={{ color: '#626F86', fontSize: 12 }}>
                  v: <code>{ev.source_version || '—'}</code> · observed {ev.observed_at}
                </span>
              </div>
              {ev.access_verified && ev.excerpt ? (
                <div style={{ color: '#44546F', fontSize: 12, marginTop: 2 }}>
                  {ev.excerpt.slice(0, 180)}
                  {ev.excerpt.length > 180 ? '…' : ''}
                </div>
              ) : (
                <div style={{ color: '#974F0C', fontSize: 12, marginTop: 2 }}>
                  Excerpt withheld (caller access not confirmed; metadata only).
                </div>
              )}
            </li>
          ))}
        </ul>
      )}

      <div style={{ fontWeight: 600, marginTop: 14, marginBottom: 6 }}>Sync Health</div>
      {!syncStatus ? (
        <div style={{ color: '#626F86' }}>Sync status unavailable.</div>
      ) : (
        <div style={{ fontSize: 12, color: '#44546F' }}>
          <div>
            Evidence: {syncStatus.evidence.fresh} fresh · {syncStatus.evidence.stale} stale ·{' '}
            {syncStatus.evidence.unknown} unknown · {syncStatus.evidence.error} error
          </div>
          {syncStatus.connectors.length > 0 && (
            <ul style={{ margin: '4px 0 0', paddingLeft: 18 }}>
              {syncStatus.connectors.map((c) => (
                <li key={c.source_type}>
                  <code>{c.source_type}</code> — last refresh:{' '}
                  {c.last_successful_refresh_at || 'never'} · last event:{' '}
                  {c.last_event_received_at || 'never'}
                  {c.last_error ? ` · last error: ${c.last_error}` : ''}
                </li>
              ))}
            </ul>
          )}
        </div>
      )}

      <div style={{ fontWeight: 600, marginTop: 14, marginBottom: 6 }}>
        Decision &amp; Drift Status
      </div>
      {decError && (
        <div
          style={{
            padding: 8,
            marginBottom: 8,
            borderRadius: 3,
            background: '#FFECEB',
            color: '#AE2A19',
          }}
        >
          <strong>Decision error ({decError.code})</strong>: {decError.message}
        </div>
      )}
      {!currentDecision ? (
        <div style={{ fontSize: 12, color: '#626F86', marginBottom: 8 }}>
          No human decision recorded yet.{' '}
          <button
            type="button"
            onClick={() => setShowDecForm((v) => !v)}
            style={{ marginLeft: 6, padding: '2px 8px' }}
          >
            {showDecForm ? 'Cancel' : 'Create decision'}
          </button>
        </div>
      ) : (
        <div style={{ fontSize: 12, marginBottom: 10 }}>
          <div style={{ marginBottom: 4 }}>
            Verdict: <StatusBadge status={currentDecision.verdict} /> · Validity:{' '}
            <StatusBadge status={currentDecision.validity} /> · v{currentDecision.version} by{' '}
            <code>{currentDecision.decided_by}</code>
          </div>
          <div style={{ color: '#44546F', marginBottom: 6 }}>{currentDecision.rationale}</div>

          <div style={{ marginBottom: 6 }}>
            <button
              type="button"
              disabled={decBusy}
              onClick={() => handleReassessDecision(currentDecision.id)}
              style={{ padding: '2px 8px', marginRight: 6 }}
            >
              {decBusy ? 'Working…' : 'Reassess'}
            </button>
            <button
              type="button"
              onClick={() => {
                setShowDecForm((v) => !v);
                setConfirmSupersede(false);
              }}
              style={{ padding: '2px 8px' }}
            >
              {showDecForm ? 'Cancel' : 'Supersede decision'}
            </button>
          </div>

          <div style={{ fontWeight: 600, marginBottom: 4 }}>
            Conditions ({currentDecision.conditions.length})
          </div>
          <ul style={{ margin: '0 0 8px', paddingLeft: 18 }}>
            {currentDecision.conditions.map((c) => (
              <li key={c.id} style={{ marginBottom: 3 }}>
                <code>{c.key}</code> ({c.type}) <StatusBadge status={c.result} /> — {c.reason || '—'}{' '}
                <span style={{ color: '#626F86' }}>
                  {c.source_version ? `v:${c.source_version}` : ''}{' '}
                  {c.evaluated_at ? `· eval ${c.evaluated_at}` : ''}
                </span>
              </li>
            ))}
          </ul>

          {currentDecision.explanation && currentDecision.explanation.length > 0 && (
            <div
              style={{
                padding: 8,
                marginBottom: 8,
                borderRadius: 3,
                background: '#FFF7D6',
                color: '#44546F',
              }}
            >
              <div style={{ fontWeight: 600, color: '#974F0C', marginBottom: 4 }}>What changed</div>
              <ul style={{ margin: 0, paddingLeft: 18 }}>
                {currentDecision.explanation.map((ex, i) => (
                  <li key={i}>
                    <strong>{ex.condition}</strong>: {ex.from || 'initial'} → <strong>{ex.to}</strong>{' '}
                    ({ex.reason}
                    {ex.source_version ? `, version ${ex.source_version}` : ''})
                  </li>
                ))}
              </ul>
            </div>
          )}

          {currentDecision.reassessment_tasks &&
            currentDecision.reassessment_tasks.filter((t) => t.status === 'open').length > 0 && (
              <div style={{ marginBottom: 6 }}>
                <div style={{ fontWeight: 600, color: '#AE2A19' }}>Open Reassessment Tasks</div>
                <ul style={{ margin: '2px 0 0', paddingLeft: 18 }}>
                  {currentDecision.reassessment_tasks
                    .filter((t) => t.status === 'open')
                    .map((t) => (
                      <li key={t.id}>
                        {t.reason} (opened {t.opened_at})
                      </li>
                    ))}
                </ul>
              </div>
            )}

          {decisions?.history &&
            decisions.history.filter((h) => h.status === 'superseded').length > 0 && (
              <details style={{ marginTop: 6, color: '#626F86' }}>
                <summary style={{ cursor: 'pointer' }}>
                  Superseded decisions (
                  {decisions.history.filter((h) => h.status === 'superseded').length})
                </summary>
                <ul style={{ margin: '4px 0 0', paddingLeft: 18 }}>
                  {decisions.history
                    .filter((h) => h.status === 'superseded')
                    .map((h) => (
                      <li key={h.id}>
                        v{h.version} · <StatusBadge status={h.verdict} /> · by{' '}
                        <code>{h.decided_by}</code> ({h.decided_at})
                      </li>
                    ))}
                </ul>
              </details>
            )}
        </div>
      )}

      {showDecForm && (
        <div
          style={{
            padding: 8,
            marginBottom: 10,
            border: '1px solid #DCDFE4',
            borderRadius: 4,
            fontSize: 12,
          }}
        >
          <div style={{ fontWeight: 600, marginBottom: 6 }}>
            {currentDecision ? `Supersede Decision v${currentDecision.version}` : 'Create Decision'}
          </div>
          <div style={{ marginBottom: 4 }}>
            Verdict:{' '}
            <select value={formVerdict} onChange={(e) => setFormVerdict(e.target.value)}>
              <option value="go">Go</option>
              <option value="hold">Hold</option>
              <option value="risk_accepted">Risk Accepted</option>
            </select>{' '}
            Condition:{' '}
            <select value={formCondType} onChange={(e) => setFormCondType(e.target.value)}>
              <option value="evidence_fresh">evidence_fresh (hours)</option>
              <option value="jira_issue_status">jira_issue_status (issue key)</option>
              <option value="test_result_pass">test_result_pass</option>
            </select>{' '}
            <input
              type="text"
              value={formCondParam}
              onChange={(e) => setFormCondParam(e.target.value)}
              placeholder="24 or KAN-2"
              style={{ width: 90 }}
            />
          </div>
          <div style={{ marginBottom: 6 }}>
            <input
              type="text"
              value={formRationale}
              onChange={(e) => setFormRationale(e.target.value)}
              placeholder="Human rationale for decision..."
              style={{ width: '95%' }}
            />
          </div>
          {currentDecision && !confirmSupersede ? (
            <button type="button" onClick={() => setConfirmSupersede(true)}>
              Confirm Supersede
            </button>
          ) : (
            <button
              type="button"
              disabled={decBusy || !formRationale.trim()}
              onClick={() => handleSubmitDecision(Boolean(currentDecision))}
            >
              {decBusy ? 'Saving…' : currentDecision ? 'Submit New Version' : 'Save Decision'}
            </button>
          )}
        </div>
      )}

      <div style={{ fontWeight: 600, marginTop: 14, marginBottom: 6 }}>
        Release Readiness ({releases.length})
      </div>
      {releases.length === 0 ? (
        <div style={{ fontSize: 12, color: '#626F86' }}>No releases attached to this Change.</div>
      ) : (
        <div style={{ fontSize: 12 }}>
          {releases.map((rel) => (
            <div
              key={rel.release_id}
              style={{
                padding: 8,
                marginBottom: 8,
                border: '1px solid #DCDFE4',
                borderRadius: 4,
              }}
            >
              <div style={{ marginBottom: 4 }}>
                <strong>{rel.version_label}</strong> · Ready:{' '}
                <StatusBadge status={rel.dimensions.ready ? 'yes' : 'no'} /> · Blockers:{' '}
                <strong>{rel.dimensions.blocker_count}</strong> · Unknowns:{' '}
                <strong>{rel.dimensions.unknown_count}</strong> · Oldest obs:{' '}
                {rel.dimensions.freshness_oldest_age_seconds != null
                  ? `${rel.dimensions.freshness_oldest_age_seconds}s`
                  : '—'}{' '}
                · Confidence:{' '}
                {rel.dimensions.evidence_all_seeded
                  ? 'n/a (seeded)'
                  : rel.dimensions.evidence_confidence == null
                    ? 'n/a'
                    : `${rel.dimensions.evidence_confidence} (n=${rel.dimensions.evidence_sample_size ?? '?'})`}
              </div>
              {rel.rollback && (
                <div style={{ marginBottom: 4 }}>
                  Rollback: <StatusBadge status={rel.rollback.classification} /> (
                  {rel.rollback.irreversible_count} irreversible, {rel.rollback.reversible_count}{' '}
                  reversible, {rel.rollback.unknown_count} unknown)
                </div>
              )}
              {rel.blockers.length > 0 && (
                <ul style={{ margin: '2px 0', paddingLeft: 18, color: '#AE2A19' }}>
                  {rel.blockers.map((b, i) => (
                    <li key={i}>
                      <strong>Blocker ({b.key})</strong>: {b.reason} [{b.source}]
                    </li>
                  ))}
                </ul>
              )}
              {rel.unknowns.length > 0 && (
                <ul style={{ margin: '2px 0', paddingLeft: 18, color: '#974F0C' }}>
                  {rel.unknowns.map((u, i) => (
                    <li key={i}>
                      <strong>Unknown ({u.key})</strong>: {u.reason} [{u.source}]
                    </li>
                  ))}
                </ul>
              )}
            </div>
          ))}
        </div>
      )}

      <div style={{ fontWeight: 600, marginTop: 14, marginBottom: 6 }}>
        Coordination (Leases &amp; Agent Executions)
      </div>
      {coordError && (
        <div
          style={{
            padding: 8,
            marginBottom: 8,
            borderRadius: 3,
            background: '#FFECEB',
            color: '#AE2A19',
          }}
        >
          <strong>Error ({coordError.code})</strong>: {coordError.message}
        </div>
      )}
      {!coordination ? (
        <div style={{ color: '#626F86', fontSize: 12 }}>Coordination data unavailable.</div>
      ) : (
        <div style={{ fontSize: 12 }}>
          <div style={{ fontWeight: 600, marginBottom: 4 }}>
            Leases ({coordination.leases.length})
          </div>
          {coordination.leases.length === 0 ? (
            <div style={{ color: '#626F86', marginBottom: 6 }}>No leases on this Change.</div>
          ) : (
            <ul style={{ margin: '0 0 8px', paddingLeft: 18 }}>
              {coordination.leases.map((l) => (
                <li key={l.id} style={{ marginBottom: 3 }}>
                  <code>{l.resource_path}</code> · <strong>{l.agent_name}</strong> ·{' '}
                  <StatusBadge status={l.status} /> · fence <code>#{l.fencing_token}</code> · exp{' '}
                  {l.expires_at}
                </li>
              ))}
            </ul>
          )}

          <div style={{ fontWeight: 600, marginBottom: 4 }}>
            Executions ({coordination.executions.length})
          </div>
          {coordination.executions.length === 0 ? (
            <div style={{ color: '#626F86', marginBottom: 6 }}>No agent executions yet.</div>
          ) : (
            <ul style={{ margin: '0 0 8px', paddingLeft: 18 }}>
              {coordination.executions.map((ex) => (
                <li key={ex.id} style={{ marginBottom: 4 }}>
                  <strong>{ex.agent_name}</strong> (v{ex.contract_version}) ·{' '}
                  <code>{ex.status}</code>
                  {ex.status === 'running' && (
                    <>
                      {' '}
                      {confirmRevokeId === ex.id ? (
                        <span>
                          <button
                            type="button"
                            disabled={revokingId === ex.id}
                            onClick={() => handleRevokeExecution(ex.id)}
                            style={{
                              marginLeft: 4,
                              padding: '1px 6px',
                              background: '#AE2A19',
                              color: '#FFF',
                              border: 'none',
                              borderRadius: 3,
                              cursor: 'pointer',
                            }}
                          >
                            {revokingId === ex.id ? 'Revoking…' : 'Confirm Revoke'}
                          </button>
                          <button
                            type="button"
                            onClick={() => setConfirmRevokeId(null)}
                            style={{ marginLeft: 4, padding: '1px 6px' }}
                          >
                            Cancel
                          </button>
                        </span>
                      ) : (
                        <button
                          type="button"
                          onClick={() => setConfirmRevokeId(ex.id)}
                          style={{
                            marginLeft: 4,
                            padding: '1px 6px',
                            border: '1px solid #AE2A19',
                            color: '#AE2A19',
                            background: '#FFF',
                            borderRadius: 3,
                            cursor: 'pointer',
                          }}
                        >
                          Revoke
                        </button>
                      )}
                    </>
                  )}
                </li>
              ))}
            </ul>
          )}

          <div style={{ fontWeight: 600, marginBottom: 4 }}>
            Recent Denied Attempts ({coordination.denied_attempts.length})
          </div>
          {coordination.denied_attempts.length === 0 ? (
            <div style={{ color: '#626F86' }}>No denied attempts recorded.</div>
          ) : (
            <ul style={{ margin: 0, paddingLeft: 18 }}>
              {coordination.denied_attempts.slice(0, 5).map((d) => (
                <li key={d.id} style={{ marginBottom: 3, color: '#AE2A19' }}>
                  <code>{d.code}</code> on <code>{d.target}</code> ({d.tool}) — {d.reason}
                </li>
              ))}
            </ul>
          )}
        </div>
      )}

      {/* Impact & Blast Radius Section (Step 6) */}
      <div style={{ marginTop: 14, paddingTop: 10, borderTop: '1px solid #DFE1E6' }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 6 }}>
          <div style={{ fontWeight: 600 }}>Impact &amp; Dependency Graph (Static Analysis)</div>
          <button
            type="button"
            onClick={() => setShowRepoForm((v) => !v)}
            style={{ padding: '2px 8px', fontSize: 12, cursor: 'pointer' }}
          >
            {showRepoForm ? 'Hide repo setup' : 'Register repo & ingest token'}
          </button>
        </div>

        {showRepoForm && (
          <form
            onSubmit={handleRegisterRepoAndToken}
            style={{ padding: 10, marginBottom: 10, background: '#F7F8F9', borderRadius: 4, border: '1px solid #DFE1E6' }}
          >
            <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', marginBottom: 6 }}>
              <input
                type="text"
                placeholder="Repository name (e.g. demo-payments)"
                value={repoName}
                onChange={(e) => setRepoName(e.target.value)}
                style={{ flex: 1, minWidth: 160, padding: 4 }}
                required
              />
              <select
                value={repoProvider}
                onChange={(e) => setRepoProvider(e.target.value)}
                style={{ padding: 4 }}
              >
                <option value="local">local</option>
                <option value="bitbucket">bitbucket</option>
                <option value="github">github</option>
              </select>
              <button type="submit" disabled={repoBusy} style={{ padding: '4px 10px', cursor: 'pointer' }}>
                {repoBusy ? 'Creating…' : 'Create token'}
              </button>
            </div>
            {repoErr && (
              <div style={{ color: '#AE2A19', fontSize: 12 }}>
                Error <code>{repoErr.code}</code>: {repoErr.message}
              </div>
            )}
            {createdToken && (
              <div style={{ marginTop: 8, padding: 8, background: '#DCFFF1', borderRadius: 4, fontSize: 12 }}>
                <div style={{ fontWeight: 600, marginBottom: 4 }}>
                  Ingest token created (shown ONCE — store safely):
                </div>
                <div style={{ display: 'flex', gap: 6, alignItems: 'center', marginBottom: 6 }}>
                  <code style={{ wordBreak: 'break-all' }}>{createdToken.token}</code>
                  <button
                    type="button"
                    onClick={() => {
                      navigator.clipboard?.writeText(createdToken.token);
                      setCopiedToken(true);
                    }}
                  >
                    {copiedToken ? 'Copied' : 'Copy'}
                  </button>
                </div>
                <div>Run locally or in CI (uploads edges only, zero source code):</div>
                <pre style={{ margin: '4px 0 0', padding: 6, background: '#FFFFFF', overflowX: 'auto' }}>
{`export ODIN_INGEST_TOKEN="${createdToken.token}"
python tools/odin-index/odin_index.py diff \\
  --repo . --base HEAD~1 --head HEAD \\
  --repo-id ${createdToken.repoId} \\
  --upload <YOUR_ODIN_API_URL>`}
                </pre>
              </div>
            )}
          </form>
        )}

        {!impact ? (
          <div style={{ color: '#626F86', fontSize: 12 }}>
            No dependency graph snapshot linked to this Change yet. Register a repository and run{' '}
            <code>odin-index diff</code> on a commit referencing this issue key.
          </div>
        ) : (
          <div>
            <div style={{ fontSize: 12, color: '#44546F', marginBottom: 8 }}>
              Head: <code>{impact.head_commit?.slice(0, 10) || '—'}</code> · Base:{' '}
              <code>{impact.base_commit?.slice(0, 10) || '—'}</code> · Snapshot:{' '}
              {impact.snapshot_created_at || impact.computed_at || '—'}
            </div>

            {/* Affected Components */}
            <div style={{ fontWeight: 600, fontSize: 12, marginBottom: 4 }}>
              Affected Components ({(impact.blast_radius?.affected_components || []).length})
            </div>
            {(impact.blast_radius?.affected_components || []).length === 0 ? (
              <div style={{ color: '#626F86', fontSize: 12, marginBottom: 8 }}>No downstream components impacted.</div>
            ) : (
              <ul style={{ margin: '0 0 8px', paddingLeft: 18, fontSize: 12 }}>
                {(impact.blast_radius?.affected_components || []).map((c) => (
                  <li key={c.component}>
                    <strong>{c.component}</strong> (owner: {c.owner || 'unassigned'}) — direct:{' '}
                    {c.direct_count}, indirect: {c.indirect_count}, inferred: {c.inferred_count}
                  </li>
                ))}
              </ul>
            )}

            {/* Expandable Impact Paths */}
            <div style={{ fontWeight: 600, fontSize: 12, marginBottom: 4 }}>
              Impacted Nodes ({(impact.blast_radius?.impacts || []).length})
            </div>
            {(impact.blast_radius?.impacts || []).slice(0, 15).map((imp) => {
              const isOpen = expandedImpactKey === imp.node_key;
              return (
                <div
                  key={imp.node_key}
                  style={{ marginBottom: 4, padding: 6, background: '#F7F8F9', borderRadius: 3, fontSize: 12 }}
                >
                  <div
                    style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', cursor: 'pointer' }}
                    onClick={() => setExpandedImpactKey(isOpen ? null : imp.node_key)}
                  >
                    <span>
                      <code>{imp.node_key}</code>{' '}
                      <StatusBadge status={imp.category} />{' '}
                      <StatusBadge status={imp.weakest_resolution} />{' '}
                      <span style={{ color: '#626F86' }}>(depth {imp.depth})</span>
                    </span>
                    <span style={{ color: '#0C66E4' }}>{isOpen ? 'Hide path' : 'Show path'}</span>
                  </div>
                  {isOpen && (
                    <ul style={{ margin: '6px 0 0', paddingLeft: 18 }}>
                      {(imp.path_edges || []).map((edge, idx) => (
                        <li key={idx}>
                          <code>{edge.src_key}</code> —[{edge.relation}]→ <code>{edge.dst_key}</code>{' '}
                          <StatusBadge status={edge.resolution} />{' '}
                          <span style={{ color: '#626F86' }}>
                            ({edge.file}:{edge.line_start}-{edge.line_end})
                          </span>
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
              );
            })}

            {/* Hidden Dependencies */}
            <div style={{ fontWeight: 600, fontSize: 12, marginTop: 8, marginBottom: 4 }}>
              Hidden Dependencies (Discovered, Not Declared:{' '}
              {(impact.hidden_dependencies?.discovered_not_declared || []).length})
            </div>
            {(impact.hidden_dependencies?.discovered_not_declared || []).length === 0 ? (
              <div style={{ color: '#626F86', fontSize: 12 }}>None detected.</div>
            ) : (
              <ul style={{ margin: 0, paddingLeft: 18, fontSize: 12 }}>
                {(impact.hidden_dependencies?.discovered_not_declared || []).map((hd, idx) => (
                  <li key={idx} style={{ color: '#974F0C' }}>
                    <strong>{hd.from_component}</strong> → <strong>{hd.to_component}</strong> via{' '}
                    <code>{hd.file}:{hd.line_start}</code>
                  </li>
                ))}
              </ul>
            )}

            {/* Architecture Violations */}
            <div style={{ fontWeight: 600, fontSize: 12, marginTop: 8, marginBottom: 4 }}>
              Architecture Violations (New: {(impact.violations?.new_violations || []).length},
              Baseline: {(impact.violations?.baseline_violations || []).length})
            </div>
            {(impact.violations?.new_violations || []).length === 0 ? (
              <div style={{ color: '#626F86', fontSize: 12 }}>No new rule violations introduced.</div>
            ) : (
              <ul style={{ margin: 0, paddingLeft: 18, fontSize: 12 }}>
                {(impact.violations?.new_violations || []).map((v) => (
                  <li key={v.fingerprint} style={{ color: '#AE2A19' }}>
                    <code>{v.rule_id}</code> ({v.severity}): {v.description} at{' '}
                    <code>{v.edge?.file}:{v.edge?.line_start}</code> — introduced by{' '}
                    <code>{v.introduced_by_commit?.slice(0, 10)}</code>
                  </li>
                ))}
              </ul>
            )}

            {/* Analysis Gaps */}
            <div style={{ fontWeight: 600, fontSize: 12, marginTop: 8, marginBottom: 4 }}>
              Analysis Gaps
            </div>
            <div style={{ fontSize: 12, color: '#44546F' }}>
              Static analysis only (Python &amp; TS/JS; no runtime tracing). Truncated:{' '}
              {impact.blast_radius?.analysis_gaps?.truncated ? 'YES' : 'no'} · Unresolved edges:{' '}
              {(impact.blast_radius?.analysis_gaps?.unresolved_edges || []).length} · Skipped files:{' '}
              {(impact.blast_radius?.analysis_gaps?.skipped_files || []).length} · Unsupported languages:{' '}
              {(impact.blast_radius?.analysis_gaps?.unsupported_languages || []).length}
            </div>
          </div>
        )}
      </div>

      {/* Step 7: Requirements, Ambiguity, and Traceability */}
      <div style={{ marginTop: 14 }}>
        <div
          style={{
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
            marginBottom: 6,
          }}
        >
          <span style={{ fontWeight: 600 }}>Requirements &amp; Traceability</span>
          <div style={{ display: 'flex', gap: 6 }}>
            {state.requirements?.snapshot &&
              state.requirements.snapshot.status !== 'confirmed' && (
                <button
                  type="button"
                  disabled={reqBusy}
                  onClick={() => handleConfirmSnapshot(state.requirements.snapshot.id)}
                >
                  Confirm snapshot
                </button>
              )}
            <button type="button" disabled={reqBusy} onClick={handleRefreshRequirements}>
              {reqBusy ? 'Working…' : 'Derive requirements'}
            </button>
          </div>
        </div>

        {reqError && (
          <div
            style={{
              padding: 8,
              marginBottom: 8,
              background: '#FFECEB',
              border: '1px solid #F87168',
              borderRadius: 4,
              fontSize: 12,
              color: '#AE2A19',
            }}
          >
            <strong>{reqError.code}:</strong> {reqError.message}
          </div>
        )}

        {!state.requirements?.snapshot ? (
          <div style={{ fontSize: 12, color: '#626F86' }}>
            No requirements snapshot derived yet. Refresh Jira sources, then click{' '}
            <strong>Derive requirements</strong>.
          </div>
        ) : (
          <div
            style={{
              padding: 8,
              border: '1px solid #DCDFE4',
              borderRadius: 4,
              fontSize: 12,
            }}
          >
            {state.requirements.snapshot.status === 'needs_reconfirmation' && (
              <div
                style={{
                  padding: 6,
                  marginBottom: 8,
                  background: '#FFF7D6',
                  border: '1px solid #F5CD47',
                  borderRadius: 4,
                  color: '#974F0C',
                }}
              >
                <strong>Needs reconfirmation:</strong> Jira issue text changed since snapshot was
                confirmed. Review diffs and confirm when ready.
              </div>
            )}

            <div style={{ marginBottom: 6 }}>
              Snapshot <strong>v{state.requirements.snapshot.version}</strong> ·{' '}
              <StatusBadge status={state.requirements.snapshot.status} /> · Source version:{' '}
              <code>{state.requirements.snapshot.source_version || '—'}</code>
            </div>

            {state.requirements.traceability?.rows?.length === 0 ? (
              <div style={{ color: '#626F86', marginBottom: 6 }}>
                <div>
                  No <code>Acceptance criteria</code> heading found in Jira issue text (none
                  invented). Add a section like:
                </div>
                <pre
                  style={{
                    margin: '4px 0 0',
                    padding: 6,
                    background: '#F7F8F9',
                    borderRadius: 3,
                    fontSize: 11,
                  }}
                >
                  {'Acceptance criteria\n1. Refresh tokens expire after 7 days.\n2. Revoked tokens are rejected within 60 seconds.'}
                </pre>
              </div>
            ) : (
              <>
                <div style={{ fontWeight: 600, marginBottom: 4 }}>
                  Acceptance Criteria &amp; Traceability Matrix
                </div>
                <table
                  style={{
                    width: '100%',
                    borderCollapse: 'collapse',
                    fontSize: 12,
                    marginBottom: 8,
                  }}
                >
                  <thead>
                    <tr style={{ textAlign: 'left', borderBottom: '1px solid #DCDFE4' }}>
                      <th style={{ padding: '4px 6px' }}>ID</th>
                      <th style={{ padding: '4px 6px' }}>Criterion</th>
                      <th style={{ padding: '4px 6px' }}>Impl</th>
                      <th style={{ padding: '4px 6px' }}>Tests</th>
                      <th style={{ padding: '4px 6px' }}>State</th>
                    </tr>
                  </thead>
                  <tbody>
                    {(state.requirements.traceability?.rows || []).map((row) => {
                      const openPassages = (state.requirements.clarifications || [])
                        .filter((c) => c.req_id === row.req_id && c.status === 'open')
                        .map((c) => c.passage);
                      return (
                        <tr key={row.req_id} style={{ borderBottom: '1px solid #F1F2F4' }}>
                          <td style={{ padding: '4px 6px', whiteSpace: 'nowrap' }}>
                            <code>{row.req_id}</code>
                          </td>
                          <td style={{ padding: '4px 6px' }}>
                            {renderHighlightedText(row.text, openPassages)}
                          </td>
                          <td style={{ padding: '4px 6px' }}>
                            <StatusBadge status={row.implementation} />
                            {row.implementation === 'inferred' &&
                              row.implementation_symbols?.length > 0 && (
                                <button
                                  type="button"
                                  disabled={reqBusy}
                                  style={{ marginLeft: 4, fontSize: 10 }}
                                  onClick={() =>
                                    handleConfirmImplLink(
                                      row.req_id,
                                      row.implementation_symbols[0]
                                    )
                                  }
                                >
                                  Confirm impl
                                </button>
                              )}
                          </td>
                          <td style={{ padding: '4px 6px' }}>
                            {row.tests === 'covers_present'
                              ? `${row.test_links.length} covers`
                              : 'none'}
                          </td>
                          <td style={{ padding: '4px 6px' }}>
                            <StatusBadge status={row.display_state || row.state} />
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </>
            )}

            {(state.requirements.clarifications || []).length > 0 && (
              <div style={{ marginTop: 8 }}>
                <div style={{ fontWeight: 600, marginBottom: 4 }}>
                  Clarification Questions ({state.requirements.clarifications.length})
                </div>
                {state.requirements.clarifications.map((cl) => (
                  <div
                    key={cl.id}
                    style={{
                      padding: 6,
                      marginBottom: 6,
                      background: cl.status === 'open' ? '#FFF7D6' : '#F7F8F9',
                      border: '1px solid #DCDFE4',
                      borderRadius: 4,
                    }}
                  >
                    <div>
                      <code>{cl.req_id}</code> · <StatusBadge status={cl.status} /> ·{' '}
                      <code>{cl.rule_id}</code> · flagged:{' '}
                      <mark style={{ background: '#FFE380' }}>{cl.passage}</mark>
                    </div>
                    <div style={{ marginTop: 3 }}>{cl.question}</div>
                    {cl.suggested_wording && (
                      <div style={{ marginTop: 2, color: '#44546F', fontStyle: 'italic' }}>
                        Suggested testable template: {cl.suggested_wording}
                      </div>
                    )}
                    {cl.status === 'open' ? (
                      <div style={{ marginTop: 6, display: 'flex', gap: 6, alignItems: 'center' }}>
                        <input
                          type="text"
                          value={clarNotes[cl.id] || ''}
                          onChange={(e) =>
                            setClarNotes((prev) => ({ ...prev, [cl.id]: e.target.value }))
                          }
                          placeholder="Clarification note or dismissal reason..."
                          style={{ flex: 1, fontSize: 12 }}
                        />
                        <button
                          type="button"
                          disabled={reqBusy}
                          onClick={() => handleResolveClarification(cl.id, 'clarified')}
                        >
                          Mark clarified
                        </button>
                        <button
                          type="button"
                          disabled={reqBusy}
                          onClick={() => handleResolveClarification(cl.id, 'dismissed')}
                        >
                          Dismiss
                        </button>
                      </div>
                    ) : (
                      <div style={{ marginTop: 3, color: '#626F86' }}>
                        Note: {cl.resolution_note} (by {cl.resolved_by || 'human'})
                      </div>
                    )}
                  </div>
                ))}
              </div>
            )}

            {(state.requirements.traceability?.orphan_changes || []).length > 0 && (
              <div style={{ marginTop: 8 }}>
                <div style={{ fontWeight: 600, marginBottom: 4 }}>
                  Orphan Changes ({state.requirements.traceability.orphan_changes.length})
                </div>
                <ul style={{ margin: 0, paddingLeft: 18 }}>
                  {state.requirements.traceability.orphan_changes.map((o) => (
                    <li key={o.node_key}>
                      <code>{o.node_key}</code> ({o.component || 'unassigned'})
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </div>
        )}
      </div>

      {/* Step 10: Risk Radar, Outcomes & Calibration, Review Priority & Lessons (lazy-loaded) */}
      <div style={{ marginTop: 14 }}>
        <div
          style={{
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
            marginBottom: 6,
          }}
        >
          <span style={{ fontWeight: 600 }}>
            Risk Radar, Outcomes, Calibration &amp; Review Priority
          </span>
          <button
            type="button"
            disabled={riskBusy}
            onClick={() => {
              const next = !riskOpen;
              setRiskOpen(next);
              if (next && !riskData) loadRiskAndCalibration();
            }}
          >
            {riskBusy ? 'Loading…' : riskOpen ? 'Hide details' : 'Load risk & calibration'}
          </button>
        </div>

        {riskErr && (
          <div
            style={{
              padding: 8,
              marginBottom: 8,
              background: '#FFECEB',
              border: '1px solid #F87168',
              borderRadius: 4,
              fontSize: 12,
              color: '#AE2A19',
            }}
          >
            <strong>{riskErr.code}:</strong> {riskErr.message}
          </div>
        )}

        {riskOpen && riskData && (
          <div
            style={{
              padding: 8,
              border: '1px solid #DCDFE4',
              borderRadius: 4,
              fontSize: 12,
            }}
          >
            {riskData.latest_prediction && (
              <div style={{ marginBottom: 8 }}>
                <strong>Heuristic Risk Band:</strong>{' '}
                <StatusBadge status={riskData.latest_prediction.risk_band} />{' '}
                <span style={{ color: '#626F86' }}>
                  ({riskData.latest_prediction.label} · {riskData.latest_prediction.policy_version})
                </span>
              </div>
            )}

            <div style={{ fontWeight: 600, marginBottom: 4 }}>
              Risk Radar ({riskData.items?.length || 0} real items — separate dimensions, no merged
              score)
              {riskData.sample_counts && riskData.sample_counts.total > 0 && (
                <span style={{ fontWeight: 400, color: '#626F86', marginLeft: 6 }}>
                  · {riskData.sample_counts.total} demo/sample item(s) excluded by default
                </span>
              )}
            </div>
            {(!riskData.items || riskData.items.length === 0) ? (
              <div style={{ color: '#626F86', marginBottom: 8 }}>No open risk items.</div>
            ) : (
              <table
                style={{ width: '100%', borderCollapse: 'collapse', fontSize: 11, marginBottom: 8 }}
              >
                <thead>
                  <tr style={{ textAlign: 'left', borderBottom: '1px solid #DCDFE4' }}>
                    <th style={{ padding: '3px 4px' }}>Item</th>
                    <th style={{ padding: '3px 4px' }}>Severity</th>
                    <th style={{ padding: '3px 4px' }}>Likelihood</th>
                    <th style={{ padding: '3px 4px' }}>Confidence</th>
                    <th style={{ padding: '3px 4px' }}>Freshness</th>
                    <th style={{ padding: '3px 4px' }}>Status</th>
                  </tr>
                </thead>
                <tbody>
                  {riskData.items.slice(0, 10).map((it) => (
                    <tr key={it.id} style={{ borderBottom: '1px solid #F1F2F4' }}>
                      <td style={{ padding: '3px 4px' }}>{it.title}</td>
                      <td style={{ padding: '3px 4px' }}>{it.severity}</td>
                      <td style={{ padding: '3px 4px' }}>{it.likelihood_band}</td>
                      <td style={{ padding: '3px 4px' }}>{it.evidence_confidence}</td>
                      <td style={{ padding: '3px 4px' }}>{it.freshness}</td>
                      <td style={{ padding: '3px 4px' }}>
                        <StatusBadge status={it.status} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}

            {/* Outcomes & Calibration */}
            <div style={{ fontWeight: 600, marginTop: 8, marginBottom: 4 }}>
              Outcomes &amp; Calibration
            </div>
            {calibData && (
              <div style={{ marginBottom: 6, color: '#44546F' }}>
                {calibData.include_seeded || calibData.seeded_disclaimer ? (
                  <span>
                    Counts only ({calibData.total_verified_pairs} pairs) —{' '}
                    <em>
                      {calibData.seeded_disclaimer ||
                        'illustrative, seeded; not evidence of predictive accuracy'}
                    </em>
                  </span>
                ) : (
                  <span>
                    Real verified pairs: <strong>{calibData.total_verified_pairs}</strong> (min n=
                    {calibData.min_calibration_n}) ·{' '}
                    {calibData.total_verified_pairs < calibData.min_calibration_n
                      ? 'insufficient data'
                      : 'categorical bands calibrated'}
                  </span>
                )}
              </div>
            )}
            {releases.length > 0 && (
              <div style={{ display: 'flex', gap: 4, flexWrap: 'wrap', marginBottom: 6 }}>
                <select value={outcomeType} onChange={(e) => setOutcomeType(e.target.value)}>
                  <option value="success">success</option>
                  <option value="defect">defect</option>
                  <option value="incident">incident</option>
                  <option value="rollback">rollback</option>
                  <option value="hotfix">hotfix</option>
                </select>
                <select value={outcomeSev} onChange={(e) => setOutcomeSev(e.target.value)}>
                  <option value="low">low</option>
                  <option value="medium">medium</option>
                  <option value="high">high</option>
                  <option value="critical">critical</option>
                </select>
                <input
                  type="text"
                  value={outcomeNotes}
                  onChange={(e) => setOutcomeNotes(e.target.value)}
                  placeholder="Outcome notes (untrusted text)..."
                  style={{ flex: 1, fontSize: 11 }}
                />
                <button
                  type="button"
                  disabled={riskBusy}
                  onClick={() => handleReportOutcome(releases[0].release_id)}
                >
                  Record outcome
                </button>
              </div>
            )}
            {(riskData.outcomes || []).map((o) => (
              <div key={o.id} style={{ marginBottom: 4 }}>
                <code>{o.outcome_type}</code> ({o.severity}) · <StatusBadge status={o.status} />
                {o.status === 'reported' && (
                  <button
                    type="button"
                    disabled={riskBusy}
                    style={{ marginLeft: 6, fontSize: 10 }}
                    onClick={() => handleVerifyOutcome(o.id)}
                  >
                    Verify outcome
                  </button>
                )}
              </div>
            ))}

            {/* Review Priority */}
            <div style={{ fontWeight: 600, marginTop: 8, marginBottom: 4 }}>
              Change-Set Review Priority ({reviewPrioData?.areas?.length || 0})
            </div>
            {(reviewPrioData?.areas || []).slice(0, 5).map((a) => (
              <div key={a.area_key} style={{ marginBottom: 3 }}>
                <code>{a.path}</code> · <StatusBadge status={a.priority_band} />{' '}
                {a.overridden && <em>(overridden: {a.override_reason})</em>}
              </div>
            ))}

            {/* Lessons */}
            <div style={{ fontWeight: 600, marginTop: 8, marginBottom: 4 }}>
              Lessons ({riskData.memory_records?.length || 0} approved,{' '}
              {(riskData.lesson_candidates || []).filter((c) => c.status === 'pending').length}{' '}
              pending)
            </div>
            {(riskData.lesson_candidates || [])
              .filter((c) => c.status === 'pending')
              .map((c) => (
                <div key={c.id} style={{ marginBottom: 4 }}>
                  <strong>{c.title}</strong>{' '}
                  <button
                    type="button"
                    disabled={riskBusy}
                    style={{ fontSize: 10 }}
                    onClick={() => handleApproveLesson(c.id)}
                  >
                    Approve lesson
                  </button>
                </div>
              ))}
            {(riskData.memory_records || []).slice(0, 5).map((m) => (
              <div key={m.id} style={{ marginBottom: 3, color: '#44546F' }}>
                [{m.record_type}] <strong>{m.title}</strong> ({m.status})
              </div>
            ))}
          </div>
        )}
      </div>

      <div style={{ fontWeight: 600, marginTop: 14, marginBottom: 6 }}>
        Recent Audit Events (last {auditEvents.length})
      </div>
      {auditEvents.length === 0 ? (
        <div style={{ color: '#626F86' }}>No audit events recorded yet.</div>
      ) : (
        <ul style={{ margin: 0, paddingLeft: 18 }}>
          {auditEvents.map((ev) => (
            <li key={ev.id} style={{ marginBottom: 4 }}>
              <code>#{ev.seq}</code> <strong>{ev.action}</strong> ({ev.outcome}) —{' '}
              <span style={{ color: '#626F86', fontSize: 12 }}>
                {ev.created_at} · trace <code>{ev.trace_id || '—'}</code>
              </span>
            </li>
          ))}
        </ul>
      )}

      <div style={{ fontWeight: 600, marginTop: 14, marginBottom: 6 }}>Tenant Context</div>
      <dl style={{ margin: 0, display: 'grid', gridTemplateColumns: '140px 1fr', rowGap: 4 }}>
        <dt style={{ color: '#626F86' }}>Tenant UUID</dt>
        <dd style={{ margin: 0 }}>
          <code>{tenant?.id || '—'}</code>
        </dd>
        <dt style={{ color: '#626F86' }}>Installation ID</dt>
        <dd style={{ margin: 0 }}>
          <code>{tenant?.installation_id || '—'}</code>
        </dd>
        <dt style={{ color: '#626F86' }}>Cloud ID</dt>
        <dd style={{ margin: 0 }}>
          <code>{tenant?.cloud_id || '—'}</code>
        </dd>
        <dt style={{ color: '#626F86' }}>Site URL</dt>
        <dd style={{ margin: 0 }}>{tenant?.site_url || '—'}</dd>
        <dt style={{ color: '#626F86' }}>App ID</dt>
        <dd style={{ margin: 0 }}>
          <code>{app?.id || '—'}</code>
        </dd>
        <dt style={{ color: '#626F86' }}>Environment</dt>
        <dd style={{ margin: 0 }}>{app?.environment?.type || '—'}</dd>
        <dt style={{ color: '#626F86' }}>Principal</dt>
        <dd style={{ margin: 0 }}>
          <code>{principal || '—'}</code>
        </dd>
      </dl>
    </div>
  );
}

export default App;
