// Account security: two-step verification (TOTP) and active sessions.
import { useState } from 'react';
import { api, ROLE_LABEL } from '../lib/api.js';
import { useApp, usePoll } from '../lib/hooks.js';
import { Card, Chip, Empty, Head, Time } from '../ui/ui.jsx';
import { Icon } from '../ui/icons.jsx';

function RecoveryCodes({ codes, onDone }) {
  const text = codes.join('\n');
  const download = () => {
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([`PROTEGO recovery codes\nEach code works once.\n\n${text}\n`], { type: 'text/plain' }));
    a.download = 'protego-recovery-codes.txt'; a.click(); URL.revokeObjectURL(a.href);
  };
  return <div className="mfa-codes">
    <p><b>Save these recovery codes now.</b> They are shown only once. Each one signs you in a single time if you lose your phone.</p>
    <ul className="codes mono">{codes.map(c => <li key={c}>{c}</li>)}</ul>
    <div className="controls"><button className="btn" onClick={() => navigator.clipboard?.writeText(text)}>Copy</button><button className="btn" onClick={download}><Icon name="download" size={15} /> Download</button>
      <button className="btn primary" onClick={onDone}>I have saved them</button></div>
  </div>;
}

function Enrol({ onEnabled }) {
  const { toast } = useApp();
  const [data, setData] = useState(null), [code, setCode] = useState(''), [msg, setMsg] = useState(''), [busy, setBusy] = useState(false), [codes, setCodes] = useState(null);
  const start = async () => { setBusy(true); try { setData(await api('/mfa/enroll', {})); } catch (e) { toast(e.message, true); } finally { setBusy(false); } };
  const confirm = async ev => {
    ev.preventDefault(); setBusy(true); setMsg('');
    try { const r = await api('/mfa/confirm', { code: code.replace(/\s/g, '') }); setCodes(r.recovery_codes); }
    catch (e) { setMsg(e.message); setCode(''); } finally { setBusy(false); }
  };
  if (codes) return <RecoveryCodes codes={codes} onDone={onEnabled} />;
  if (!data) return <button className="btn primary" onClick={start} disabled={busy}><Icon name="shield" size={15} /> Set up two-step verification</button>;
  return <div className="mfa-enrol">
    <img className="qr" src={data.qr} alt="QR code for your authenticator app" width="200" height="200" />
    <div>
      <ol className="steps-list"><li>Open an authenticator app (for example Aegis, Google Authenticator, Microsoft Authenticator or 1Password).</li>
        <li>Scan the code, or enter this key: <code className="mono key">{data.secret.match(/.{1,4}/g).join(' ')}</code></li>
        <li>Type the 6-digit code the app shows.</li></ol>
      <form onSubmit={confirm} className="controls" noValidate>
        <input className="field mfa-code" aria-label="Authentication code" value={code} onChange={e => setCode(e.target.value)} inputMode="numeric" autoComplete="one-time-code" maxLength={7} placeholder="123456" />
        <button className="btn primary" disabled={busy || code.replace(/\s/g, '').length !== 6}>Turn on</button></form>
      {msg && <p className="t-bad small" role="alert">{msg}</p>}
    </div>
  </div>;
}

export default function Account() {
  const { profile, user, toast, ask, authLost, session } = useApp();
  const st = usePoll(() => api('/mfa/status'), []);
  const ss = usePoll(() => profile?.mfa_setup_required ? Promise.resolve({ sessions: [] }) : api('/account/sessions'), [profile?.mfa_setup_required]);
  const [codes, setCodes] = useState(null);
  const done = () => { toast('Two-step verification is on.'); setTimeout(() => location.reload(), 600); };
  const disable = async () => {
    const pw = await ask({ title: 'Turn off two-step verification?', text: 'Enter your password. You will then be asked for a current code.', label: 'Password', button: 'Continue', required: true, tone: 'danger' });
    if (!pw) return;
    const c = await ask({ title: 'Confirm with a code', text: 'Enter the 6-digit code from your app, or a recovery code.', label: 'Code', button: 'Turn off', required: true, tone: 'danger' });
    if (!c) return;
    const isCode = /^\d{6}$/.test(c.value.replace(/\s/g, ''));
    try { await api('/mfa/disable', { password: pw.value, ...(isCode ? { code: c.value.replace(/\s/g, '') } : { recovery_code: c.value }) }); toast('Two-step verification is off.'); st.reload(); }
    catch (e) { if (e.status === 401 && /sign in/i.test(e.message)) authLost(); else toast(e.message, true); }
  };
  const newCodes = async () => {
    const c = await ask({ title: 'New recovery codes', text: 'Enter a current code from your app. Your old recovery codes stop working.', label: 'Code', button: 'Create new codes', required: true });
    if (!c) return;
    try { setCodes((await api('/mfa/recovery', { code: c.value.replace(/\s/g, '') })).recovery_codes); }
    catch (e) { toast(e.message, true); }
  };
  const revoke = async body => { try { const r = await api('/account/sessions/revoke', body); toast(`${r.revoked} session(s) signed out.`); ss.reload(); } catch (e) { toast(e.message, true); } };
  const m = st.data, sso = profile?.auth_source === 'oidc';
  return <>
    <Head title="Account security" sub={`${profile?.display_name ?? user} · ${ROLE_LABEL[profile?.role] ?? 'Viewer'}${sso ? ' · signs in with SSO' : ''}`} />
    {profile?.mfa_setup_required && <div className="attention" role="alert"><div><b>Two-step verification is required for your role.</b><p>Set it up to start using PROTEGO.</p></div></div>}
    <div className="grid">
      <Card className="c7" title="Two-step verification" extra={m && (m.enabled ? <Chip tone="ok">On</Chip> : <Chip tone={m.required ? 'warn' : ''}>{m.required ? 'Required' : 'Off'}</Chip>)}>
        {!m ? <p className="muted">Loading…</p>
          : sso ? <Empty title="Managed by your identity provider">Your organisation's single sign-on decides how you verify. Change it there.</Empty>
          : codes ? <RecoveryCodes codes={codes} onDone={() => setCodes(null)} />
          : m.enabled ? <>
            <p>Sign-in asks for a code from your authenticator app after your password. {m.recovery_left} recovery code{m.recovery_left === 1 ? '' : 's'} left.</p>
            <div className="controls" style={{ marginTop: 14 }}><button className="btn" onClick={newCodes}>New recovery codes</button>{!m.required && <button className="btn danger" onClick={disable}>Turn off</button>}</div></>
          : <><p style={{ marginBottom: 14 }}>Protect your account with a code from your phone in addition to your password.</p><Enrol onEnabled={done} /></>}
      </Card>
      <Card className="c5" title="Signed-in sessions" extra={ss.data?.sessions?.length > 1 && <button className="btn" onClick={() => revoke({ all_others: true })}>Sign out others</button>}>
        {ss.data?.sessions?.length ? <ul className="sess">{ss.data.sessions.map(x => <li key={x.session_id}>
          <div><b>{x.current ? 'This browser' : (x.user_agent || 'Unknown browser').replace(/^Mozilla\/5\.0 /, '').slice(0, 60)}</b>
            <small className="muted">{x.client_ip} · {x.auth_method === 'mfa' ? 'password + code' : x.auth_method === 'sso' ? 'SSO' : 'password'} · active <Time v={x.last_seen_at} /></small></div>
          {x.current ? <Chip tone="ok">Current</Chip> : <button className="btn" onClick={() => revoke({ session_id: x.session_id })}>Sign out</button>}</li>)}</ul>
          : <Empty title="No other sessions">{session?.user ? 'Only this browser is signed in.' : ''}</Empty>}
      </Card>
    </div>
  </>;
}
