import { useEffect, useState, type FormEvent } from 'react';
import { http } from '@pterodactyl/sdk';
import { begin, mappings } from '../api';

type Mapping = { id: number; group: string; server: number | null; permissions: string[] };
type Options = { callback: string; servers: {id: number; name: string}[]; permissions: string[]; mappings: Mapping[] };

export default function Groups() {
    const [options, setOptions] = useState<Options>();
    const [group, setGroup] = useState('');
    const [target, setTarget] = useState('');
    const [permissions, setPermissions] = useState<string[]>([]);
    const [confirmed, setConfirmed] = useState(false);
    const [error, setError] = useState('');
    const test = new URLSearchParams(location.search).get('connection');
    async function load() { setOptions((await http.get(mappings)).data); }
    useEffect(() => { load().catch(() => setError('Could not load mappings.')); }, []);
    async function change(action: () => Promise<unknown>) {
        setError('');
        try { await action(); await load(); setConfirmed(false); }
        catch { setError('Request failed. Sign in again and check the connection settings.'); }
    }
    function submit(event: FormEvent) {
        event.preventDefault();
        void change(() => http.post(mappings, {group, target: target === 'admin' ? 'admin' : 'server',
            server: target === 'admin' ? null : Number(target), permissions, confirm_admin: confirmed}));
    }
    return <section className="oidc-box"><h2>OIDC groups</h2>
        {error && <p role="alert">{error}</p>}
        {options && <><p>Register this callback URI with your provider: <code>{options.callback}</code></p>
            <button onClick={() => change(() => begin('test'))}>Test connection</button>
            {test && <p role="status">{test === 'ok' ? 'Sign-in and group lookup succeeded.' : 'Connection test failed.'}</p>}
            <form onSubmit={submit}><label>Exact group name<input required value={group} onChange={e => setGroup(e.target.value)} /></label>
                <label>Grant access to<select required value={target} onChange={e => { setTarget(e.target.value); setConfirmed(false); }}>
                    <option value="">Select a target</option><option value="admin">Full Panel administrator</option>
                    {options.servers.map(s => <option key={s.id} value={s.id}>{s.name}</option>)}</select></label>
                {target === 'admin' ? <label><input type="checkbox" required checked={confirmed} onChange={e => setConfirmed(e.target.checked)} />
                    I confirm this group should have full Panel administrator access.</label>
                    : <label>Server permissions<select multiple value={permissions} required onChange={e => setPermissions(Array.from(e.target.selectedOptions, o => o.value))}>
                        {options.permissions.map(p => <option key={p}>{p}</option>)}</select></label>}
                <button>Save mapping</button></form>
            <ul>{options.mappings.map(m => <li key={m.id}><strong>{m.group}</strong> — {m.server === null ? 'Full Panel administrator'
                : options.servers.find(s => s.id === m.server)?.name} {m.permissions.join(', ')}{' '}
                <button onClick={() => {setGroup(m.group);setTarget(String(m.server ?? 'admin'));setPermissions(m.permissions);setConfirmed(false);}}>Edit</button>{' '}
                <button onClick={() => change(() => http.delete(mappings + '/' + m.id))}>Remove</button></li>)}</ul></>}
    </section>;
}
