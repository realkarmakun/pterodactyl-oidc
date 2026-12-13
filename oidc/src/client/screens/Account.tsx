import { useEffect, useState } from 'react';
import { http } from '@pterodactyl/sdk';
import { begin, web } from '../api';

interface Status { pending: boolean; subject: string | null; linked: boolean; recent: boolean; issuer: string; reconnect: boolean }

export default function Account() {
    const [status, setStatus] = useState<Status>();
    const [error, setError] = useState('');
    async function load() { setStatus((await http.get(web + '/account')).data); }
    useEffect(() => { load().catch(() => setError('Unable to load your identity.')); }, []);
    async function act() {
        setError('');
        try {
            if (status?.pending) {
                await http.post(web + '/confirm');
                await load();
            } else {
                await begin('link');
            }
        } catch { setError('Linking expired or failed. Sign in again and retry.'); }
    }
    return <section className="oidc-box"><h2>OpenID Connect</h2>
        {status && <><p>{status.issuer}</p>
            <p>{status.pending ? 'Confirm that you want to use this provider identity to sign in to your Panel account.'
                : status.reconnect ? 'Your identity needs to reconnect. Sign in again through the provider.'
                : status.linked ? 'Your identity is linked.' : 'You can link this account to your identity provider.'}</p>
            {status.pending && <p>Provider subject: <code>{status.subject}</code></p>}
            {(status.pending || !status.linked) && (status.recent
                ? <button onClick={act}>{status.pending ? 'Confirm identity link' : 'Link identity'}</button>
                : <p>Sign out and sign in with your Panel credentials to link an identity.</p>)}</>}
        {error && <p role="alert">{error}</p>}
    </section>;
}
