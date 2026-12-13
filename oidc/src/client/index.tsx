import './styles.css';
import { useEffect, useState } from 'react';
import { definePterodactylExtension, http, useOpenLoginCheckpoint } from '@pterodactyl/sdk';
import { begin, web } from './api';

function LoginButton({ label }: { label: string }) {
    const open = useOpenLoginCheckpoint();
    const [error, setError] = useState('');
    const mode = new URLSearchParams(location.search).get('oidc');
    useEffect(() => {
        if (mode === 'checkpoint') {
            http.get(web + '/checkpoint').then(({ data }) => open(data.token)).catch(() => setError('Sign-in expired. Try again.'));
        }
    }, [mode, open]);
    return <section className="oidc-box">
        {mode === 'link' && <p>Sign in with your Panel account, then confirm the link in Account → OpenID Connect.</p>}
        {mode === 'failed' && <p role="alert">OpenID Connect sign-in failed. Try again or contact your administrator.</p>}
        <button type="button" onClick={() => begin('start').catch(() => setError('The provider is unavailable.'))}>{label}</button>
        {error && <p role="alert">{error}</p>}
    </section>;
}

export default definePterodactylExtension({
    setup({ slots, config, screens }) {
        screens.register('account', () => import('./screens/Account'));
        screens.register('groups', () => import('./screens/Groups'));
        slots.register('auth.login.form.after', () => config.enabled === true ? <LoginButton label={String(config.label)} /> : null);
    },
});
