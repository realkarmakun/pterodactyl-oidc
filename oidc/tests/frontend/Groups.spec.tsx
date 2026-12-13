import { cleanup, render, screen, fireEvent, waitFor } from '@testing-library/react';
import { afterEach, expect, test, vi } from 'vitest';
import { http } from '@pterodactyl/sdk';
import Groups from '../../src/client/screens/Groups';

vi.mock('@pterodactyl/sdk', () => ({ http: { get: vi.fn(), post: vi.fn() } }));
afterEach(cleanup);

test('requires explicit administrator confirmation when configuring the mapping', async () => {
    vi.mocked(http.get).mockResolvedValue({ data: {
        callback: 'https://panel.example/extensions/oidc/callback', servers: [], permissions: [], mappings: [],
    } });
    render(<Groups />);
    fireEvent.change(await screen.findByLabelText('Exact group name'), { target: {value:'operators'} });
    fireEvent.change(screen.getByLabelText('Grant access to'), {target:{value:'admin'}});
    const confirm = screen.getByRole('checkbox') as HTMLInputElement;
    expect(confirm.required).toBe(true);
    fireEvent.click(screen.getByRole('button', {name:'Save mapping'}));
    expect(http.post).not.toHaveBeenCalled();
    fireEvent.click(confirm);
    fireEvent.click(screen.getByRole('button', {name:'Save mapping'}));
    await waitFor(() => expect(http.post).toHaveBeenCalledWith('/api/admin/extensions/oidc/mappings', {
        group: 'operators', target:'admin', server:null, permissions:[], confirm_admin:true,
    }));
});
