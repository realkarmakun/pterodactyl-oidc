import { http } from '@pterodactyl/sdk';

export const web = '/extensions/oidc';
export const mappings = '/api/admin/extensions/oidc/mappings';

export async function begin(action: 'start' | 'test' | 'link') {
    const { data } = await http.post(web + '/' + action);
    window.location.assign(data.url);
}
