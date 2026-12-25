/** Type-only fixture for #356: `@johnhenry/wsh/http-fetch`. Run by `npm run typecheck`. */
import { createHttpFetch, HttpFetchError, HTTP_FETCH_PROTOCOL } from '@johnhenry/wsh/http-fetch';
import { createMemoryHost } from '@johnhenry/wsh/memory';
import { createPageHost } from '@johnhenry/wsh/page';
import type { WshPageWindow } from '@johnhenry/wsh/page';

export async function ask(window: WshPageWindow, authorizedKeys: string): Promise<string> {
  const web = createHttpFetch({ maxResponseBytes: 1024 });
  createMemoryHost({ rpc: { [HTTP_FETCH_PROTOCOL]: web.handler } });
  await createPageHost({ window, relay: 'wss://relay.example', name: 'tab', authorizedKeys, httpFetch: web });
  const who: string | null | undefined = web.operators[0]?.fingerprint;
  try {
    const r: Response = await web.fetch('https://a.example/', { method: 'POST', body: 'x', redirect: 'manual', signal: AbortSignal.timeout(1000), operator: who ?? undefined });
    return await r.text();
  } catch (e) {
    if (e instanceof HttpFetchError && e.code === 'destination-refused') return e.addressClass ?? '';
    throw e;
  }
}
// @ts-expect-error a stream is not taken as a body
void createHttpFetch().fetch('https://a.example/', { body: new ReadableStream() });
// @ts-expect-error 'error' is not a redirect mode of the contract
void createHttpFetch().fetch('https://a.example/', { redirect: 'error' });
