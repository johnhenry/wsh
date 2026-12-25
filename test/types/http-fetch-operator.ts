/** Type-only fixture for #356: `@johnhenry/wsh/http-fetch-operator`. Run by `npm run typecheck`. */
import { createHttpFetchOperator } from '@johnhenry/wsh/http-fetch-operator';
import type { HttpFetchOperator } from '@johnhenry/wsh/http-fetch-operator';
import type { RpcChannel, WshClient } from '@johnhenry/wsh';

export async function answer(client: WshClient): Promise<RpcChannel> {
  const operator: HttpFetchOperator = createHttpFetchOperator({ allow: ['api.example:443'], methods: ['GET'], allowCredentials: false, onEvent: (e) => { void [e.host, e.refused === 'no-grant', e.ended === 'cancelled', e.unsettled > 0]; } });
  const held: number = operator.running + operator.unsettled;
  void held;
  return operator.serve(client);
}
// @ts-expect-error TRACE is never allowed
createHttpFetchOperator({ methods: ['TRACE'] });
