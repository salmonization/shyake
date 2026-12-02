// SPEC.md §9, §13.4, §16, DECISIONS.md D34-D38.

import {loadConfig, WorkerEnv} from './config';
import {ShyakeInstance} from './do/instance';
import {errorResponse, ShyakeError} from './errors';
import {handleAdminRequest, routeApiRequest} from './handlers';
import {
  checkRequestHost,
  extractRawPathAndQuery,
  parseApiTarget,
  parseMethod,
} from './http';
import {logInternalError, logRequest} from './logger';

export {ShyakeInstance};

const INSTANCE_DO_NAME = 'instance';

export default {
  async fetch(request: Request, env: WorkerEnv): Promise<Response> {
    let endpoint = 'UNKNOWN';
    try {
      const config = loadConfig(env);
      const stub = env.INSTANCE.get(
        env.INSTANCE.idFromName(INSTANCE_DO_NAME),
      ) as DurableObjectStub<ShyakeInstance>;
      const nowSec = Math.floor(Date.now() / 1000);
      const rawPathAndQuery = extractRawPathAndQuery(request.url);

      const adminRes = await handleAdminRequest({
        request,
        rawPathAndQuery,
        config,
        stub,
        nowSec,
      });
      if (adminRes !== null) {
        endpoint = adminRes.endpoint;
        logRequest(endpoint, adminRes.response.status);
        return adminRes.response;
      }

      checkRequestHost(request, config);
      const method = parseMethod(request.method);
      const target = parseApiTarget(rawPathAndQuery);
      const matched = routeApiRequest({
        request,
        method,
        target,
        config,
        stub,
        nowSec,
      });
      endpoint = matched.endpoint;
      const response = await matched.handle();
      logRequest(endpoint, response.status);
      return response;
    } catch (e) {
      if (e instanceof ShyakeError) {
        logRequest(endpoint, e.status);
        return errorResponse(e);
      }
      logInternalError(endpoint);
      return errorResponse(
        new ShyakeError('internal_error', 'Internal server error.'),
      );
    }
  },
};
