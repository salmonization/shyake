// SPEC.md §13.4, DECISIONS.md D33.

/**
 * Logs only the endpoint template and HTTP status code without request paths,
 * addresses, Mail IDs, request bodies, or client network addresses (§13.4).
 */
export function logRequest(endpoint: string, status: number): void {
  console.log(JSON.stringify({endpoint, status}));
}

/** Logs an internal server failure without any user metadata (§13.4). */
export function logInternalError(endpoint: string): void {
  console.error(
    JSON.stringify({endpoint, status: 500, event: 'internal_error'}),
  );
}
